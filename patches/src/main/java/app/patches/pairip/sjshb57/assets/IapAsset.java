package app.patches.pairip.sjshb57.assets;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.Adler32;

/** Reads embedded DEX and recovers string tables whose layout is corroborated by multiple holders. */
public final class IapAsset {
    private static final int DEX_HEADER_SIZE = 112;
    private static final int DEX_MAGIC = 0x0a786564;
    private static final int RECORD_RADIUS = 96;
    private static final long MAX_LAYOUT_PROBES = 24_000_000;

    private final byte[] bytes;
    private final ByteBuffer input;

    public IapAsset(byte[] bytes) {
        this.bytes = bytes;
        this.input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    public static boolean hasMagic(byte[] header) {
        return header.length >= 4 && header[0] == 0 && header[1] == 'I'
                && header[2] == 'A' && header[3] == 'P';
    }

    public List<byte[]> embeddedDexFiles() {
        List<byte[]> dexFiles = new ArrayList<>();
        for (int start = 4; start <= bytes.length - DEX_HEADER_SIZE; start++) {
            if (input.getInt(start) != DEX_MAGIC || bytes[start + 7] != 0) continue;
            int size = input.getInt(start + 32);
            if (size < DEX_HEADER_SIZE || size > bytes.length - start
                    || input.getInt(start + 36) != DEX_HEADER_SIZE
                    || input.getInt(start + 40) != 0x12345678) continue;
            if (bytes[start + 4] < '0' || bytes[start + 4] > '9'
                    || bytes[start + 5] < '0' || bytes[start + 5] > '9'
                    || bytes[start + 6] < '0' || bytes[start + 6] > '9') continue;
            if (!validDexChecksums(start, size)) continue;
            dexFiles.add(Arrays.copyOfRange(bytes, start, start + size));
            start += size - 1;
        }
        return dexFiles;
    }

    private boolean validDexChecksums(int start, int size) {
        Adler32 adler32 = new Adler32();
        adler32.update(bytes, start + 12, size - 12);
        if ((int) adler32.getValue() != input.getInt(start + 8)) return false;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(bytes, start + 32, size - 32);
            return Arrays.equals(sha1.digest(), Arrays.copyOfRange(bytes, start + 12, start + 32));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    /** The input keys are slash-separated class names without the surrounding L and semicolon. */
    public Map<String, Map<String, String>> recoverStrings(Map<String, Set<String>> holders) {
        if (holders.size() < 2) return Collections.emptyMap();

        Set<Integer> holderNameLengths = new HashSet<>();
        for (String name : holders.keySet()) {
            holderNameLengths.add(name.getBytes(StandardCharsets.UTF_8).length);
        }
        Map<Integer, String> names = new HashMap<>();
        for (int offset = 4; offset <= bytes.length - 8; offset++) {
            int data = readPointer(offset);
            int mask = readPointer(offset + 4);
            if (Math.max(data, mask) > bytes.length - 2) continue;
            int length = u16(data) ^ u16(mask);
            if (!holderNameLengths.contains(length)) continue;
            String name = decode(data, mask, length);
            if (name != null && holders.containsKey(name)) names.put(offset, name);
        }
        if (names.isEmpty()) return Collections.emptyMap();

        Map<String, Set<Integer>> namePointers = new HashMap<>();
        for (int offset = 4; offset <= bytes.length - 4; offset++) {
            String name = names.get(readPointer(offset));
            if (name != null) namePointers.computeIfAbsent(name, ignored -> new HashSet<>()).add(offset);
        }
        if (namePointers.size() < 2) return Collections.emptyMap();

        // Table lengths are stored as a 16-bit count XOR the complement of the table offset.
        Set<Integer> counts = new HashSet<>();
        for (String name : namePointers.keySet()) counts.add(holders.get(name).size());
        Map<Integer, List<String>> tables = new HashMap<>();
        Map<String, Map<Integer, List<String>>> fieldTables = new HashMap<>();
        for (int offset = 4; offset <= bytes.length - 2; offset++) {
            int count = (u16(offset) ^ ~offset) & 0xffff;
            if (!counts.contains(count) || count == 0 || count > (bytes.length - offset - 2) / 4) continue;
            List<String> table = readTable(offset, count);
            if (table == null) continue;
            tables.put(offset, table);
            Set<String> fields = new HashSet<>(table);
            if (fields.size() != count) continue;
            for (String holder : namePointers.keySet()) {
                if (fields.equals(holders.get(holder))) {
                    fieldTables.computeIfAbsent(holder, ignored -> new HashMap<>()).put(offset, table);
                }
            }
        }
        for (Map<Integer, List<String>> fields : fieldTables.values()) {
            tables.keySet().removeAll(fields.keySet());
        }
        if (fieldTables.size() < 2 || tables.isEmpty()) return Collections.emptyMap();

        Map<Long, Map<String, Set<Map<String, String>>>> layouts = new HashMap<>();
        Map<Long, Map<String, Set<Map<String, String>>>> layoutsWithArity = new HashMap<>();
        // Index each half of the record pointer so sparse XOR masks can be tried without
        // comparing every pointer alias to every byte offset in the asset.
        int[][] lowWords = indexWords(0);
        int[][] highWords = indexWords(16);
        long probes = 0;
        for (Map.Entry<String, Map<Integer, List<String>>> holder : fieldTables.entrySet()) {
            String name = holder.getKey();
            for (int pointer : namePointers.get(name)) {
                if ((bytes.length & (bytes.length - 1)) == 0) {
                    // With a power-of-two length, upper bits do not affect the pointer.
                    for (int base = 4; base <= bytes.length - 4; base++) {
                        if (++probes > MAX_LAYOUT_PROBES) return Collections.emptyMap();
                        int mask = unsignedOffset(input.getInt(base)) ^ pointer;
                        if (Integer.bitCount(mask) <= 5) {
                            addLayoutMatches(layouts, layoutsWithArity, name, holder.getValue(), tables, base, mask);
                        }
                    }
                    continue;
                }
                for (long alias = pointer; alias <= 0xffffffffL; alias += bytes.length) {
                    if (++probes > MAX_LAYOUT_PROBES) return Collections.emptyMap();
                    int word = (int) alias;
                    for (int bit = -1; bit < 16; bit++) {
                        int flippedBit = bit < 0 ? 0 : 1 << bit;
                        int[] low = lowWords[(word & 0xffff) ^ flippedBit];
                        int[] high = highWords[(word >>> 16) ^ flippedBit];
                        probes += low.length + high.length;
                        if (probes > MAX_LAYOUT_PROBES) return Collections.emptyMap();
                        for (int base : low) {
                            int mask = input.getInt(base) ^ word;
                            if (Integer.bitCount(mask) <= 5) {
                                addLayoutMatches(layouts, layoutsWithArity, name, holder.getValue(), tables, base, mask);
                            }
                        }
                        for (int base : high) {
                            int mask = input.getInt(base) ^ word;
                            if (Integer.bitCount(mask) <= 5) {
                                addLayoutMatches(layouts, layoutsWithArity, name, holder.getValue(), tables, base, mask);
                            }
                        }
                    }
                }
            }
        }
        Map<String, Map<String, String>> corroborated = resolveLayout(layoutsWithArity);
        return corroborated.isEmpty() ? resolveLayout(layouts) : corroborated;
    }

    private int[][] indexWords(int shift) {
        int[] counts = new int[65536];
        for (int offset = 4; offset <= bytes.length - 4; offset++) {
            counts[(input.getInt(offset) >>> shift) & 0xffff]++;
        }
        int[][] result = new int[counts.length][];
        for (int i = 0; i < counts.length; i++) result[i] = new int[counts[i]];
        for (int offset = 4; offset <= bytes.length - 4; offset++) {
            int key = (input.getInt(offset) >>> shift) & 0xffff;
            result[key][--counts[key]] = offset;
        }
        return result;
    }

    private void addLayoutMatches(Map<Long, Map<String, Set<Map<String, String>>>> layouts,
                                  Map<Long, Map<String, Set<Map<String, String>>>> layoutsWithArity,
                                  String holder, Map<Integer, List<String>> fieldTables,
                                  Map<Integer, List<String>> valueTables, int base, int mask) {
        int start = Math.max(4, base - RECORD_RADIUS);
        int end = Math.min(bytes.length - 4, base + RECORD_RADIUS);
        for (int fieldsAt = start; fieldsAt <= end; fieldsAt++) {
            if (Math.abs(fieldsAt - base) < 4) continue;
            List<String> fields = fieldTables.get(unsignedOffset(input.getInt(fieldsAt) ^ mask));
            if (fields == null) continue;
            for (int valuesAt = start; valuesAt <= end; valuesAt++) {
                if (Math.abs(valuesAt - base) < 4 || Math.abs(valuesAt - fieldsAt) < 4) continue;
                List<String> values = valueTables.get(unsignedOffset(input.getInt(valuesAt) ^ mask));
                if (values == null || fields.size() != values.size()) continue;
                Map<String, String> mapping = new HashMap<>();
                for (int i = 0; i < fields.size(); i++) mapping.put(fields.get(i), values.get(i));
                long layout = (((fieldsAt - base) & 0xffffL) << 16) | ((valuesAt - base) & 0xffffL);
                addCandidate(layouts, layout, holder, mapping);

                // The optional program arity is a small word at a consistent position.
                // This distinguishes genuine layouts from coincidental pointer matches.
                int firstWord = Math.min(base, Math.min(fieldsAt, valuesAt));
                int lastWord = Math.max(base, Math.max(fieldsAt, valuesAt));
                for (int arityAt = Math.max(4, firstWord - 4); arityAt < lastWord + 4; arityAt++) {
                    if (arityAt > bytes.length - 2 || overlapsWord(arityAt, base)
                            || overlapsWord(arityAt, fieldsAt) || overlapsWord(arityAt, valuesAt)) continue;
                    int arity = u16(arityAt);
                    if (arity >= 1 && arity <= 8) {
                        long layoutWithArity = (layout << 16) | ((arityAt - base) & 0xffffL);
                        addCandidate(layoutsWithArity, layoutWithArity, holder, mapping);
                    }
                }
            }
        }
    }

    private static boolean overlapsWord(int shortOffset, int wordOffset) {
        return shortOffset >= wordOffset - 1 && shortOffset < wordOffset + 4;
    }

    private static void addCandidate(Map<Long, Map<String, Set<Map<String, String>>>> layouts,
                                     long layout, String holder, Map<String, String> mapping) {
        layouts.computeIfAbsent(layout, ignored -> new HashMap<>())
                .computeIfAbsent(holder, ignored -> new HashSet<>()).add(mapping);
    }

    private static Map<String, Map<String, String>> resolveLayout(
            Map<Long, Map<String, Set<Map<String, String>>>> layouts) {
        int best = 1;
        Map<String, Map<String, String>> recovered = Collections.emptyMap();
        for (Map<String, Set<Map<String, String>>> layout : layouts.values()) {
            Map<String, Map<String, String>> uniqueHolders = new HashMap<>();
            for (Map.Entry<String, Set<Map<String, String>>> holder : layout.entrySet()) {
                if (holder.getValue().size() == 1) {
                    uniqueHolders.put(holder.getKey(), holder.getValue().iterator().next());
                }
            }
            if (uniqueHolders.size() > best) {
                best = uniqueHolders.size();
                recovered = uniqueHolders;
            } else if (uniqueHolders.size() == best && !recovered.equals(uniqueHolders)) {
                recovered = Collections.emptyMap();
            }
        }
        return recovered;
    }

    private List<String> readTable(int offset, int count) {
        List<String> result = new ArrayList<>();
        for (int entry = 0; entry < count; entry++) {
            int outer = readPointer(offset + 2 + 4 * entry);
            if (outer > bytes.length - 4) return null;
            int inner = readPointer(outer);
            if (inner > bytes.length - 8) return null;
            int data = readPointer(inner);
            int mask = readPointer(inner + 4);
            if (Math.max(data, mask) > bytes.length - 2) return null;
            String string = decode(data, mask, u16(data) ^ u16(mask));
            if (string == null) return null;
            result.add(string);
        }
        return result;
    }

    private int u16(int offset) {
        return input.getShort(offset) & 0xffff;
    }

    private int unsignedOffset(int value) {
        return (int) ((value & 0xffffffffL) % bytes.length);
    }

    private int readPointer(int offset) {
        return unsignedOffset(input.getInt(offset) ^ ~bytes.length);
    }

    private String decode(int data, int mask, int length) {
        int end = length + 2;
        if (data > bytes.length - end || mask > bytes.length - Math.min(end, 256)) return null;
        byte[] decoded = new byte[end];
        int size = 2;
        while (size < end) {
            byte value = (byte) (bytes[data + size] ^ bytes[mask + (size & 255)]);
            if (value == 0) break;
            decoded[size++] = value;
        }
        int payloadLength = size - 2;
        decoded[0] = (byte) (payloadLength >>> 8);
        decoded[1] = (byte) payloadLength;
        try {
            return new DataInputStream(new ByteArrayInputStream(decoded, 0, size)).readUTF();
        } catch (IOException exception) {
            try {
                return StandardCharsets.UTF_8.newDecoder()
                        .decode(ByteBuffer.wrap(decoded, 2, payloadLength)).toString();
            } catch (CharacterCodingException malformed) {
                return null;
            }
        }
    }
}
