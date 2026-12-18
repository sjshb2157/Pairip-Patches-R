package app.patches.pairip.sjshb57.assets;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.zip.Adler32;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class IapAssetTest {
    private static final int MASK_OFFSET = 3400;
    private static final Map<String, Set<String>> HOLDERS = Map.of(
            "example/A", Set.of("first"), "example/B", Set.of("second")
    );

    @Test
    public void recoversUnicodeWhenTwoHoldersConfirmTheLayout() throws Exception {
        for (int size : new int[] {4096, 4093}) {
            Fixture fixture = new Fixture(size);
            fixture.addHolder(100, 28, "example/A", "first", "安卓\u0000α", 0x102);
            fixture.addHolder(300, 28, "example/B", "second", "hello", 0x10);
            assertEquals(Map.of(
                    "example/A", Map.of("first", "安卓\u0000α"),
                    "example/B", Map.of("second", "hello")
            ), new IapAsset(fixture.bytes).recoverStrings(HOLDERS));
        }
    }

    @Test
    public void rejectsInconsistentLayouts() throws Exception {
        Fixture fixture = new Fixture(4096);
        fixture.addHolder(100, 28, "example/A", "first", "one", 1);
        fixture.addHolder(300, 38, "example/B", "second", "two", 4);
        assertTrue(new IapAsset(fixture.bytes).recoverStrings(HOLDERS).isEmpty());
    }

    @Test
    public void acceptsAnEmbeddedDexOnlyWithValidChecksums() throws Exception {
        byte[] dex = new byte[112];
        ByteBuffer buffer = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put(new byte[] {'d', 'e', 'x', '\n', '0', '3', '7', 0});
        buffer.putInt(32, dex.length).putInt(36, 112).putInt(40, 0x12345678);
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(dex, 32, dex.length - 32);
        System.arraycopy(sha1.digest(), 0, dex, 12, 20);
        Adler32 checksum = new Adler32();
        checksum.update(dex, 12, dex.length - 12);
        buffer.putInt(8, (int) checksum.getValue());

        byte[] asset = new byte[dex.length + 8];
        System.arraycopy(new byte[] {0, 'I', 'A', 'P'}, 0, asset, 0, 4);
        System.arraycopy(dex, 0, asset, 8, dex.length);
        assertArrayEquals(dex, new IapAsset(asset).embeddedDexFiles().get(0));
        asset[108] ^= 1;
        assertTrue(new IapAsset(asset).embeddedDexFiles().isEmpty());
    }

    private static final class Fixture {
        private final byte[] bytes;
        private final ByteBuffer buffer;
        private int nextFree = 1000;

        Fixture(int size) {
            bytes = new byte[size];
            new Random(421L).nextBytes(bytes);
            buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            buffer.put(new byte[] {0, 'I', 'A', 'P'});
        }

        void addHolder(int record, int valuesOffset, String holder, String field,
                       String value, int mask) throws IOException {
            int namePointer = record + 100;
            putPointer(namePointer, addString(holder));
            buffer.putInt(record, namePointer ^ mask);
            buffer.putShort(record + 8, (short) 2);
            buffer.putInt(record + 16, addTable(field) ^ mask);
            buffer.putInt(record + valuesOffset, addTable(value) ^ mask);
        }

        private int addTable(String value) throws IOException {
            int table = reserve(6);
            int outerPointer = reserve(4);
            buffer.putShort(table, (short) (1 ^ ~table));
            putPointer(table + 2, outerPointer);
            putPointer(outerPointer, addString(value));
            return table;
        }

        private int addString(String value) throws IOException {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            new DataOutputStream(output).writeUTF(value);
            byte[] plaintext = output.toByteArray();
            int data = reserve(plaintext.length);
            buffer.putShort(data, (short) (buffer.getShort(MASK_OFFSET) ^ (plaintext.length - 2)));
            for (int i = 2; i < plaintext.length; i++) {
                bytes[data + i] = (byte) (plaintext[i] ^ bytes[MASK_OFFSET + (i & 255)]);
            }
            int pair = reserve(8);
            putPointer(pair, data);
            putPointer(pair + 4, MASK_OFFSET);
            return pair;
        }

        private void putPointer(int offset, int target) {
            buffer.putInt(offset, target ^ ~bytes.length);
        }

        private int reserve(int count) {
            int offset = nextFree;
            nextFree += count;
            return offset;
        }
    }
}
