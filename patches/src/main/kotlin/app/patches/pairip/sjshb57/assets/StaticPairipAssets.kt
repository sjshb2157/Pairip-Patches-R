package app.patches.pairip.sjshb57.assets

import app.morphe.patcher.patch.classDefByOrNull
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.listApkEntries
import app.morphe.patcher.patch.resourceFile
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import java.util.logging.Logger

private const val STRING_TYPE = "Ljava/lang/String;"
private const val VM_ENCRYPTION_PREFIX = "Lcom/pairip/vmencryption/"
private val logger = Logger.getLogger("StaticPairipAssets")

private fun hasVmEncryption(): Boolean {
    var found = false
    classDefForEach { if (it.type.startsWith(VM_ENCRYPTION_PREFIX)) found = true }
    return found
}

private fun pairipAssets(): Sequence<IapAsset> = listApkEntries("assets/").asSequence()
    .filterNot { it.endsWith('/') }
    .mapNotNull { path ->
        try {
            DataInputStream(resourceFile(path).inputStream().buffered()).use { input ->
                val header = ByteArray(4)
                input.readFully(header)
                if (IapAsset.hasMagic(header)) IapAsset(header + input.readBytes()) else null
            }
        } catch (_: EOFException) {
            null
        } catch (exception: IOException) {
            logger.warning("Could not read Pairip asset $path: ${exception.message}")
            null
        }
    }

internal fun collectStaticPairipStrings(): Map<String, Map<String, String>> {
    if (hasVmEncryption()) return emptyMap()

    val holders = LinkedHashMap<String, Set<String>>()
    classDefForEach { classDef ->
        if (classDef.accessFlags != AccessFlags.PUBLIC.value ||
            classDef.superclass != "Ljava/lang/Object;" ||
            classDef.instanceFields.any() ||
            classDef.methods.any()
        ) return@classDefForEach
        val fields = classDef.staticFields.toList()
        if (fields.isNotEmpty() && fields.all {
                it.type == STRING_TYPE && it.initialValue == null &&
                    it.accessFlags == (AccessFlags.PUBLIC.value or AccessFlags.STATIC.value)
            }
        ) holders[classDef.type.removePrefix("L").removeSuffix(";")] = fields.map { it.name }.toSet()
    }
    if (holders.size < 2) return emptyMap()

    val results = LinkedHashMap<String, MutableSet<Map<String, String>>>()
    pairipAssets().forEach { asset ->
        asset.recoverStrings(holders).forEach { (type, fields) ->
            results.getOrPut("L$type;") { LinkedHashSet() }.add(fields)
        }
    }
    return results.mapNotNull { (type, values) -> values.singleOrNull()?.let { type to it } }.toMap()
}

internal data class EmbeddedPairipDex(val bytes: ByteArray, val types: List<String>)

internal fun extractEmbeddedPairipDex(): List<EmbeddedPairipDex> {
    if (hasVmEncryption()) return emptyList()

    val includedTypes = HashSet<String>()
    val result = ArrayList<EmbeddedPairipDex>()
    pairipAssets().forEach { asset ->
        for (bytes in asset.embeddedDexFiles()) {
            val types = try {
                DexBackedDexFile(null, ByteBuffer.wrap(bytes)).classes.map { it.type }
            } catch (exception: RuntimeException) {
                logger.warning("Could not read embedded Pairip DEX: ${exception.message}")
                continue
            }
            if (types.isEmpty() || types.toSet().size != types.size ||
                types.any { it in includedTypes || classDefByOrNull(it) != null }
            ) continue
            includedTypes.addAll(types)
            result.add(EmbeddedPairipDex(bytes, types))
        }
    }
    return result
}
