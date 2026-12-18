package app.patches.pairip.sjshb57.methods

import app.morphe.patcher.patch.classDefByOrNull
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefByOrNull
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.removeClasses
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod.Companion.toMutable
import app.patches.pairip.sjshb57.assets.extractEmbeddedPairipDex
import app.patches.pairip.sjshb57.references.classReferenceIndex
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import java.io.InputStream
import java.util.function.Supplier
import java.util.logging.Logger

/*
 * 还原被 pairip 抽离到 "<主类>$c<数字>" 辅助类里的方法，并删除这些辅助类 + Method 占位类。
 *
 * 流程：
 *   1. 识别 <主类>$c<数字> 辅助类，把其中的 static 抽离方法搬回主类（替换主类里的反射桩）
 *   2. 替换桩前记录桩引用的 Method 占位类（反射容器，随机混淆名）
 *   3. 立即删除无外部引用的候选类，其余候选在 finalize 阶段重新检查
 *
 * 识别：辅助类名或内嵌 DEX 中的方法名形如 <主类>$c<数字>，并要求主类有对应反射桩
 * 才动手——既是替换桩的必要前提，也挡住类名误判：没有反射桩的类不会被清理。
 *
 * Method 占位类：pairip 的桩通过 "sget-object <占位类>->字段:Ljava/lang/reflect/Method;"
 * 拿到反射 Method 再 invoke（占位类为随机混淆名）。这些占位类由 StartupLauncher.
 * restoreMethod() 填充，补丁一（只扫 restoreString）不碰，故在此收集并删除。
 */

private val logger = Logger.getLogger("RestoreExtracted")

private const val REFLECT_INVOKE = "Ljava/lang/reflect/Method;->invoke("
private const val METHOD_TYPE = "Ljava/lang/reflect/Method;"
private val boxedTypes = setOf(
    "Ljava/lang/Boolean;", "Ljava/lang/Byte;", "Ljava/lang/Character;", "Ljava/lang/Short;",
    "Ljava/lang/Integer;", "Ljava/lang/Long;", "Ljava/lang/Float;", "Ljava/lang/Double;",
)

/** 已还原的主类，供转发桩补丁限定处理范围。 */
internal val restoredHostTypes = mutableSetOf<String>()

/** 记录本次还原的候选类及实际删除数量。 */
private class ExtractedClassCleanup(
    private val helpers: MutableSet<String>,
    private val holders: MutableSet<String>,
    private val restoredCount: Int,
) {
    private var removedHelpers = 0
    private var removedHolders = 0

    fun removeUnreferenced() {
        val candidates = helpers + holders
        if (candidates.isEmpty()) return

        val removable = classReferenceIndex(candidates).removableSubset(candidates)
        val removableHelpers = helpers.intersect(removable)
        val removableHolders = holders.intersect(removable)

        removedHelpers += removeClasses(removableHelpers)
        removedHolders += removeClasses(removableHolders)
        helpers.removeAll(removableHelpers)
        holders.removeAll(removableHolders)
    }

    fun logResult() {
        logger.info("restored $restoredCount methods, removed $removedHelpers helper + $removedHolders method-holder classes")
        val retained = helpers.size + holders.size
        if (retained > 0) {
            logger.info("kept $retained extracted or method-holder classes with remaining references")
        }
    }
}

/** 判断是否为 "<主类>$c<数字>;" 辅助类。 */
private fun nameLooksExtracted(type: String): Boolean {
    val idx = type.lastIndexOf($$"$c")
    if (idx < 0) return false
    val digits = type.substring(idx + 2).removeSuffix(";")
    return digits.isNotEmpty() && digits.all { it.isDigit() }
}

/** "<主类>$c<数字>;" → "<主类>;" */
private fun hostTypeOf(extractedType: String): String =
    extractedType.substringBeforeLast($$"$c") + ";"

private data class ExtractedSignature(
    val host: String,
    val parameters: List<String>,
    val returnType: String,
)

private fun Method.readsReflectiveMethod(): Boolean = implementation?.instructions?.any {
    (it as? ReferenceInstruction)?.reference?.toString()?.startsWith(REFLECT_INVOKE) == true
} == true

private fun Method.methodHolders(): Set<String> = (implementation?.instructions ?: emptyList())
    .mapNotNull { insn ->
        if (insn.opcode != Opcode.SGET_OBJECT) return@mapNotNull null
        val field = (insn as? ReferenceInstruction)?.reference as? FieldReference
        field?.takeIf { it.type == METHOD_TYPE }?.definingClass
    }.toSet()

private fun Method.isEmbeddedReflectionStub(): Boolean {
    val instructions = implementation?.instructions ?: return false
    val fields = instructions.mapNotNull { instruction ->
        (instruction as? ReferenceInstruction)?.reference as? FieldReference
    }
    val field = fields.singleOrNull() ?: return false
    val holder = classDefByOrNull(field.definingClass) ?: return false
    if (field.type != METHOD_TYPE || holder.instanceFields.any() ||
        !holder.staticFields.any { it.name == field.name && it.type == METHOD_TYPE } ||
        !holder.staticFields.all { it.type == METHOD_TYPE } ||
        holder.methods.any { it.name != "<clinit>" }
    ) return false

    val calls = instructions.mapNotNull { instruction ->
        (instruction as? ReferenceInstruction)?.reference as? MethodReference
    }
    return calls.count { it.toString().startsWith(REFLECT_INVOKE) } == 1 && calls.all {
        it.toString().startsWith(REFLECT_INVOKE) ||
            (it.definingClass in boxedTypes && (it.name == "valueOf" || it.name.endsWith("Value")))
    }
}

private fun restoreMethod(stub: Method, extracted: Method, useStubAnnotations: Boolean): Boolean {
    val host = mutableClassDefByOrNull(stub.definingClass) ?: return false
    val parameters = stub.parameterTypes.map { it.toString() }
    val target = host.methods.firstOrNull {
        it.name == stub.name && it.returnType == stub.returnType &&
            it.parameterTypes.map { parameter -> parameter.toString() } == parameters
    } ?: return false
    if (!target.readsReflectiveMethod()) return false

    val restored = ImmutableMethod(
        host.type,
        target.name,
        target.parameters,
        target.returnType,
        target.accessFlags,
        if (useStubAnnotations) target.annotations else extracted.annotations,
        target.hiddenApiRestrictions,
        extracted.implementation,
    ).toMutable()
    host.methods.remove(target)
    host.methods.add(restored)
    return true
}

private fun embeddedMethodCandidates(types: Set<String>): Map<ExtractedSignature, List<Method>> {
    val candidates = LinkedHashMap<ExtractedSignature, MutableList<Method>>()
    for (type in types) {
        val classDef = classDefByOrNull(type) ?: continue
        for (method in classDef.methods) {
            if (!AccessFlags.STATIC.isSet(method.accessFlags) || method.implementation == null) continue
            val parameters = method.parameterTypes.map { it.toString() }
            val host = parameters.firstOrNull() ?: continue
            if (!host.startsWith('L') || !host.endsWith(';')) continue
            val prefix = host.removeSuffix(";") + $$"$c"
            if (!method.name.startsWith(prefix)) continue
            val suffix = method.name.removePrefix(prefix)
            if (suffix.isEmpty() || !suffix.all { it in '0'..'9' }) continue
            val signature = ExtractedSignature(host, parameters.drop(1), method.returnType)
            candidates.getOrPut(signature) { ArrayList() }.add(method)
        }
    }
    return candidates
}

@Suppress("unused")
val restoreExtractedMethodsPatch = patch(
    name = "Restore extracted methods",
    description = $$"Inlines methods hidden in $c<number> helper classes back into the host class, then removes those helper and reflection method-holder classes.",
    default = false,
) {
    var cleanup: ExtractedClassCleanup? = null
    var embeddedTypes = emptySet<String>()

    extendWithAll {
        val dexFiles = extractEmbeddedPairipDex()
        embeddedTypes = dexFiles.flatMapTo(LinkedHashSet()) { it.types }
        dexFiles.map { dex -> Supplier<InputStream> { dex.bytes.inputStream() } }
    }

    execute {
        cleanup = null
        restoredHostTypes.clear()
        val restoredTypes = LinkedHashSet<String>()
        val methodHolderTypes = LinkedHashSet<String>()
        val importedTypes = embeddedTypes
        embeddedTypes = emptySet()
        var restoredCount = 0

        // ── 1) 还原：把 $c 辅助类的 static 抽离方法搬回主类
        classDefForEach { classDef ->
            if (!nameLooksExtracted(classDef.type)) return@classDefForEach
            val hostType = hostTypeOf(classDef.type)

            val extractedMethod = classDef.methods.singleOrNull { m ->
                AccessFlags.STATIC.isSet(m.accessFlags) && m.implementation != null &&
                    m.parameterTypes.firstOrNull()?.toString() == hostType
            } ?: return@classDefForEach

            val originalHost = classDefByOrNull(hostType) ?: return@classDefForEach
            val hostParams = extractedMethod.parameterTypes.map { it.toString() }.drop(1)

            val originalStub = originalHost.methods.firstOrNull { m ->
                !AccessFlags.STATIC.isSet(m.accessFlags) &&
                m.name == extractedMethod.name &&
                    m.returnType == extractedMethod.returnType &&
                    m.parameterTypes.map { it.toString() } == hostParams &&
                    m.readsReflectiveMethod()
            } ?: return@classDefForEach

            if (restoreMethod(originalStub, extractedMethod, useStubAnnotations = false)) {
                methodHolderTypes += originalStub.methodHolders()
                restoredTypes += classDef.type
                restoredHostTypes += hostType
                restoredCount++
            }
        }

        // Some IAP files name the static method after the host, inside a separate helper class.
        // A signature shared by multiple stubs or targets cannot be restored by this rule.
        for ((signature, candidates) in embeddedMethodCandidates(importedTypes)) {
            val extracted = candidates.singleOrNull() ?: continue
            val host = classDefByOrNull(signature.host) ?: continue
            val stub = host.methods.singleOrNull {
                !AccessFlags.STATIC.isSet(it.accessFlags) &&
                    it.returnType == signature.returnType &&
                    it.parameterTypes.map { parameter -> parameter.toString() } == signature.parameters &&
                    it.isEmbeddedReflectionStub()
            } ?: continue
            val holders = stub.methodHolders()
            if (restoreMethod(stub, extracted, useStubAnnotations = true)) {
                methodHolderTypes.addAll(holders)
                restoredHostTypes += signature.host
                restoredCount++
            }
        }

        // 仅删除没有剩余外部引用的辅助类和专用 Method 容器。
        val dedicatedHolders = methodHolderTypes.filterTo(LinkedHashSet()) { type ->
            val holder = classDefByOrNull(type) ?: return@filterTo false
            holder.instanceFields.none() && holder.staticFields.any() &&
                holder.staticFields.all { it.type == METHOD_TYPE } &&
                holder.methods.all { it.name == "<clinit>" }
        }
        cleanup = ExtractedClassCleanup(restoredTypes, dedicatedHolders, restoredCount).also {
            it.removeUnreferenced()
        }
    }

    finalize {
        try {
            cleanup?.let {
                // 其他补丁可能已清除之前阻止删除的引用。
                it.removeUnreferenced()
                it.logResult()
            }
        } finally {
            cleanup = null
            restoredHostTypes.clear()
        }
    }
}
