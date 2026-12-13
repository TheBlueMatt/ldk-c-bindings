// Build-side repairs for what uniffi-bindgen's Kotlin backend (0.29.5) generates for this crate,
// which as generated neither compiles nor - once it does - loads. Six separate problems, each
// described where it is fixed below. The tool knows nothing about specific types: it works from
// the shape of the generated code alone, reports what it changed, and leaves alone output which
// does not have a given problem (so it can stay in the build once uniffi or the bindings generator
// fix them at the source).
//
// The first two problems: uniffi emits type names inside `sealed class` bodies unqualified, and
// inside a sealed class a variant's nested class shadows any top-level type of the same name, so
//
//  * `sealed class OffersMessage { data class InvoiceRequest(val v1: InvoiceRequest) ... }`
//    declares a field of the variant's *own* type rather than of the top-level `InvoiceRequest`
//    object (rust: `OffersMessage::InvoiceRequest(InvoiceRequest)`), and
//  * `sealed class ReplayEvent : Exception() { class ReplayEvent() : ReplayEvent() ... }`
//    (a single-variant error enum whose variant is named after the enum) makes the variant its own
//    supertype.
//
// Both are fixed by rewriting exactly those references to their fully-qualified
// (`<package>.Name`) form.
//
// Usage: FixupBindingsKt <in.kt> <out.kt>

import java.io.File

fun main(args: Array<String>) {
    require(args.size == 2) { "usage: FixupBindingsKt <in.kt> <out.kt>" }
    val lines = File(args[0]).readLines().toMutableList()
    val pkg = lines.first { it.startsWith("package ") }.removePrefix("package ").trim()
    val sealedStart = Regex("""^sealed class (\w+)""")
    val nestedDecl = Regex("""^\s+(?:data )?(?:class|object) (\w+)""")
    val fieldDecl = Regex("""^(\s+val `?\w+`?: )(.*)$""")
    var fieldFixes = 0
    var selfFixes = 0
    val touched = sortedSetOf<String>()

    var i = 0
    while (i < lines.size) {
        val m = sealedStart.find(lines[i])
        if (m == null) { i++; continue }
        val outer = m.groupValues[1]
        var end = i + 1
        while (end < lines.size && lines[end] != "}") end++
        val nested = HashSet<String>()
        for (j in i + 1 until end) nestedDecl.find(lines[j])?.let { nested.add(it.groupValues[1]) }
        val nestedRef = if (nested.isEmpty()) null else
            Regex("""(?<![.\w`])(""" + nested.joinToString("|") { Regex.escape(it) } + """)(?![\w`(])""")
        val selfNamed = outer in nested
        for (j in i + 1 until end) {
            var line = lines[j]
            if (selfNamed) {
                val before = line
                line = line.replace(") : $outer() {", ") : $pkg.$outer() {")
                line = line.replace("UniffiRustCallStatusErrorHandler<$outer>", "UniffiRustCallStatusErrorHandler<$pkg.$outer>")
                line = line.replace("): $outer = ", "): $pkg.$outer = ")
                line = line.replace("is $outer.$outer ->", "is $pkg.$outer.$outer ->")
                if (line != before) { selfFixes++; touched.add(outer) }
            }
            val f = fieldDecl.find(line)
            if (f != null && nestedRef != null) {
                // Only the field's type, not a trailing `) : Supertype() {` on the same line.
                val rest = f.groupValues[2]
                val cut = rest.indexOf(") : ")
                val type = if (cut >= 0) rest.substring(0, cut) else rest
                val tail = if (cut >= 0) rest.substring(cut) else ""
                val fixed = nestedRef.replace(type) { "$pkg.${it.value}" }
                if (fixed != type) {
                    fieldFixes++; touched.add(outer)
                    line = f.groupValues[1] + fixed + tail
                }
            }
            lines[j] = line
        }
        i = end + 1
    }
    // Third problem: an *object* used as an error type needs its companion object to be the
    // `UniffiRustCallStatusErrorHandler` which lifts it, but uniffi's object template emits a plain
    // `companion object { ...constructors... }` instead whenever the object also has named
    // constructors (its template carries an "XXX - how to have alternate constructors *and* be an
    // error?" note). Calls of the form `uniffiRustCallWithError(TheException)` then do not
    // compile. Name the companion and add the `lift` the constructor-less case gets.
    val errorObject = Regex("""^open class (\w+) : kotlin\.Exception, """)
    val topLevelDecl = Regex("""^(?:public |open |sealed |data |enum |internal |private )*(?:class|interface|object|fun|typealias) """)
    val converters = HashMap<String, String>()
    val converterDecl = Regex("""^public object (FfiConverterType\w+): FfiConverter<(\w+), Pointer>""")
    for (l in lines) converterDecl.find(l)?.let { converters[it.groupValues[2]] = it.groupValues[1] }
    val companionFixed = sortedSetOf<String>()
    i = 0
    while (i < lines.size) {
        val m = errorObject.find(lines[i])
        if (m == null) { i++; continue }
        val name = m.groupValues[1]
        // (Method bodies contain unindented `}` lines, so the class extends to the next top-level
        // declaration rather than to the first such line.)
        var end = i + 1
        while (end < lines.size && !topLevelDecl.containsMatchIn(lines[end])) end++
        for (j in i + 1 until end) {
            if (lines[j].trim() == "companion object {") {
                val conv = converters[name] ?: error("no FfiConverter found for error object $name")
                lines[j] = "    companion object ErrorHandler : UniffiRustCallStatusErrorHandler<$name> {\n" +
                    "        override fun lift(error_buf: RustBuffer.ByValue): $name {\n" +
                    "            val bb = error_buf.asByteBuffer() ?: throw InternalException(\"?\")\n" +
                    "            return $conv.read(bb)\n" +
                    "        }"
                companionFixed.add(name)
                break
            }
        }
        i = end + 1
    }

    // Fourth problem: argument-less methods named like the final methods of `java.lang.Object`
    // (`Future::wait`, `Notifier::notify`, ...) are an "accidental override" on the JVM, and
    // `@JvmName` is not allowed on interface/open members. Rename them on the Kotlin side only
    // (`wait` -> `wait_`); the FFI symbol they call is unchanged.
    val objectFinals = Regex("""fun `(wait|notify|notifyAll|getClass|finalize)`\(\)""")
    val renamed = sortedSetOf<String>()
    var currentDecl = ""
    val declName = Regex("""^(?:public |open |sealed |data |enum )*(?:class|interface) (\w+)""")
    for (j in lines.indices) {
        declName.find(lines[j])?.let { currentDecl = it.groupValues[1] }
        val fixed = objectFinals.replace(lines[j]) { "fun `${it.groupValues[1]}_`()" }
        if (fixed != lines[j]) {
            renamed.add("$currentDecl.${objectFinals.find(lines[j])!!.groupValues[1]}() -> ${objectFinals.find(lines[j])!!.groupValues[1]}_()")
            lines[j] = fixed
        }
    }

    // Fifth problem: `uniffiCheckApiChecksums` is one function with one `if` per exported
    // function/method/constructor. With thousands of them its bytecode exceeds the JVM's 64KB
    // per-method limit ("Method too large"), failing compilation.
    //
    // Sixth problem, the only one which shows at run time rather than at compile time: JNA
    // implements a `Library` interface through `java.lang.reflect.Proxy`, whose generated class
    // looks up every interface method in its static initializer. With thousands of FFI functions
    // per interface that initializer exceeds the same 64KB limit, and the very first call into
    // the library fails with "IllegalArgumentException: Code length N is outside the allowed
    // range in <clinit>()void" (older JDKs: "code too large"). uniffi already moves the checksum
    // functions into a second interface (`IntegrityCheckingUniffiLib`) for this reason; at this
    // API size neither of the two fits.
    //
    // Both are fixed by splitting: the checksum functions move into several small interfaces,
    // each checked by its own function, and the per-object/per-function entry points of
    // `UniffiLib` move into further interfaces of bounded size, each loaded on first use (after
    // `UniffiLib` itself, which runs the integrity checks and registers the callback vtables).
    val funStart = Regex("""^\s*fun (\w+)\(""")
    fun splitInterface(start: Int, movable: (String) -> Boolean): Triple<Int, List<String>, List<Pair<String, List<String>>>> {
        var end = start + 1
        while (lines[end] != "}") end++
        val kept = ArrayList<String>()
        val moved = ArrayList<Pair<String, List<String>>>()
        var j = start + 1
        while (j < end) {
            val m = funStart.find(lines[j])
            if (m == null) { kept.add(lines[j]); j++; continue }
            var k = j
            while (!lines[k].startsWith("): ")) k++
            val decl = lines.subList(j, k + 1).toList()
            if (movable(m.groupValues[1])) moved.add(Pair(m.groupValues[1], decl)) else kept.addAll(decl)
            j = k + 1
        }
        return Triple(end, kept, moved)
    }
    // An estimate of what a method costs in the proxy's static initializer, and a budget which
    // leaves a wide margin below the 65535-byte limit.
    fun weight(decl: List<String>) = 24 + 8 * decl.joinToString("").count { it == ':' }
    val budget = 30_000
    fun <T> chunkByWeight(items: List<T>, w: (T) -> Int): List<List<T>> {
        val out = ArrayList<MutableList<T>>()
        var used = budget + 1
        for (item in items) {
            if (used + w(item) > budget) { out.add(ArrayList()); used = 0 }
            out.last().add(item); used += w(item)
        }
        return out
    }
    val component = lines.firstNotNullOfOrNull { Regex("""val componentName = "(\w+)"""").find(it)?.groupValues?.get(1) }

    var checksumChunks = 0
    val csStart = lines.indexOfFirst { it.startsWith("private fun uniffiCheckApiChecksums(lib: IntegrityCheckingUniffiLib) {") }
    val icStart = lines.indexOfFirst { it.startsWith("internal interface IntegrityCheckingUniffiLib : Library {") }
    if (csStart >= 0 && icStart >= 0 && component != null) {
        var csEnd = csStart + 1
        while (lines[csEnd] != "}") csEnd++
        val checks = ArrayList<MutableList<String>>()
        for (l in lines.subList(csStart + 1, csEnd)) {
            if (l.trimStart().startsWith("if (")) checks.add(ArrayList())
            if (checks.isNotEmpty()) checks.last().add(l)
        }
        if (checks.size > 1000) {
            val checked = Regex("""lib\.(\w+)\(\)""")
            val chunks = checks.chunked(1000)
            checksumChunks = chunks.size
            // The check function first (it comes later in the file, so indices above it stay valid).
            val replacement = ArrayList<String>()
            replacement.add(lines[csStart])
            for (c in chunks.indices) replacement.add("    uniffiCheckApiChecksums$c()")
            replacement.add("}")
            val partOf = HashMap<String, Int>()
            for ((c, chunk) in chunks.withIndex()) {
                replacement.add("private fun uniffiCheckApiChecksums$c() {")
                replacement.add("    val lib = loadIndirect<IntegrityCheckingUniffiLibPart$c>(\"$component\")")
                for (check in chunk) {
                    replacement.addAll(check)
                    partOf[checked.find(check[0])!!.groupValues[1]] = c
                }
                replacement.add("}")
            }
            check(csStart > icStart)
            for (k in csStart..csEnd) lines.removeAt(csStart)
            lines.addAll(csStart, replacement)
            // Then the interface.
            val (icEnd, kept, moved) = splitInterface(icStart) { it in partOf }
            val ifaces = ArrayList<String>()
            ifaces.add(lines[icStart]); ifaces.addAll(kept); ifaces.add("}")
            for (c in chunks.indices) {
                ifaces.add("internal interface IntegrityCheckingUniffiLibPart$c : Library {")
                for ((name, decl) in moved) if (partOf[name] == c) ifaces.addAll(decl)
                ifaces.add("}")
            }
            for (k in icStart..icEnd) lines.removeAt(icStart)
            lines.addAll(icStart, ifaces)
        }
    }
    println("fixup: split the API checksum checks and their JNA interface into $checksumChunks part(s)" +
        (if (checksumChunks == 0) " (nothing - bindings did not need fixing)" else ""))

    var libParts = 0
    val libStart = lines.indexOfFirst { it.startsWith("internal interface UniffiLib : Library {") }
    if (libStart >= 0 && component != null) {
        val movable = Regex("""^uniffi_\w+_fn_(method|constructor|free|clone|func)_""")
        val (libEnd, kept, moved) = splitInterface(libStart) { movable.containsMatchIn(it) }
        if (moved.sumOf { weight(it.second) } > budget) {
            val partOf = HashMap<String, Int>()
            val chunks = chunkByWeight(moved) { weight(it.second) }
            libParts = chunks.size
            val replacement = ArrayList<String>()
            replacement.add(lines[libStart])
            replacement.addAll(kept)
            replacement.add("}")
            for ((c, chunk) in chunks.withIndex()) {
                replacement.add("")
                replacement.add("internal interface UniffiLibPart$c : Library {")
                replacement.add("    companion object {")
                replacement.add("        internal val INSTANCE: UniffiLibPart$c by lazy {")
                replacement.add("            UniffiLib.INSTANCE")
                replacement.add("            loadIndirect<UniffiLibPart$c>(\"$component\")")
                replacement.add("        }")
                replacement.add("    }")
                for ((name, decl) in chunk) { partOf[name] = c; replacement.addAll(decl) }
                replacement.add("}")
            }
            for (k in libStart..libEnd) lines.removeAt(libStart)
            lines.addAll(libStart, replacement)
            val call = Regex("""UniffiLib\.INSTANCE\.(\w+)\(""")
            for (idx in lines.indices) {
                if (!lines[idx].contains("UniffiLib.INSTANCE.")) continue
                lines[idx] = call.replace(lines[idx]) { mr ->
                    val part = partOf[mr.groupValues[1]]
                    if (part == null) mr.value else "UniffiLibPart$part.INSTANCE.${mr.groupValues[1]}("
                }
            }
        }
        println("fixup: UniffiLib: " + (if (libParts == 0) "left alone (bindings did not need fixing)"
            else "moved ${moved.size} FFI functions into $libParts further JNA interfaces (${kept.count { funStart.containsMatchIn(it) }} stay)"))
    }

    File(args[1]).writeText(lines.joinToString("\n", postfix = "\n"))
    println("fixup: renamed ${renamed.size} method(s) clashing with java.lang.Object finals: " +
        (if (renamed.isEmpty()) "(nothing - bindings did not need fixing)" else renamed.joinToString(", ")))
    println("fixup: qualified $fieldFixes shadowed variant field type(s) and $selfFixes self-named variant reference(s) in: " +
        (if (touched.isEmpty()) "(nothing - bindings did not need fixing)" else touched.joinToString(", ")))
    println("fixup: made the companion object of ${companionFixed.size} error object(s) with constructors an error handler: " +
        (if (companionFixed.isEmpty()) "(nothing - bindings did not need fixing)" else companionFixed.joinToString(", ")))
}
