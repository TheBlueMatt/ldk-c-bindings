// Build-side repairs for what uniffi-bindgen's Kotlin backend (0.29.5) generates for this crate,
// which as generated neither compiles nor - once it does - loads: at this API size two pieces of
// the generated code exceed the JVM's limit of 64KB of bytecode per method. Both are described
// where they are repaired below. The tool knows nothing about specific types: it works from the
// shape of the generated code alone, reports what it changed, and leaves alone output which does
// not have a given problem (so it can stay in the build once uniffi splits these itself).
//
// Before repairing anything it *checks* the generated code for four naming problems which the
// bindings generator (c-bindings-gen/src/uniffi_gen.rs, see "Names" in lightning-uniffi/README.md)
// avoids by how it names things, and which this tool used to repair:
//
//  1. an enum variant named like a type used by a field of the same enum: uniffi emits type names
//     inside `sealed class` bodies unqualified, where a variant's nested class hides any top-level
//     type of the same name, so `sealed class OffersMessage { data class InvoiceRequest(val v1:
//     InvoiceRequest) ... }` declares a field of the variant's *own* type;
//  2. an enum (in practice: an error) with a variant of its own name, which is its own supertype
//     (`sealed class ReplayEvent : Exception() { class ReplayEvent() : ReplayEvent() ... }`);
//  3. an object used as an error which has named constructors: uniffi's object template then
//     emits a plain `companion object { ...constructors... }` instead of the
//     `UniffiRustCallStatusErrorHandler` which lifts the error;
//  4. a method named like one every object on the JVM, or every object of uniffi's, already has
//     (`wait()`, `notify()`, `finalize()`, `toString()`, `destroy()`, ...).
//
// kotlinc rejects most of these by itself, but with errors far from the cause, and it accepts a
// method named `finalize()` (which the garbage collector then calls). If a regenerated library
// has any of them again this tool says which, where, and fails - the fix belongs in the generator.
//
// Usage: FixupBindingsKt <in.kt> <out.kt>

import java.io.File
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    require(args.size == 2) { "usage: FixupBindingsKt <in.kt> <out.kt>" }
    val lines = File(args[0]).readLines().toMutableList()
    val topLevelDecl = Regex("""^(?:public |open |sealed |data |enum |internal |private )*(?:class|interface|object|fun|typealias) """)

    // Checks 1 and 2: the variants of every sealed class against its own name, the types of all
    // of its variants' fields, and what else uniffi declares or names unqualified in its body.
    val sealedStart = Regex("""^sealed class (\w+)""")
    val nestedDecl = Regex("""^\s+(?:data )?(?:class|object) (\w+)""")
    val fieldDecl = Regex("""^\s+val `?\w+`?: (.*)$""")
    val scopeNames = setOf("Companion", "ErrorHandler", "Disposable")
    val hidingVariants = sortedSetOf<String>()
    val selfNamedVariants = sortedSetOf<String>()
    var sealedClasses = 0
    var i = 0
    while (i < lines.size) {
        val m = sealedStart.find(lines[i])
        if (m == null) { i++; continue }
        sealedClasses++
        val outer = m.groupValues[1]
        var end = i + 1
        while (end < lines.size && lines[end] != "}") end++
        val nested = HashSet<String>()
        for (j in i + 1 until end) nestedDecl.find(lines[j])?.let { nested.add(it.groupValues[1]) }
        if (outer in nested) selfNamedVariants.add("$outer.$outer")
        for (name in nested) if (name in scopeNames) hidingVariants.add("$outer.$name (hides uniffi's own `$name` in the enum's class)")
        if (nested.isNotEmpty()) {
            val nestedRef = Regex("""(?<![.\w`])(""" + nested.joinToString("|") { Regex.escape(it) } + """)(?![\w`(])""")
            for (j in i + 1 until end) {
                val f = fieldDecl.find(lines[j]) ?: continue
                // Only the field's type, not a trailing `) : Supertype() {` on the same line.
                val rest = f.groupValues[1]
                val cut = rest.indexOf(") : ")
                val type = if (cut >= 0) rest.substring(0, cut) else rest
                for (hit in nestedRef.findAll(type)) hidingVariants.add("$outer.${hit.value} (hides the type `${hit.value}` of a field: `${lines[j].trim()}`)")
            }
        }
        i = end + 1
    }

    // Check 3: objects used as errors (`open class X : kotlin.Exception, ...`) must have the error
    // handler for a companion. (Method bodies contain unindented `}` lines, so a class extends to
    // the next top-level declaration rather than to the first such line.)
    val errorObject = Regex("""^open class (\w+) : kotlin\.Exception, """)
    val errorObjectsWithConstructors = sortedSetOf<String>()
    var errorObjects = 0
    i = 0
    while (i < lines.size) {
        val m = errorObject.find(lines[i])
        if (m == null) { i++; continue }
        errorObjects++
        var end = i + 1
        while (end < lines.size && !topLevelDecl.containsMatchIn(lines[end])) end++
        if ((i + 1 until end).none { lines[it].contains("companion object ErrorHandler : UniffiRustCallStatusErrorHandler<") })
            errorObjectsWithConstructors.add(m.groupValues[1])
        i = end + 1
    }

    // Check 4: exported functions (uniffi writes their names in backticks, its own members
    // without) named like a method every object already has. For the members of classes
    // (`override fun`) and interfaces (no body): the final methods of `java.lang.Object` (an
    // "accidental override" to kotlinc; they return nothing, and the JVM tells methods apart by
    // return type too), its finalizer (accepted by kotlinc - and then run by the garbage
    // collector), the members of `kotlin.Any`, and the members uniffi gives every object. For
    // functions with a body which are no overrides (top-level functions, and constructors, which
    // live in companion objects): the `java.lang.Object` finals if they return nothing (top-level
    // functions are static methods of one class) and the members of `kotlin.Any` (which companion
    // objects have).
    val exportedFun = Regex("""(override )?fun `(\w+)`\(([^)]*)\)(.*)$""")
    val waitArgs = Regex("""^`\w+`: kotlin\.Long(, `\w+`: kotlin\.Int)?$""")
    val reservedMethods = sortedSetOf<String>()
    var currentDecl = ""
    val declName = Regex("""^(?:public |open |sealed |data |enum )*(?:class|interface) (\w+)""")
    for ((idx, line) in lines.withIndex()) {
        declName.find(line)?.let { currentDecl = it.groupValues[1] }
        val f = exportedFun.find(line) ?: continue
        val (override, name, fnArgs, rest) = f.destructured
        val noArgs = fnArgs.isBlank()
        val returnsNothing = !rest.trimStart().startsWith(":")
        val hasBody = rest.trimEnd().endsWith("{") || lines.getOrElse(idx + 1) { "" }.trim() == "="
        val member = override.isNotEmpty() || !hasBody
        val clash = when (name) {
            "wait" -> returnsNothing && (noArgs || waitArgs.matches(fnArgs))
            "notify", "notifyAll" -> returnsNothing && noArgs
            "finalize" -> member && returnsNothing && noArgs
            "toString", "hashCode" -> noArgs
            "destroy", "close", "uniffiClonePointer" -> member && noArgs
            else -> false
        }
        if (clash) reservedMethods.add("${if (member) "$currentDecl." else ""}$name($fnArgs)")
    }

    println("check: ${hidingVariants.size} enum variant(s) hiding a type their enum uses, ${selfNamedVariants.size} named like their enum ($sealedClasses sealed classes checked)")
    println("check: ${errorObjectsWithConstructors.size} error object(s) with named constructors ($errorObjects error objects checked)")
    println("check: ${reservedMethods.size} method(s) named like one every JVM or uniffi object already has")
    val problems = ArrayList<String>()
    hidingVariants.mapTo(problems) { "variant hides a type inside its enum's class: $it" }
    selfNamedVariants.mapTo(problems) { "variant is named like its enum, and would be its own supertype: $it" }
    errorObjectsWithConstructors.mapTo(problems) { "object used as an error has named constructors, so no error handler: $it" }
    reservedMethods.mapTo(problems) { "method cannot be declared (or, for finalize(), must not be) on the JVM: $it" }
    if (problems.isNotEmpty()) {
        System.err.println("FixupBindings: the generated bindings have ${problems.size} naming problem(s) which the bindings generator is")
        System.err.println("meant to avoid (see \"Names\" in lightning-uniffi/README.md and the name tables at the top of")
        System.err.println("c-bindings-gen/src/uniffi_gen.rs). They are not repaired here:")
        for (p in problems) System.err.println("  * $p")
        exitProcess(1)
    }

    // First repair: `uniffiCheckApiChecksums` is one function with one `if` per exported
    // function/method/constructor. With thousands of them its bytecode exceeds the JVM's 64KB
    // per-method limit ("Method too large"), failing compilation.
    //
    // Second repair, of the only problem which shows at run time rather than at compile time: JNA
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
}
