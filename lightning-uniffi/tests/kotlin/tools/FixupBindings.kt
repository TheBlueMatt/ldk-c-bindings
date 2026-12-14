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
// Finally it *hardens* three spots of uniffi's Kotlin glue through which ordinary Kotlin code
// otherwise reaches undefined behaviour in native code (see hardenGlue near the end of this file),
// and makes threads started by native code stay attached to the JVM, as daemons, instead of being
// attached and detached around every callback (see keepNativeThreadsAttached at the end).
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

    hardenGlue(lines)
    keepNativeThreadsAttached(lines)

    File(args[1]).writeText(lines.joinToString("\n", postfix = "\n"))
}

/** A shape the hardening below relies on is not there: stop, rather than ship unprotected bindings. */
private fun glueChanged(what: String): Nothing {
    System.err.println("FixupBindings: the generated Kotlin glue no longer has the shape this tool rewrites: $what")
    System.err.println("(a uniffi upgrade? Check whether uniffi now does this itself, and update or remove the rewrite in")
    System.err.println("hardenGlue or keepNativeThreadsAttached.)")
    exitProcess(1)
}

// Three holes in uniffi 0.29.5's Kotlin glue through which ordinary Kotlin code reaches undefined
// behaviour in native code. Each is closed by a rewrite of one fixed shape of generated text,
// counted and cross-checked: if a shape is missing or occurs an unexpected number of times the
// build fails, so that an upgrade of uniffi cannot silently drop the protection.
//
//  A. A destroyed object passed as an *argument*. A method called on a destroyed (`destroy()`ed,
//     `close()`d, used after `use {}`) object throws IllegalStateException, because every method
//     goes through `callWithPointer`, which checks the object's call counter. But an object passed
//     to something else is lowered by `FfiConverterTypeX.lower`, which is
//         return value.uniffiClonePointer()
//     - a native call on the stored pointer with no check: native code increments the reference
//     count of freed memory (observed: the call never returns; it may as well corrupt the heap).
//     The rewrite lowers through `callWithPointer` as well:
//         value.callWithPointer { it }
//     which performs the same check (and throws the same exception), holds the object's call
//     counter for the duration - so a concurrent `destroy()` is deferred exactly as for a method
//     call - and hands back the same thing as before: a cloned (+1) pointer for native code to own.
//
//  B. The collector freeing an object while it is being passed. Nothing in the glue keeps a
//     Kotlin wrapper reachable between reading its `pointer` field and native code cloning that
//     pointer: if the wrapper's last use is being passed as an argument (`f(Foo(..))`, or a local
//     never used again), the JIT may treat it as dead once the field is read, a collection may
//     run, and uniffi's Cleaner thread may free the native object before the clone happens. That
//     is the situation `java.lang.ref.Reference.reachabilityFence` exists for (see its
//     documentation, and JLS 12.6.2 on optimizations which make objects unreachable early), and
//     the rewrite uses it: `lower` fences `value` after the clone, and `callWithPointer` fences
//     `this` in its `finally` (it reads `this.callCounter` there already, which in practice kept
//     receivers alive, but a read of a final field is not a guarantee the JIT has to honour).
//     Once native code has cloned the pointer it owns a reference of its own, so the wrapper is
//     free to go from then on.
//
//  C. A `java.lang.Error` thrown by a Kotlin trait implementation. The callback glue is
//         try { writeReturn(makeCall()) } catch (e: kotlin.Exception) { ...report to native code... }
//     and an Error is not an Exception: `TODO()` (kotlin.NotImplementedError), a failed `assert`,
//     StackOverflowError, OutOfMemoryError, NoClassDefFoundError... leave the callback through
//     JNA, which logs them and returns to native code with the call status still "success" and no
//     return value written (observed: a void callback silently "succeeds", an integer one returns
//     0, one returning an object leaves native code with a null handle: SIGSEGV). The rewrite
//     widens both catch clauses to `kotlin.Throwable`, so that these become what the bindings
//     document for any unexpected exception: a panic inside the native call, surfacing as an
//     InternalException to whoever made the outermost call. Describing the throwable for native
//     code (`e.toString()`, lowered as a string) can itself fail after a stack overflow or when
//     out of memory, so that is guarded: the failure status is set first, and the description
//     falls back to an empty buffer.
private fun hardenGlue(lines: MutableList<String>) {
    val fence = "java.lang.ref.Reference.reachabilityFence"

    // --- A + B: FfiConverterTypeX.lower
    val lowerDecl = Regex("""^    override fun lower\(value: ([\w.]+)\): Pointer \{$""")
    val objectClasses = lines.count { it == "    fun uniffiClonePointer(): Pointer {" }
    var lowered = 0
    var callbackLowers = 0
    for (i in lines.indices) {
        if (!lowerDecl.matches(lines[i])) continue
        when (lines[i + 1]) {
            "        return value.uniffiClonePointer()" -> {
                if (lines[i + 2] != "    }") glueChanged("lower() at line ${i + 1} has more in it than a clone of the pointer")
                lines[i + 1] = "        try { return value.callWithPointer { it } } finally { $fence(value) }"
                lowered++
            }
            "        return Pointer(handleMap.insert(value))" -> callbackLowers++   // a Kotlin implementation: no native pointer involved
            else -> glueChanged("lower() at line ${i + 1} is neither a pointer clone nor a handle-map insert: `${lines[i + 1].trim()}`")
        }
    }
    if (lowered == 0 || lowered + callbackLowers != objectClasses)
        glueChanged("$objectClasses classes hold a native pointer, but $lowered + $callbackLowers lower() functions were recognised")
    if (lines.any { it.contains("value.uniffiClonePointer()") }) glueChanged("an unchecked `value.uniffiClonePointer()` is left")

    // --- B: callWithPointer
    var fenced = 0
    for (i in lines.indices) {
        if (lines[i] != "            return block(this.uniffiClonePointer())") continue
        if (lines[i - 1] != "        try {" || lines[i + 1] != "        } finally {") glueChanged("callWithPointer's body at line ${i + 1}")
        lines[i + 1] = "        } finally {\n            $fence(this)"
        fenced++
    }
    val callWithPointers = lines.count { it == "    internal inline fun <R> callWithPointer(block: (ptr: Pointer) -> R): R {" }
    if (fenced == 0 || fenced != callWithPointers || fenced != objectClasses)
        glueChanged("$objectClasses classes hold a native pointer and $callWithPointers have a callWithPointer, of which $fenced were recognised")
    // Whatever else clones the stored pointer would be another unchecked path.
    val otherClones = lines.count { it.contains("uniffiClonePointer()") } - objectClasses - fenced
    if (otherClones != 0) glueChanged("$otherClones use(s) of uniffiClonePointer() outside callWithPointer")

    // --- C: the callback glue
    val glueFns = lines.withIndex().filter { it.value.startsWith("internal inline fun") && it.value.contains("uniffiTraitInterfaceCall") }
    val names = glueFns.map { Regex("""uniffiTraitInterfaceCall\w*""").find(it.value)!!.value }
    if (names != listOf("uniffiTraitInterfaceCall", "uniffiTraitInterfaceCallWithError")) glueChanged("the callback glue functions are $names")
    var widened = 0
    var guarded = 0
    for ((start, _) in glueFns) {
        var end = start + 1
        while (lines[end] != "}") end++
        var catches = 0
        for (i in start..end) {
            if (lines[i].contains("catch")) {
                if (lines[i] != "    } catch(e: kotlin.Exception) {") glueChanged("a catch clause of the callback glue at line ${i + 1}: `${lines[i].trim()}`")
                lines[i] = "    } catch(e: kotlin.Throwable) {"
                catches++; widened++
            }
            if (lines[i].trim() == "callStatus.error_buf = FfiConverterString.lower(e.toString())") {
                lines[i] = lines[i].substringBefore("callStatus") +
                    "callStatus.error_buf = try { FfiConverterString.lower(e.toString()) } catch (e2: kotlin.Throwable) { RustBuffer.ByValue() }"
                guarded++
            }
        }
        if (catches != 1) glueChanged("$catches catch clauses in the callback glue function at line ${start + 1}")
        // The failure status must be set before anything which can fail again.
        val codeAt = (start..end).first { lines[it].contains("callStatus.code = UNIFFI_CALL_UNEXPECTED_ERROR") }
        if (!lines[codeAt + 1].contains("callStatus.error_buf = try {")) glueChanged("the unexpected-error branch at line ${codeAt + 1}")
    }
    if (widened != 2 || guarded != 2) glueChanged("$widened catch clauses widened, $guarded error descriptions guarded (2 and 2 expected)")
    if (lines.any { it.contains("catch(e: kotlin.Exception)") }) glueChanged("a `catch(e: kotlin.Exception)` is left")

    println("harden: $lowered object lower() functions now refuse destroyed objects and fence their argument ($callbackLowers callback-interface lowers need neither)")
    println("harden: $fenced callWithPointer functions fence their receiver")
    println("harden: $widened callback glue functions catch every Throwable ($guarded error descriptions guarded)")
}

// Threads which native code starts (the BackgroundProcessor's) and on which it calls Kotlin trait
// implementations. The JVM does not know such a thread, so JNA attaches it for the callback - and,
// left to itself, detaches it again when the callback returns (native/callback.c,
// dispatch_callback, in JNA 5.19.1): a Java thread is created and torn down around every single
// callback. Worse, the decision to detach is kept per thread, not per callback, so a callback made
// from inside another one on such a thread (a Kotlin implementation calling native code which
// calls a Kotlin implementation: `persistGetAndClearCompletedUpdatesDefault(this)`, or a
// `SocketDescriptor.eq` asking the other descriptor for its `hash()`) tries to detach as well,
// which the JVM refuses while Java frames are on the stack, and JNA prints
//     JNA: could not detach thread
// to stderr - once per nested callback.
//
// What a callback does on a thread it has to attach is a property of the callback object, set
// with `Native.setCallbackThreadInitializer` and consulted by JNA only when it attaches a thread.
// The rewrite gives every callback of every callback interface the same initializer: attach as a
// daemon, do not detach on return. So
//   * a native thread is attached once, by its first callback, and stays attached until it exits,
//     when JNA's thread-local destructor detaches it (callback.c, dispose_thread_data);
//   * it is a daemon thread, so it never keeps the JVM from exiting - which a thread merely left
//     attached (`Native.detach(false)` called from inside a callback, the usual advice) does, for
//     as long as it runs;
//   * nothing is added to the callbacks themselves: no lock, no lookup, no call. JNA looks the
//     initializer up when it attaches a thread, once per native thread;
//   * threads the JVM knows already - its own, and those an application attached itself - are not
//     touched at all: JNA never consults the initializer for them.
//
// JNA notes that a callback has an initializer when it first turns the callback into a function
// pointer, which for these is when their vtable structure is written for the `init_callback_vtable`
// call in `register()`. The initializer is therefore set at the top of `register()`, and the tool
// checks that this is the first and only place each vtable is handed to native code.
private fun keepNativeThreadsAttached(lines: MutableList<String>) {
    val callbackTypes = lines.mapNotNull { Regex("""^internal interface (\w+) : com\.sun\.jna\.Callback \{$""").find(it)?.groupValues?.get(1) }.toSet()
    if (callbackTypes.isEmpty()) glueChanged("no `internal interface X : com.sun.jna.Callback` declarations")
    val anyObject = Regex("""^\s*(?:internal |private |public )?object (`?\w+`?)\s*: ?(\w+)""")
    val allCallbackObjects = lines.count { l -> anyObject.find(l)?.let { it.groupValues[2] in callbackTypes } ?: false }

    val blockStart = Regex("""^internal object (uniffiCallbackInterface\w+) \{$""")
    val callbackObject = Regex("""^    internal object (`?\w+`?): (\w+) \{$""")
    val vtableStart = Regex("""^    internal var vtable = (\w+)\.UniffiByValue\($""")
    val vtableEntry = Regex("""^        (`?\w+`?),$""")
    val initCall = Regex("""^        lib\.\w+_init_callback_vtable_\w+\(vtable\)$""")
    var interfaces = 0
    var callbacks = 0
    var i = 0
    while (i < lines.size) {
        val name = blockStart.find(lines[i])?.groupValues?.get(1)
        if (name == null) { i++; continue }
        var end = i + 1
        while (lines[end] != "}") end++
        val objects = (i..end).mapNotNull { callbackObject.find(lines[it]) }.map { it.groupValues[1] to it.groupValues[2] }
        objects.firstOrNull { it.second !in callbackTypes }?.let { glueChanged("$name.${it.first} is a ${it.second}, which is not a com.sun.jna.Callback") }
        val vtableAt = (i..end).filter { vtableStart.matches(lines[it]) }
        if (vtableAt.size != 1) glueChanged("$name declares ${vtableAt.size} vtables")
        val entries = ArrayList<String>()
        var j = vtableAt[0] + 1
        while (lines[j] != "    )") { entries.add(vtableEntry.find(lines[j])?.groupValues?.get(1) ?: glueChanged("vtable entry of $name at line ${j + 1}: `${lines[j].trim()}`")); j++ }
        if (entries.isEmpty() || entries != objects.map { it.first }) glueChanged("$name's vtable holds $entries but its callback objects are ${objects.map { it.first }}")
        val registerAt = (i..end).filter { lines[it] == "    internal fun register(lib: UniffiLib) {" }
        if (registerAt.size != 1 || !initCall.matches(lines[registerAt[0] + 1]) || lines[registerAt[0] + 2] != "    }")
            glueChanged("$name.register() is not a single init_callback_vtable call")
        // The vtable must reach native code in register(), and nowhere before it.
        val vtableUses = (i..end).count { Regex("""\bvtable\b""").containsMatchIn(lines[it]) }
        if (vtableUses != 2) glueChanged("$name uses its vtable in $vtableUses places (its declaration and register() expected)")
        lines[registerAt[0]] = lines[registerAt[0]] + "\n        uniffiKeepNativeThreadsAttached(${entries.joinToString(", ")})"
        interfaces++
        callbacks += entries.size
        i = end + 1
    }
    val initCalls = lines.count { Regex("""^\s*lib\.\w+_init_callback_vtable_\w+\(""").containsMatchIn(it) }
    if (interfaces == 0 || interfaces != initCalls) glueChanged("$initCalls init_callback_vtable calls, of which $interfaces are in a register() of the expected shape")
    if (callbacks != allCallbackObjects) glueChanged("$allCallbackObjects objects implement a JNA callback, of which $callbacks are in a registered vtable")
    if (lines.any { it.contains("setCallbackThreadInitializer") || it.contains("Native.detach(") }) glueChanged("the generated code sets callback thread options itself now")

    val anchor = lines.indexOfFirst { it.startsWith("internal inline fun") && it.contains("uniffiTraitInterfaceCall(") }
    if (anchor < 0) glueChanged("the callback glue function uniffiTraitInterfaceCall")
    lines.add(anchor, listOf(
        "// Added by FixupBindings (keepNativeThreadsAttached): a thread which native code started is attached",
        "// to the JVM by its first callback - as a daemon, so that it cannot keep the JVM from exiting - and",
        "// stays attached until it exits, instead of being attached and detached around every callback.",
        "internal object UniffiNativeThreadInitializer : com.sun.jna.CallbackThreadInitializer(true, false)",
        "internal fun uniffiKeepNativeThreadsAttached(vararg callbacks: com.sun.jna.Callback) {",
        "    for (callback in callbacks) com.sun.jna.Native.setCallbackThreadInitializer(callback, UniffiNativeThreadInitializer)",
        "}",
        "").joinToString("\n"))
    println("threads: $callbacks callbacks of $interfaces callback interfaces attach native threads once, as daemons, and leave them attached")
}
