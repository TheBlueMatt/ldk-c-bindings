// A minimal test harness: a registry of named tests, each either enabled, expected to fail (a
// known bindings bug - the test is run, and *passing* is reported as a failure so that the marker
// gets removed), or disabled (a scenario the bindings cannot express at all - never run).
package ldktest

import java.lang.ref.WeakReference

/**
 * A failed check. Deliberately an `Exception` and not an `Error` (as `AssertionError` would be):
 * uniffi's Kotlin callback glue only catches `kotlin.Exception`, so an `Error` thrown inside a
 * trait implementation called from native code is swallowed (see errors/error-thrown-by-a-callback-*).
 * Every failure is also recorded, so that one raised on some other thread, or converted into a
 * native panic on the way, still fails the test it happened in.
 */
class CheckFailed(msg: String) : RuntimeException(msg) {
    init { Failures.checks.add(this) }
}

object Failures {
    /** Every CheckFailed constructed during the current test. */
    val checks = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
    /** Throwables which escaped a Kotlin callback into JNA (which logs and otherwise ignores them). */
    val escapedCallbacks = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
    /** Set by a test which provokes escaping throwables on purpose. */
    @Volatile var expectEscapes = false
    fun install() {
        com.sun.jna.Native.setCallbackExceptionHandler { _, e -> escapedCallbacks.add(e); if (!expectEscapes) { System.err.println("Throwable escaped a callback into JNA: $e") } }
    }
    fun reset() { checks.clear(); escapedCallbacks.clear(); expectEscapes = false }
}

fun check(cond: Boolean, msg: () -> String = { "check failed" }) {
    if (!cond) throw CheckFailed(msg())
}

fun <T> checkEq(actual: T, expected: T, what: String = "value") {
    val same = if (actual is ByteArray && expected is ByteArray) actual.contentEquals(expected) else actual == expected
    if (!same) throw CheckFailed("$what: expected ${show(expected)} but got ${show(actual)}")
}

fun show(v: Any?): String = when (v) {
    is ByteArray -> v.hex()
    else -> v.toString()
}

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
fun String.unhex(): ByteArray = ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** Runs `block`, which must throw an `E`; returns the exception for further checks. */
inline fun <reified E : Throwable> expectThrows(what: String, block: () -> Any?): E {
    val res = try {
        block()
    } catch (e: Throwable) {
        if (e is E) return e
        throw CheckFailed("$what: expected ${E::class.simpleName} but got ${e::class.qualifiedName}: ${e.message}")
    }
    throw CheckFailed("$what: expected ${E::class.simpleName} but it returned ${show(res)}")
}

/** Polls `cond` until it holds, failing after `timeoutMs`. */
fun waitFor(what: String, timeoutMs: Long = 20_000, cond: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (!cond()) {
        if (System.currentTimeMillis() > deadline) throw CheckFailed("timed out waiting for $what")
        Thread.sleep(2)
    }
}

object Gc {
    /** One round of "really collect": a GC request plus some allocation pressure. */
    fun collect() {
        System.gc()
        var sink = 0
        repeat(64) { sink += ByteArray(64 * 1024).size }
        System.gc()
        if (sink < 0) println(sink)
        Thread.sleep(5)
    }

    /** Collects until every reference is cleared; returns whether that happened in time. */
    fun awaitCleared(refs: Collection<WeakReference<*>>, timeoutMs: Long = 5_000): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            collect()
            if (refs.all { it.get() == null }) return true
            if (System.currentTimeMillis() > deadline) return false
        }
    }
    fun awaitCleared(ref: WeakReference<*>, timeoutMs: Long = 5_000) = awaitCleared(listOf(ref), timeoutMs)

    /** Collects for `forMs` and reports whether the reference survived throughout. */
    fun staysAlive(ref: WeakReference<*>, forMs: Long = 400): Boolean {
        val deadline = System.currentTimeMillis() + forMs
        while (System.currentTimeMillis() < deadline) {
            collect()
            if (ref.get() == null) return false
        }
        return true
    }

    /**
     * A thread doing nothing but requesting collections, like the old Java test's "Test GC
     * Thread": anything native code still uses but no Kotlin reference keeps alive gets every
     * chance of being collected (and its native side freed by uniffi's Cleaner) mid-flow.
     */
    class Hammer : AutoCloseable {
        @Volatile private var stop = false
        @Volatile var rounds = 0L
        private val thread = Thread({
            while (!stop) {
                System.gc()
                rounds++
                try { Thread.sleep(4) } catch (e: InterruptedException) { break }
            }
        }, "GC hammer").apply { isDaemon = true; start() }
        override fun close() { stop = true; thread.interrupt(); thread.join() }
    }
}

sealed class Status {
    object Enabled : Status()
    /** Run; must fail. `reason` names the bindings bug/gap. */
    class ExpectedFailure(val reason: String) : Status()
    /** Not run: the scenario cannot be expressed with (or would crash) the bindings. */
    class Disabled(val reason: String) : Status()
}

class TestCase(val name: String, val status: Status, val body: () -> Unit)

object Registry {
    val tests = ArrayList<TestCase>()
    private var group = ""

    fun group(name: String, block: () -> Unit) { val prev = group; group = full(name); block(); group = prev }
    private fun full(name: String) = if (group.isEmpty()) name else "$group/$name"

    fun test(name: String, body: () -> Unit) { tests.add(TestCase(full(name), Status.Enabled, body)) }
    fun xfail(name: String, reason: String, body: () -> Unit) { tests.add(TestCase(full(name), Status.ExpectedFailure(reason), body)) }
    fun disabled(name: String, reason: String, body: () -> Unit = {}) { tests.add(TestCase(full(name), Status.Disabled(reason), body)) }
}

/** Verbose progress output from inside tests (`--verbose`). */
object Log {
    @Volatile var verbose = false
    @Volatile var ldkLogs = false
    fun v(msg: () -> String) { if (verbose) println("      " + msg()) }
}

fun runTests(args: Array<String>): Int {
    val filters = args.filter { !it.startsWith("--") }
    val listOnly = "--list" in args
    Log.verbose = "--verbose" in args
    Log.ldkLogs = "--ldk-logs" in args
    val selected = Registry.tests.filter { t -> filters.isEmpty() || filters.any { t.name.contains(it) } }
    if (listOnly) {
        for (t in selected) println(t.name + when (val s = t.status) {
            is Status.Enabled -> ""
            is Status.ExpectedFailure -> "  [expected to fail: ${s.reason}]"
            is Status.Disabled -> "  [disabled: ${s.reason}]"
        })
        return 0
    }
    Failures.install()
    var pass = 0; var fail = 0; var xfail = 0; var xpass = 0; var disabled = 0
    val failures = ArrayList<String>()
    val t0 = System.currentTimeMillis()
    for (t in selected) {
        var status = t.status
        if (status is Status.Disabled) {
            if ("--run-disabled" !in args) {
                disabled++
                println("DISABLED  ${t.name}\n            reason: ${status.reason}")
                continue
            }
            // Asked to run it anyway (it may well take the JVM down): report it like a normal test.
            println("RUNNING DISABLED TEST ${t.name}\n            reason it is disabled: ${status.reason}")
            System.out.flush()
            status = Status.Enabled
        }
        val start = System.currentTimeMillis()
        Failures.reset()
        var err = try { t.body(); null } catch (e: Throwable) { e }
        if (err == null) {
            // Passed as far as the test thread could tell: did a check fail elsewhere (a callback
            // on a native thread, or one whose exception became a native panic which was expected)?
            val hidden = Failures.checks.peek() ?: (if (Failures.expectEscapes) null else Failures.escapedCallbacks.peek())
            if (hidden != null) err = RuntimeException("a failure inside a callback or on another thread did not reach the test: $hidden", hidden)
        }
        val ms = System.currentTimeMillis() - start
        when {
            status is Status.Enabled && err == null -> { pass++; println("PASS      ${t.name} (${ms}ms)") }
            status is Status.Enabled -> {
                fail++; failures.add(t.name)
                println("FAIL      ${t.name} (${ms}ms)\n            ${err!!::class.qualifiedName}: ${err.message}")
                if ("--trace" in args) err.printStackTrace(System.out)
                else err.stackTrace.filter { it.className.startsWith("ldktest") }.take(8).forEach { println("              at $it") }
                var cause = err.cause
                while (cause != null) { println("            caused by ${cause::class.qualifiedName}: ${cause.message}"); cause = cause.cause }
            }
            status is Status.ExpectedFailure && err != null -> {
                xfail++
                println("XFAIL     ${t.name} (${ms}ms)\n            known issue: ${status.reason}\n            failed with: ${err::class.simpleName}: ${err.message?.take(300)}")
            }
            else -> {
                xpass++; failures.add(t.name + " (unexpectedly passed)")
                println("XPASS     ${t.name} (${ms}ms)\n            expected to fail (${(status as Status.ExpectedFailure).reason}) but passed: remove the marker")
            }
        }
        System.out.flush()
    }
    println()
    println("RESULT: $pass passed, $fail failed, $xfail failed as expected, $xpass unexpectedly passed, $disabled disabled" +
        " (${selected.size} selected of ${Registry.tests.size}) in ${(System.currentTimeMillis() - t0) / 1000.0}s")
    for (f in failures) println("  FAILED: $f")
    return if (fail == 0 && xpass == 0) 0 else 1
}
