// Checks and measurements about threads started by native code which need a JVM of their own, or
// which only make sense as a comparison between differently built bindings:
//
//   exit        a BackgroundProcessor is still running, and has called Kotlin from its thread,
//               when main() returns: the JVM must exit by itself. run.sh runs this after the
//               test suite and fails if the JVM does not exit promptly.
//   threads N   N BackgroundProcessor start/stop cycles: Java threads started and left, what JNA
//               keeps per thread, time per cycle.
//   bench       callbacks per second on a JVM thread and on a native thread (ROUNDS of each
//               measurement; ONLY those whose description contains the given text).
//   app-thread  LDK used from a native thread which JNA attached for a callback of the
//               application's own, with JNA's default of detaching when that callback returns.
//
// With -Dldktest.detachFalse=1 every Kotlin implementation here calls
// `com.sun.jna.Native.detach(false)` first, which is what applications are usually told to do and
// what this suite's harness did before the fix-up step took care of it. That, and running against
// a bindings jar built without the fix-up's keepNativeThreadsAttached, gives the three columns of
// the README's table.
package ldktest

import com.sun.jna.Native
import uniffi.ldk.*
import java.lang.management.ManagementFactory
import java.util.concurrent.atomic.AtomicLong
import kotlin.system.exitProcess

private val DETACH_FALSE = System.getProperty("ldktest.detachFalse") != null
private fun asApplicationsWereTold() { if (DETACH_FALSE) Native.detach(false) }

/** A node whose Logger - the first thing a BackgroundProcessor's thread calls - does as applications were told, too. */
private fun checkNode() = TestNode(1, NodeConfig(), nativeThreadTestChain(), customize = TestNode.Customize(logger = { inner -> object : Logger {
    override fun log(record: Record) { asApplicationsWereTold(); inner.log(record) }
} }))

/** Kept reachable from a static so that the collector does not stop it behind the exit check's back. */
private var stillRunning: BackgroundProcessor? = null

fun main(args: Array<String>) {
    Failures.install()
    println("bindings: " + (if (runCatching { Class.forName("uniffi.ldk.UniffiNativeThreadInitializer") }.isSuccess) "native threads kept attached by the glue" else "glue as uniffi generates it") +
        (if (DETACH_FALSE) ", implementations call Native.detach(false)" else ""))
    when (args.firstOrNull()) {
        "exit" -> exitCheck()   // (returns: the JVM is to exit by itself)
        "threads" -> { threadsReport(args.getOrNull(1)?.toInt() ?: 200); Runtime.getRuntime().halt(0) }
        "bench" -> { bench(args.getOrNull(1)?.toInt() ?: 5, args.getOrNull(2)); Runtime.getRuntime().halt(0) }
        "app-thread" -> { applicationThread(); Runtime.getRuntime().halt(0) }
        else -> { System.err.println("usage: NativeThreadCheckKt exit | threads [N] | bench [ROUNDS [ONLY]] | app-thread"); exitProcess(2) }
    }
}

private fun exitCheck() {
    val node = checkNode()
    val seen = java.util.concurrent.ConcurrentLinkedQueue<Thread>()
    stillRunning = node.startBackground(ThreadNotingStore(inEveryCallback = ::asApplicationsWereTold)) { _ -> object : EventHandler {
        override fun handleEvent(event: Event) { asApplicationsWereTold(); seen.add(Thread.currentThread()) }
    } }
    for (i in 0 until 3) { queueEvents(node, 1, i); waitFor("event $i to reach the handler") { seen.size > i } }
    Thread.sleep(300)   // (not inside a callback now)
    val thread = seen.last()
    println("the background thread's last callback ran on \"${thread.name}\": daemon=${thread.isDaemon}, still attached=${thread.isAlive}")
    println("non-daemon threads alive: " + Thread.getAllStackTraces().keys.filter { it.isAlive && !it.isDaemon }.map { it.name }.sorted())
    println("MAIN-RETURNS ${System.currentTimeMillis()}")
    System.out.flush()
}

private fun threadsReport(cycles: Int) {
    val node = checkNode()
    val mx = ManagementFactory.getThreadMXBean()
    fun cycle(): ThreadNotingStore { val store = ThreadNotingStore(inEveryCallback = ::asApplicationsWereTold); node.startBackground(store).stop(); return store }
    // What the JVM, JNA and LDK have allocated natively and not freed, and what is live on the Java
    // heap. (Resident memory says little here: it follows how far the collector lets the heap grow.)
    fun inUse(): String {
        repeat(2) { Gc.collect() }
        val malloced = runCatching { Mallinfo2().also { MallocInfo.INSTANCE.mallinfo2(it) }.uordblks shr 20 }.map { "$it MB" }.getOrDefault("? (no glibc mallinfo2)")
        return "$malloced malloc'ed, ${Runtime.getRuntime().let { (it.totalMemory() - it.freeMemory()) shr 20 }} MB on the Java heap"
    }
    repeat(20) { cycle() }
    val inUseBefore = inUse()
    val liveBefore = mx.threadCount; val startedBefore = mx.totalStartedThreadCount
    var writes = 0L
    val t0 = System.nanoTime()
    repeat(cycles) { writes += cycle().writeCalls.get() }
    val ms = (System.nanoTime() - t0) / 1e6 / cycles
    val bookkeeping = jnaDetachBookkeeping().size
    Thread.sleep(500)
    val liveAfter = mx.threadCount
    repeat(3) { Gc.collect() }
    println("$cycles BackgroundProcessor start/stop cycles, %.2f ms each, $writes KVStore writes from their threads".format(ms))
    println("Java threads started: ${mx.totalStartedThreadCount - startedBefore}; live before: $liveBefore, after: $liveAfter, peak: ${mx.peakThreadCount}")
    println("threads in JNA's detach bookkeeping: $bookkeeping after the last cycle, ${jnaDetachBookkeeping().size} after garbage collection")
    println("memory in use: $inUseBefore before; ${inUse()} after")
}

@com.sun.jna.Structure.FieldOrder("arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks", "fsmblks", "uordblks", "fordblks", "keepcost")
class Mallinfo2 : com.sun.jna.Structure() {
    @JvmField var arena = 0L; @JvmField var ordblks = 0L; @JvmField var smblks = 0L; @JvmField var hblks = 0L; @JvmField var hblkhd = 0L
    @JvmField var usmblks = 0L; @JvmField var fsmblks = 0L; @JvmField var uordblks = 0L; @JvmField var fordblks = 0L; @JvmField var keepcost = 0L
}
private interface MallocInfo : com.sun.jna.Library {
    fun mallinfo2(out: Mallinfo2)
    companion object { val INSTANCE: MallocInfo by lazy { Native.load("c", MallocInfo::class.java) } }
}

private object BenchFeeEstimator : FeeEstimator {
    override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt { asApplicationsWereTold(); return 253u }
}

private class BenchEventHandler : EventHandler {
    @Volatile var count = 0; @Volatile var first = 0L; @Volatile var last = 0L
    override fun handleEvent(event: Event) {
        asApplicationsWereTold()
        val now = System.nanoTime()
        if (count == 0) first = now
        last = now; count++
    }
}

private fun stats(what: String, perSecond: List<Double>) {
    val s = perSecond.sorted()
    println("%-58s median %,10.0f /s   (min %,10.0f, max %,10.0f; %.2f us each)".format(what, s[s.size / 2], s.first(), s.last(), 1e6 / s[s.size / 2]))
}

private fun bench(rounds: Int, only: String?) {
    fun measure(what: String, perSecond: () -> List<Double>) { if (only == null || what.contains(only)) stats(what, perSecond()) }
    println("load average before: " + runCatching { java.io.File("/proc/loadavg").readText().trim() }.getOrDefault("?") + ", processors: " + Runtime.getRuntime().availableProcessors())
    val fee = AnyFeeEstimator(BenchFeeEstimator)
    /** Kotlin -> native -> Kotlin, for about `seconds`: calls per second. */
    fun feeCalls(seconds: Double): Double {
        var n = 0L; var sum = 0u
        val t0 = System.nanoTime()
        while (System.nanoTime() - t0 < seconds * 1e9) { repeat(2_000) { sum += fee.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE) }; n += 2_000 }
        check(sum != 0u)
        return n / ((System.nanoTime() - t0) / 1e9)
    }
    feeCalls(2.0)   // (warm-up)
    measure("FeeEstimator call and callback, JVM thread") { (0 until rounds).map { feeCalls(1.0) } }

    val node = checkNode()
    measure("the same from inside a callback on a native thread") {
        val nested = ArrayList<Double>()
        onBackgroundThread(node, inEveryCallback = ::asApplicationsWereTold) { feeCalls(1.0); repeat(rounds) { nested.add(feeCalls(1.0)) } }
        nested
    }

    // Events: one callback each, made by native code in a loop - from a call of ours, and from the background thread.
    val perRound = 10_000
    fun drainOnJvmThread(): Double {
        val handler = BenchEventHandler()
        node.cm.asEventsProvider().processPendingEvents(AnyEventHandler(handler))
        checkEq(handler.count, perRound, "events handled")
        return (perRound - 1) / ((handler.last - handler.first) / 1e9)
    }
    fun drainOnNativeThread(): Double {
        val handler = BenchEventHandler()
        val bp = node.startBackground(ThreadNotingStore(inEveryCallback = ::asApplicationsWereTold)) { _ -> handler }
        waitFor("the background thread to handle the events", 120_000) { handler.count >= perRound }
        bp.stop()
        checkEq(handler.count, perRound, "events handled")
        return (perRound - 1) / ((handler.last - handler.first) / 1e9)
    }
    var id = 0
    fun queue() { queueEvents(node, perRound, id); id += perRound }
    queue(); drainOnJvmThread(); queue(); drainOnNativeThread()   // (warm-up)
    measure("EventHandler callbacks in a row, JVM thread") { (0 until rounds).map { queue(); drainOnJvmThread() } }
    measure("EventHandler callbacks in a row, native thread") { (0 until rounds).map { queue(); drainOnNativeThread() } }
    println("load average after: " + runCatching { java.io.File("/proc/loadavg").readText().trim() }.getOrDefault("?"))
}

private fun applicationThread() {
    val inside = ArrayList<String>()
    val thread = runOnApplicationNativeThread(null) {
        val me = Thread.currentThread()
        val threads = ArrayList<Thread>()
        repeat(5) { nestedFeeEstimators(1, threads) { asApplicationsWereTold(); 253u }.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE) }
        inside.add("5 LDK callbacks on \"${me.name}\" (the same thread: ${threads.all { it === me }}): daemon=${me.isDaemon}, in JNA's detach bookkeeping=${me in jnaDetachBookkeeping().keys}")
    }
    Thread.sleep(200)
    println(inside.joinToString("\n"))
    println("after its start routine returned: alive=${thread.isAlive}")
}
