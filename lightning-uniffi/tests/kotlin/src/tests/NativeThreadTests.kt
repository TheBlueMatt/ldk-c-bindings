// Threads which native code starts (the BackgroundProcessor's) and on which it calls Kotlin trait
// implementations. The JVM does not know them until their first callback; the fix-up step makes
// that callback attach them once, as daemon threads, until they exit (see "Native threads" in the
// README and keepNativeThreadsAttached in tools/FixupBindings.kt). These tests check that, and
// that threads the JVM knows already are left exactly as they were.
//
// What needs a JVM of its own (the JVM exiting while such a thread still runs), and the
// measurements, are in NativeThreadCheck.kt.
package ldktest

import com.sun.jna.Callback
import com.sun.jna.CallbackThreadInitializer
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.PointerByReference
import uniffi.ldk.*
import java.lang.management.ManagementFactory
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

fun nativeThreadTestChain() = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())

/** `pthread_create`: the way to a native thread which belongs to the application, not to LDK. */
interface LibC : Library {
    interface StartRoutine : Callback { fun callback(arg: Pointer?): Pointer? }
    fun pthread_create(thread: PointerByReference, attr: Pointer?, start: StartRoutine, arg: Pointer?): Int
    fun pthread_join(thread: Pointer?, retval: Pointer?): Int
    companion object {
        /** null where there is no pthread_create to be had this way (Windows). */
        val INSTANCE: LibC? by lazy {
            if (com.sun.jna.Platform.isWindows()) null
            else try { Native.load("c", LibC::class.java) } catch (e: UnsatisfiedLinkError) { Native.load("pthread", LibC::class.java) }
        }
    }
}

/**
 * Runs `body` on a new native thread whose start routine is a JNA callback of our own: JNA
 * attaches the thread for that callback the way `initializer` says (or, without one, attaches
 * it and detaches it again when the callback returns), and LDK's callbacks on that thread are
 * made from inside it. Returns the Java `Thread` the body ran on.
 */
fun runOnApplicationNativeThread(initializer: CallbackThreadInitializer?, body: () -> Unit): Thread {
    val libc = LibC.INSTANCE ?: throw UnsupportedOperationException("no pthread_create on this platform")
    val thread = AtomicReference<Thread>()
    val error = AtomicReference<Throwable>()
    val start = object : LibC.StartRoutine {
        override fun callback(arg: Pointer?): Pointer? {
            thread.set(Thread.currentThread())
            try { body() } catch (e: Throwable) { error.set(e) }
            return null
        }
    }
    if (initializer != null) Native.setCallbackThreadInitializer(start, initializer)
    val id = PointerByReference()
    checkEq(libc.pthread_create(id, null, start, null), 0, "pthread_create")
    checkEq(libc.pthread_join(id.value, null), 0, "pthread_join")
    java.lang.ref.Reference.reachabilityFence(start)
    error.get()?.let { throw it }
    return thread.get() ?: throw CheckFailed("the native thread's start routine did not run")
}

/** What JNA keeps per thread for `Native.detach(false)`: nothing the fix-up's way of attaching threads adds to. */
@Suppress("UNCHECKED_CAST")
fun jnaDetachBookkeeping(): Map<Thread, *> =
    Native::class.java.getDeclaredField("nativeThreads").apply { isAccessible = true }.get(null) as Map<Thread, *>

/**
 * A KVStore (in memory) which notes the thread of every write, and runs a task handed to it on
 * the thread which writes next: with a BackgroundProcessor, that is the processor's own thread,
 * at the latest when it is stopped (it persists everything a last time).
 */
class ThreadNotingStore(private val inner: MemoryKvStore = MemoryKvStore(), private val inEveryCallback: () -> Unit = {}) : KvStoreSync by inner {
    val threadIds: MutableSet<Long> = ConcurrentHashMap.newKeySet()
    val lastThread = AtomicReference<Thread>()
    val writeCalls = AtomicLong()
    private val task = AtomicReference<(() -> Unit)?>()
    private val taskError = AtomicReference<Throwable>()
    private var taskDone = CountDownLatch(0)
    fun runOnNextWriter(t: () -> Unit) { taskDone = CountDownLatch(1); task.set(t) }
    fun awaitTask() {
        check(taskDone.await(60, TimeUnit.SECONDS)) { "the task given to the store was never run" }
        taskError.get()?.let { throw it }
    }
    override fun write(primaryNamespace: String, secondaryNamespace: String, key: String, buf: ByteArray) {
        inEveryCallback()
        val thread = Thread.currentThread()
        threadIds.add(thread.threadId()); lastThread.set(thread); writeCalls.incrementAndGet()
        task.getAndSet(null)?.let { t -> try { t() } catch (e: Throwable) { taskError.set(e) } finally { taskDone.countDown() } }
        inner.write(primaryNamespace, secondaryNamespace, key, buf)
    }
}

/** Runs `task` inside a callback on a BackgroundProcessor's thread of `node`, and returns that thread. */
fun onBackgroundThread(node: TestNode, inEveryCallback: () -> Unit = {}, task: () -> Unit): Thread {
    val store = ThreadNotingStore(inEveryCallback = inEveryCallback)
    store.runOnNextWriter(task)
    val bp = node.startBackground(store)
    bp.stop()
    store.awaitTask()
    return store.lastThread.get()
}

/** Queues `n` events (`PaymentFailed`) on the node without involving a peer: a refund nobody will ever pay, abandoned. */
fun queueEvents(node: TestNode, n: Int, firstId: Int = 0) {
    val expiry = Duration.ofSeconds(System.currentTimeMillis() / 1000 + 3600)
    val noPaths = AnyMessageRouter(NoPathsRouter())   // (a node without peers has no blinded path to offer)
    for (i in firstId until firstId + n) {
        val paymentId = ByteArray(32) { (i ushr (8 * (it % 4))).toByte() }
        node.cm.createRefundBuilderUsingRouter(noPaths, 1_000uL, expiry, paymentId, Retry.Attempts(0u), RouteParametersConfig.default()).build()
        node.cm.abandonPayment(paymentId)
    }
}

/** A FeeEstimator which answers by asking the next one, through native code: `depth` callbacks inside each other. */
class NestingFeeEstimator(private val next: AnyFeeEstimator?, private val threads: MutableCollection<Thread>, private val innermost: () -> UInt = { 253u }) : FeeEstimator {
    override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt {
        threads.add(Thread.currentThread())
        return if (next == null) innermost() else next.getEstSatPer1000Weight(confirmationTarget) + 1u
    }
}
fun nestedFeeEstimators(depth: Int, threads: MutableCollection<Thread>, innermost: () -> UInt = { 253u }): AnyFeeEstimator {
    var handle = AnyFeeEstimator(NestingFeeEstimator(null, threads, innermost))
    repeat(depth - 1) { handle = AnyFeeEstimator(NestingFeeEstimator(handle, threads)) }
    return handle
}

/**
 * Callbacks inside callbacks, an `Error` thrown by the innermost one, a destroyed object used
 * inside a callback - on whatever thread this is called on. Every Kotlin implementation involved
 * must run on that very thread.
 */
private fun nestedCallbacksAndErrorsOnThisThread(block: ByteArray) {
    val me = Thread.currentThread()
    val threads = ConcurrentLinkedQueue<Thread>()
    // Kotlin -> native -> Kotlin -> native -> Kotlin -> native -> Kotlin
    checkEq(nestedFeeEstimators(3, threads).getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE), 255u, "fee through three nested estimators")
    checkEq(threads.size, 3, "implementations called"); check(threads.all { it === me }) { "a nested callback ran on another thread: $threads" }
    // A generated default called from inside the implementation (DefaultingListen.blockConnected):
    // native code wraps the implementation for that call, and releases it by a callback inside the callback.
    val listener = DefaultingListen()
    AnyListen(listener).blockConnected(block, 1u)
    checkEq(listener.filtered.size, 1, "filteredBlockConnected calls through the generated default")
    // An Error from the innermost implementation is a panic at each level on the way out, and an InternalException here.
    threads.clear()
    val failing = nestedFeeEstimators(3, threads) { throw NotImplementedError("innermost estimator") }
    val e = expectThrows<InternalException>("an Error thrown three callbacks deep") { failing.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE) }
    check(e.message!!.contains("NotImplementedError")) { "message: ${e.message}" }
    checkEq(threads.size, 3, "implementations called before the Error")
    // A destroyed object, as receiver and as argument, is refused here as anywhere.
    val destroyed = AnyFeeEstimator(NestingFeeEstimator(null, threads)).also { it.destroy() }
    expectThrows<IllegalStateException>("a call on a destroyed handle") { destroyed.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE) }
    val keys = KeysManager(ByteArray(32) { 7 }, 1uL, 1u, true)
    val entropy = keys.asEntropySource().also { it.destroy() }
    expectThrows<IllegalStateException>("a destroyed handle as an argument") { Nonce.fromEntropySource(entropy) }
    // ... and the thread is as good as before.
    threads.clear()
    checkEq(nestedFeeEstimators(2, threads).getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE), 254u, "fee after the failures")
    check(threads.all { it === me } && Thread.currentThread() === me) { "thread changed" }
}

fun registerNativeThreadTests() = Registry.group("native-threads") {
    val block = nativeThreadTestChain().mine().serialize()

    Registry.test("background-thread-is-attached-once-as-a-daemon-until-it-exits") {
        val node = TestNode(1, NodeConfig(), nativeThreadTestChain())
        val store = ThreadNotingStore()
        val handlerThreads = ConcurrentLinkedQueue<Thread>()
        val bp = node.startBackground(store) { q -> object : EventHandler {
            override fun handleEvent(event: Event) { handlerThreads.add(Thread.currentThread()); q.add(event) }
        } }
        for (i in 0 until 5) {
            queueEvents(node, 1, i)
            waitFor("event $i to reach the handler") { handlerThreads.size > i }
            // Between callbacks the thread is still a live Java thread: it was not detached.
            check(handlerThreads.all { it.isAlive }) { "the background thread was detached after a callback" }
        }
        waitFor("the manager to be persisted") { store.writeCalls.get() >= 1 }
        val thread = handlerThreads.first()
        check(handlerThreads.all { it === thread }) { "callbacks of one native thread ran on ${handlerThreads.toSet().size} Java threads" }
        checkEq(store.threadIds, setOf(thread.threadId()), "threads the KVStore was written from")
        check(thread !== Thread.currentThread() && thread.isDaemon) { "the background thread is not a daemon: $thread" }
        check(thread in Thread.getAllStackTraces().keys) { "the background thread is not among the JVM's threads" }
        check(thread !in jnaDetachBookkeeping().keys) { "JNA keeps detach state for the background thread" }
        bp.stop()
        // The native thread is gone: so is its Java thread (JNA detaches it when it exits).
        waitFor("the background thread to be detached on exit") { !thread.isAlive }
        check(thread !in Thread.getAllStackTraces().keys)
    }

    Registry.test("two-hundred-background-processors-leave-no-threads-behind") {
        val threadsLogged = ConcurrentHashMap.newKeySet<Long>()
        val logCalls = AtomicLong()
        val node = TestNode(1, NodeConfig(), nativeThreadTestChain(), customize = TestNode.Customize(logger = { inner -> object : Logger {
            override fun log(record: Record) { if (Thread.currentThread().isDaemon) { threadsLogged.add(Thread.currentThread().threadId()); logCalls.incrementAndGet() }; inner.log(record) }
        } }))
        val mx = ManagementFactory.getThreadMXBean()
        fun cycle(): ThreadNotingStore { val store = ThreadNotingStore(); node.startBackground(store).stop(); return store }
        cycle()   // (whatever starts lazily starts here)
        Gc.collect()
        val liveBefore = mx.threadCount
        val startedBefore = mx.totalStartedThreadCount
        val bookkeepingBefore = jnaDetachBookkeeping().size
        val ids = HashSet<Long>()
        var writes = 0L
        logCalls.set(0); threadsLogged.clear()
        val t0 = System.nanoTime()
        repeat(200) {
            val store = cycle()
            checkEq(store.threadIds.size, 1, "Java threads the callbacks of processor $it ran on")
            ids.addAll(store.threadIds); writes += store.writeCalls.get()
        }
        val perCycleMs = (System.nanoTime() - t0) / 200 / 1e6
        checkEq(ids.size, 200, "distinct Java threads of 200 processors")
        check(ids.containsAll(threadsLogged)) { "log calls on other daemon threads than the processors'" }
        val started = mx.totalStartedThreadCount - startedBefore
        Log.v { "200 start/stop cycles, %.1f ms each: %d callbacks (%d writes, %d log calls) on their threads, %d Java threads started, %d live before and %d after".format(
            perCycleMs, writes + logCalls.get(), writes, logCalls.get(), started, liveBefore, mx.threadCount) }
        // Java threads are started per native thread - not per callback - and none of them is left.
        // (Two each: JNA attaches a thread once to ask how it is to be attached, and then for good.)
        check(writes + logCalls.get() >= 1000) { "only ${writes + logCalls.get()} callbacks on the processors' threads" }
        check(started in 400L..420L) { "$started Java threads were started for 200 native threads" }
        waitFor("the processors' Java threads to be gone") { mx.threadCount <= liveBefore + 2 }
        checkEq(jnaDetachBookkeeping().size, bookkeepingBefore, "threads JNA keeps detach state for")
    }

    Registry.test("nested-callbacks-and-errors-on-jvm-and-native-threads") {
        // A thread of the JVM's: nothing about it changes.
        val me = Thread.currentThread()
        val wasDaemon = me.isDaemon; val nameBefore = me.name
        nestedCallbacksAndErrorsOnThisThread(block)
        check(me.isAlive && me.isDaemon == wasDaemon && me.name == nameBefore && me !in jnaDetachBookkeeping().keys) { "the calling thread was changed" }
        val daemon = Thread { nestedCallbacksAndErrorsOnThisThread(block) }.apply { isDaemon = true; name = "a daemon of the test's" }
        val plain = Thread { nestedCallbacksAndErrorsOnThisThread(block) }.apply { name = "a thread of the test's" }
        for (t in listOf(daemon, plain)) {
            val failure = AtomicReference<Throwable>()
            t.setUncaughtExceptionHandler { _, e -> failure.set(e) }
            t.start(); t.join(60_000)
            failure.get()?.let { throw it }
            check(!t.isAlive) { "${t.name} did not finish" }
        }
        // A thread of native code's, inside one of its callbacks: native -> Kotlin -> native -> Kotlin ...
        val node = TestNode(1, NodeConfig(), nativeThreadTestChain())
        var daemonInside = false
        val thread = onBackgroundThread(node) { daemonInside = Thread.currentThread().isDaemon; nestedCallbacksAndErrorsOnThisThread(block) }
        check(thread !== me && daemonInside) { "the background thread: $thread, daemon inside its callback: $daemonInside" }
        check(Failures.escapedCallbacks.isEmpty()) { "escaped a callback: ${Failures.escapedCallbacks}" }
    }

    // A native thread which is not LDK's: JNA attached it for a callback of the application's own,
    // which then uses LDK. How that thread is attached is the application's business.
    Registry.test("application-owned-native-thread-keeps-its-own-attach-policy") {
        if (LibC.INSTANCE == null) { Log.v { "no pthread_create on this platform: skipped" }; return@test }
        val inside = ArrayList<String>()
        val thread = runOnApplicationNativeThread(CallbackThreadInitializer(false, false, "application-owned")) {
            val me = Thread.currentThread()
            nestedCallbacksAndErrorsOnThisThread(block)
            inside.add("name=${me.name} daemon=${me.isDaemon} alive=${me.isAlive} jna-detach-state=${me in jnaDetachBookkeeping().keys}")
        }
        checkEq(inside, listOf("name=application-owned daemon=false alive=true jna-detach-state=false"), "the application's thread after using LDK")
        waitFor("the application's thread to be detached when it exits") { !thread.isAlive }
    }
}
