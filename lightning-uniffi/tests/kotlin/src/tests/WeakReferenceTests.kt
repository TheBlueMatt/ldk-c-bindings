// Avoiding reference cycles through native code with the language's own weak reference.
//
// A Kotlin trait implementation which holds the LDK object that (directly or not) holds it - a
// Persist its ChainMonitor, a message handler its PeerManager - is a cycle no collector sees
// through (gc/cycle-*). The rule these tests establish: weak in the implementation, strong in
// the application, the same object. The implementation keeps a `java.lang.ref.WeakReference` to
// the very Kotlin object the application holds for as long as it uses the node; when the
// application lets go, everything is collected, with no `destroy()` anywhere.
//
// And the caveat: such a reference is to that one Kotlin object, not to the native object. Once
// the application has dropped it the reference is empty, whether or not native code still uses
// the native object.
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * A Persist which answers `IN_PROGRESS` and reports completion later - when the application's
 * writer calls `completeWritten()` - to the ChainMonitor, which it therefore has to know.
 */
class WritingPersister(private val inner: TestPersister, private val store: MonitorStore) : Persist by inner {
    /** The pattern: a weak reference to the object the application holds. */
    @Volatile var chainMonitor: WeakReference<ChainMonitor>? = null
    /** The cycle, for comparison: ChainMonitor -> (native) -> this -> ChainMonitor. */
    @Volatile var strongChainMonitor: ChainMonitor? = null
    val completed = AtomicInteger()
    /** Updates which were written but could not be reported: there was no ChainMonitor to report them to. */
    val unreported = ConcurrentLinkedQueue<MonitorStore.Pending>()

    fun completeWritten(): Int {
        var n = 0
        while (true) {
            val written = store.pending.poll() ?: break
            val monitor = strongChainMonitor ?: chainMonitor?.get()
            if (monitor == null) { unreported.add(written); continue }
            monitor.channelMonitorUpdated(written.channelId, written.updateId)
            completed.incrementAndGet(); n++
        }
        return n
    }
}

/** What the application holds: its nodes (and their connections), and its Persist implementation. */
private class PersistApp(val s: Scenario, val persister: WritingPersister)

private fun newPersistApp(tracker: Tracker, strong: Boolean): PersistApp {
    val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
    var made: WritingPersister? = null
    // (completeViaPersist: the node object does not complete updates itself - the persister does.)
    val a = TestNode(41, NodeConfig(completeViaPersist = true), chain, tracker = tracker, customize = TestNode.Customize(persister = { store, entropy, signers ->
        AnyPersist(tracker.track("node41.WritingPersister", WritingPersister(TestPersister(store, true, entropy, signers), store)).also { made = it })
    }))
    val b = TestNode(42, NodeConfig(), chain, tracker = tracker)
    val persister = made!!
    // The same object the node holds as `a.chainMonitor`.
    if (strong) persister.strongChainMonitor = a.chainMonitor!! else persister.chainMonitor = WeakReference(a.chainMonitor!!)
    a.periodicWork = { persister.completeWritten() > 0 }
    return PersistApp(Scenario(LifecycleOpts(), nodes = Pair(a, b), chain = chain), persister)
}

/** A channel and a payment over it, every monitor update completed by the persister; then the application lets go of everything. */
private fun runAndDropPersistApp(tracker: Tracker, strong: Boolean): WeakReference<WritingPersister> {
    val app = newPersistApp(tracker, strong)
    val s = app.s
    s.connect(); s.openChannel()
    val invoice = s.createInvoice("persisted asynchronously")
    s.sendPayment(invoice); s.claimPayment(invoice)
    check(app.persister.completed.get() >= 4) { "only ${app.persister.completed.get()} monitor updates were completed through the persister's reference" }
    checkEq(app.persister.unreported.size, 0, "updates the persister could not report")
    checkEq(s.a.monitorStore.pending.size, 0, "updates left in progress")
    s.teardown()   // (connected sockets are a cycle of their own: gc/connected-socket-descriptors-*)
    return WeakReference(app.persister)
}
private fun dropStrongChainMonitor(persister: WeakReference<WritingPersister>) { persister.get()!!.strongChainMonitor = null }

/** The caveat: the application forgets its ChainMonitor object and keeps using the node. What it saw is returned as text. */
private fun persistAppForgettingItsChainMonitor(tracker: Tracker): List<String> {
    val app = newPersistApp(tracker, strong = false)
    val s = app.s
    s.connect(); s.openChannel()
    val completedBefore = app.persister.completed.get()
    val weak = app.persister.chainMonitor!!
    s.a.forgetChainMonitor()
    check(Gc.awaitCleared(weak)) { "the ChainMonitor object is still referenced by something" }
    // The native ChainMonitor is alive and well - the ChannelManager holds it as its Watch: a
    // payment's monitor update reaches the Persist implementation ...
    val updatesBefore = s.a.monitorStore.updateCalls.get()
    val invoice = s.createInvoice("sent after the ChainMonitor object was dropped")
    s.sendPayment(invoice)
    repeat(5) { s.net.settle() }
    val seen = ArrayList<String>()
    seen.add("updates persisted: ${s.a.monitorStore.updateCalls.get() - updatesBefore}")
    // ... which has nothing left to report its completion to: the update stays in progress, the
    // channel paused, and the payment never leaves.
    seen.add("completions reported: ${app.persister.completed.get() - completedBefore}, unreported: ${app.persister.unreported.size}")
    seen.add("events at the recipient: ${s.b.drainEvents().map { it::class.simpleName }}")
    seen.add("events at the sender: ${s.a.drainEvents().map { it::class.simpleName }}")
    // A second payment is not even persisted: the channel waits for the first update.
    val updatesMid = s.a.monitorStore.updateCalls.get()
    val second = s.createInvoice("a second one", 2_000_000)
    s.a.cm.payForBolt11Invoice(second, ByteArray(32) { 9 }, null, OptionalBolt11PaymentParams.default())
    repeat(5) { s.net.settle() }
    seen.add("updates persisted for a second payment: ${s.a.monitorStore.updateCalls.get() - updatesMid}, events at the recipient: ${s.b.drainEvents().map { it::class.simpleName }}")
    seen.add("channel still listed: ${s.a.cm.listChannels().size}, payments pending: ${s.a.cm.listRecentPayments().size}")
    s.teardown()
    return seen
}

/** A CustomMessageHandler which can have its PeerManager send what it has queued, at once. */
class SendingCustomHandler(private val inner: CustomMessageHandler, private val state: CustomMessages) : CustomMessageHandler by inner {
    @Volatile var peerManager: WeakReference<PeerManager>? = null
    @Volatile var strongPeerManager: PeerManager? = null
    fun sendNow(to: ByteArray, payload: ByteArray): Boolean {
        state.toSend.add(Pair(to, payload))
        val pm = strongPeerManager ?: peerManager?.get() ?: return false
        pm.processEvents()
        return true
    }
}

private fun runAndDropMessagingApp(tracker: Tracker, strong: Boolean): WeakReference<SendingCustomHandler> {
    val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
    var made: SendingCustomHandler? = null
    val a = TestNode(43, NodeConfig(), chain, tracker = tracker, customize = TestNode.Customize(customHandler = { inner, state ->
        tracker.track("node43.SendingCustomHandler", SendingCustomHandler(inner, state)).also { made = it }
    }))
    val b = TestNode(44, NodeConfig(), chain, tracker = tracker)
    val handler = made!!
    if (strong) handler.strongPeerManager = a.pm else handler.peerManager = WeakReference(a.pm)
    val s = Scenario(LifecycleOpts(), nodes = Pair(a, b), chain = chain)
    s.connect()
    val payload = byteArrayOf(0x57, 0x45, 0x41, 0x4b)
    check(handler.sendNow(b.nodeId, payload)) { "the handler found no PeerManager behind its reference" }
    s.net.settle()
    val got = b.custom.received.poll() ?: throw CheckFailed("the message the handler pushed through its PeerManager did not arrive")
    check(got.payload.contentEquals(payload) && got.from.contentEquals(a.nodeId)) { "custom message received: ${got.payload.hex()} from ${got.from.hex()}" }
    s.teardown()
    return WeakReference(handler)
}
private fun dropStrongPeerManager(handler: WeakReference<SendingCustomHandler>) { handler.get()!!.strongPeerManager = null }

/** The EventHandler of a BackgroundProcessor which acts on events itself: it claims what is claimable. */
class ClaimingEventHandler(private val out: java.util.concurrent.ConcurrentLinkedQueue<Event>) : EventHandler {
    @Volatile var channelManager: WeakReference<ChannelManager>? = null
    @Volatile var strongChannelManager: ChannelManager? = null
    /** The processor which runs this handler - as part of whatever "application" object a handler is given. */
    @Volatile var processor: WeakReference<BackgroundProcessor>? = null
    @Volatile var strongProcessor: BackgroundProcessor? = null
    val claimed = AtomicInteger()
    val unclaimed = AtomicInteger()
    override fun handleEvent(event: Event) {
        if (event is Event.PaymentClaimable) {
            val cm = strongChannelManager ?: channelManager?.get()
            if (cm == null) unclaimed.incrementAndGet() else { cm.claimFunds(paymentPurposePreimage(event.purpose)!!); claimed.incrementAndGet() }
        }
        out.add(event)
    }
}

private enum class HandlerHolds { WEAK_REFERENCES, STRONG_MANAGER, STRONG_PROCESSOR }

/** A payment claimed by b's event handler on its BackgroundProcessor's thread; then the application lets go of everything, the running processor included. */
private fun runAndDropProcessorApp(holds: HandlerHolds): Pair<WeakReference<ClaimingEventHandler>, Tracker> {
    val s = Scenario(LifecycleOpts(threadedNet = true))
    var made: ClaimingEventHandler? = null
    val processor = s.b.startBackground(MemoryKvStore()) { queue -> s.tracker.track("node2.ClaimingEventHandler", ClaimingEventHandler(queue)).also { made = it } }
    val handler = made!!
    when (holds) {
        HandlerHolds.WEAK_REFERENCES -> { handler.channelManager = WeakReference(s.b.cm); handler.processor = WeakReference(processor) }
        HandlerHolds.STRONG_MANAGER -> handler.strongChannelManager = s.b.cm
        HandlerHolds.STRONG_PROCESSOR -> { handler.channelManager = WeakReference(s.b.cm); handler.strongProcessor = processor }
    }
    s.connect(); s.openChannel()
    val invoice = s.createInvoice("claimed by the event handler")
    s.sendPayment(invoice)
    val atRecipient = s.expectEvents(s.b, 2, "PaymentClaimable, PaymentClaimed")
    check(atRecipient[0] is Event.PaymentClaimable && atRecipient[1] is Event.PaymentClaimed) { "events at the recipient: ${atRecipient.map { it::class.simpleName }}" }
    s.expectEvents(s.a, 2, "PaymentSent, PaymentPathSuccessful")
    checkEq(handler.claimed.get(), 1, "payments claimed by the handler through its reference")
    checkEq(handler.unclaimed.get(), 0, "payments the handler could not claim")
    if (holds == HandlerHolds.WEAK_REFERENCES) check(handler.processor!!.get() === processor) { "the handler's reference to its processor" }
    s.teardown()
    return Pair(WeakReference(handler), s.tracker)
}
private fun stopAndDropStrongProcessor(handler: WeakReference<ClaimingEventHandler>) {
    val h = handler.get()!!
    h.strongProcessor!!.stop()
    h.strongProcessor = null
}

/** A SocketDescriptor which caches the handle it gives its PeerManager - weakly, so as not to hold itself. */
class CachingSocket(val id: ULong) : SocketDescriptor {
    @Volatile var cached: WeakReference<AnySocketDescriptor>? = null
    val handlesMade = AtomicInteger()
    /** Sound: the cached handle if it is still there, a new one if it is not. Any of them names this socket (`eq`/`hash`). */
    fun handle(): AnySocketDescriptor = cached?.get() ?: AnySocketDescriptor(this).also { cached = WeakReference(it); handlesMade.incrementAndGet() }
    override fun sendData(data: ByteArray, continueRead: Boolean): ULong = data.size.toULong()
    override fun disconnectSocket() {}
    override fun eq(other: SocketDescriptor): Boolean = other.hash() == id
    override fun hash(): ULong = id
}
private fun connectCachingSocket(pm: PeerManager): WeakReference<CachingSocket> {
    val socket = CachingSocket(77uL)
    pm.newInboundConnection(socket.handle(), null)
    checkEq(socket.handlesMade.get(), 1, "handles made for the connection")
    return WeakReference(socket)
}
private fun cachedHandleOf(socket: WeakReference<CachingSocket>): WeakReference<AnySocketDescriptor> = socket.get()!!.cached!!
private fun handlesMadeBy(socket: WeakReference<CachingSocket>): Int = socket.get()!!.handlesMade.get()
private fun disconnectThroughANewHandle(pm: PeerManager, socket: WeakReference<CachingSocket>) { pm.socketDisconnected(socket.get()!!.handle()) }

fun registerWeakReferenceTests() = Registry.group("weak") {
    val logs = AtomicLong()

    Registry.test("persist-holding-its-chain-monitor-weakly-completes-updates-and-is-collected") {
        val tracker = Tracker()
        val persister = runAndDropPersistApp(tracker, strong = false)
        check(Gc.awaitCleared(persister)) { "a Persist holding its ChainMonitor weakly was not collected with the application's objects" }
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the application let go")

        // The control: the same persister holding the same object strongly is a cycle
        // (ChainMonitor -> Persist -> ChainMonitor), and with it leaks whatever the ChainMonitor holds.
        val leaked = Tracker()
        val cyclic = runAndDropPersistApp(leaked, strong = true)
        check(Gc.staysAlive(cyclic, 1000)) { "the Persist <-> ChainMonitor cycle was collected (good news: update this test)" }
        checkEq(leaked.alive().sorted(), listOf("Broadcaster", "FeeEstimator", "Logger", "WritingPersister").map { "node41.$it" }, "objects kept alive by the leaked ChainMonitor")
        dropStrongChainMonitor(cyclic)
        check(Gc.awaitCleared(cyclic)) { "the Persist was not collected after the cycle was broken" }
        checkEq(leaked.awaitAllCleared(), emptyList<String>(), "objects alive after the cycle was broken")
    }

    // The caveat. The reference is to one Kotlin object, and tells nothing about the native one.
    Registry.test("weak-reference-is-empty-once-the-application-drops-its-object-though-native-code-uses-the-monitor") {
        val tracker = Tracker()
        val seen = persistAppForgettingItsChainMonitor(tracker)
        checkEq(seen, listOf(
            "updates persisted: 1",
            "completions reported: 0, unreported: 1",
            "events at the recipient: []",
            "events at the sender: []",
            "updates persisted for a second payment: 0, events at the recipient: []",
            "channel still listed: 1, payments pending: 2",
        ), "what an async persister without its ChainMonitor object leads to")
        // (Stuck as it was, the node is collected like any other.)
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the application let go")
    }

    Registry.test("custom-message-handler-holding-its-peer-manager-weakly") {
        val tracker = Tracker()
        val handler = runAndDropMessagingApp(tracker, strong = false)
        check(Gc.awaitCleared(handler)) { "a CustomMessageHandler holding its PeerManager weakly was not collected with the application's objects" }
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the application let go")

        val leaked = Tracker()
        val cyclic = runAndDropMessagingApp(leaked, strong = true)
        check(Gc.staysAlive(cyclic, 1000)) { "the CustomMessageHandler <-> PeerManager cycle was collected (good news: update this test)" }
        check("node43.SendingCustomHandler" in leaked.alive() && leaked.alive().none { it.startsWith("node44.") }) { "alive with the leaked PeerManager: ${leaked.alive()}" }
        dropStrongPeerManager(cyclic)
        check(Gc.awaitCleared(cyclic)) { "the handler was not collected after the cycle was broken" }
        checkEq(leaked.awaitAllCleared(), emptyList<String>(), "objects alive after the cycle was broken")
    }

    Registry.test("event-handler-of-a-background-processor-holding-manager-and-processor-weakly") {
        val (handler, tracker) = runAndDropProcessorApp(HandlerHolds.WEAK_REFERENCES)
        // Nobody stopped the processor: dropping it did, and its thread let go of the handler.
        check(Gc.awaitCleared(handler, 15_000)) { "an EventHandler holding ChannelManager and BackgroundProcessor weakly was not collected with the application's objects" }
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the application let go")

        // The ChannelManager held strongly is no cycle: nothing the manager holds leads back to
        // the handler, which belongs to the processor.
        val (strongManager, tracker2) = runAndDropProcessorApp(HandlerHolds.STRONG_MANAGER)
        check(Gc.awaitCleared(strongManager, 15_000)) { "an EventHandler holding its ChannelManager strongly was not collected (a cycle after all: update this test and the README)" }
        checkEq(tracker2.awaitAllCleared(), emptyList<String>(), "objects alive after the application let go")

        // The processor held strongly is one: its thread holds the handler, the handler holds it,
        // and so it is never dropped, never stops, and keeps the whole node.
        val (cyclic, leaked) = runAndDropProcessorApp(HandlerHolds.STRONG_PROCESSOR)
        check(Gc.staysAlive(cyclic, 1500)) { "the EventHandler <-> BackgroundProcessor cycle was collected (good news: update this test)" }
        check(leaked.alive().filter { it.startsWith("node2.") }.size >= 4 && leaked.alive().none { it.startsWith("node1.") }) { "alive with the leaked BackgroundProcessor: ${leaked.alive()}" }
        stopAndDropStrongProcessor(cyclic)
        check(Gc.awaitCleared(cyclic)) { "the handler was not collected after its processor was stopped and dropped" }
        checkEq(leaked.awaitAllCleared(), emptyList<String>(), "objects alive after the cycle was broken")
    }

    // An implementation's own handle: holding it strongly is a cycle
    // (handles/kotlin-implementation-holding-its-own-handle-is-a-cycle). Holding it weakly is not,
    // but then nothing holds that Kotlin object at all - native code holds the implementation,
    // not the handle object it was given through - so it is gone at the next collection.
    Registry.test("weakly-held-own-handle-is-collected-at-once-and-a-new-one-serves-as-well") {
        val peer = barePeer(45, logs)
        val socket = connectCachingSocket(peer.pm)
        check(Gc.awaitCleared(cachedHandleOf(socket))) { "the socket's own handle is still referenced by something" }
        check(Gc.staysAlive(socket, 300)) { "the PeerManager let go of a connected socket" }
        // A handle made now names the same connection to the PeerManager, which lets go of the socket.
        disconnectThroughANewHandle(peer.pm, socket)
        checkEq(handlesMadeBy(socket), 2, "handles made by the socket")
        check(Gc.awaitCleared(socket)) { "the socket was not released: a new handle did not name the connection, or its cached handle holds it" }
    }
}
