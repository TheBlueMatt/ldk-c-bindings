// Garbage collection and object lifetime: what the old bindings' tests were mostly written for.
// Who keeps what alive, what is released when, what is never released, and what happens to
// objects which are used after they were destroyed.
//
// A note on how these tests observe native memory: uniffi keeps every Kotlin object which native
// code holds (a "foreign" trait implementation) in a handle map until native code drops its
// handle. So a WeakReference to such an object clears exactly when (a) native code has released
// it and (b) no Kotlin code references it - which makes Kotlin trait implementations precise
// probes for "has the native object which held this been freed?".
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private fun newChain() = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())

/** A Router which holds the ChannelManager it routes for: a reference cycle through native code. */
class CyclicRouter(private val inner: AnyRouter) : Router {
    @Volatile var cm: ChannelManager? = null
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route {
        cm?.getOurNodeId()
        return inner.findRoute(payer, routeParams, firstHops, inflightHtlcs)
    }
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route =
        routerFindRouteWithIdDefault(this, payer, routeParams, firstHops, inflightHtlcs, paymentHash, paymentId)
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> =
        inner.createBlindedPaymentPaths(recipient, localNodeReceiveKey, firstHops, tlvs, amountMsats)
}

/** Builds a node whose Router references its ChannelManager; returns only weak references. */
private fun buildRouterCycle(tracker: Tracker, strongManager: Array<ChannelManager?>? = null): WeakReference<CyclicRouter> {
    var router: CyclicRouter? = null
    val node = TestNode(21, NodeConfig(dropRefs = true), newChain(), tracker = tracker,
        customize = TestNode.Customize(router = { r, _, _ -> AnyRouter(CyclicRouter(r).also { router = it }) }))
    router!!.cm = node.cm
    strongManager?.set(0, node.cm)
    return WeakReference(router!!)
}

private fun breakCycle(ref: WeakReference<CyclicRouter>) { ref.get()!!.cm = null }
private fun destroyManagerOfCycle(ref: WeakReference<CyclicRouter>) { ref.get()!!.cm!!.destroy() }
private fun managerOfCycleIsDestroyed(ref: WeakReference<CyclicRouter>): Boolean =
    try { ref.get()!!.cm!!.getOurNodeId(); false } catch (e: IllegalStateException) { true }

/** A Logger which keeps the Record objects it is handed. */
class RecordKeepingLogger(private val inner: Logger, val kept: ConcurrentLinkedQueue<Record>, private val max: Int) : Logger {
    private val n = AtomicInteger()
    override fun log(record: Record) {
        if (n.incrementAndGet() <= max) kept.add(record)
        inner.log(record)
    }
}

/** A Persist which keeps the very ChannelMonitor objects it is handed. */
class MonitorKeepingPersister(private val inner: AnyPersist, val kept: ConcurrentLinkedQueue<ChannelMonitor>) : Persist {
    override fun persistNewChannel(monitorName: MonitorName, monitor: ChannelMonitor): ChannelMonitorUpdateStatus { kept.add(monitor); return inner.persistNewChannel(monitorName, monitor) }
    override fun updatePersistedChannel(monitorName: MonitorName, monitorUpdate: ChannelMonitorUpdate?, monitor: ChannelMonitor): ChannelMonitorUpdateStatus { kept.add(monitor); return inner.updatePersistedChannel(monitorName, monitorUpdate, monitor) }
    override fun archivePersistedChannel(monitorName: MonitorName) = inner.archivePersistedChannel(monitorName)
    override fun getAndClearCompletedUpdates(): List<TupleChannelIdU64> = inner.getAndClearCompletedUpdates()
}

/** A Router which builds its answer by hand instead of passing on an object it got from native code. */
class HandBuildingRouter(private val inner: AnyRouter, private val built: AtomicInteger, val viaDefault: AtomicInteger = AtomicInteger()) : Router {
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route {
        val found = inner.findRoute(payer, routeParams, firstHops, inflightHtlcs)
        // Copy it field by field into fresh objects nothing else references.
        val paths = found.getPaths().map { path ->
            Path(path.getHops().map { h ->
                RouteHop(h.getPubkey().copyOf(), NodeFeatures.read(h.getNodeFeatures().write()), h.getShortChannelId(),
                    ChannelFeatures.read(h.getChannelFeatures().write()), h.getFeeMsat(), h.getCltvExpiryDelta(), h.getMaybeAnnouncedChannel())
            }, path.getBlindedTail())
        }
        built.incrementAndGet()
        return Route(paths, RouteParameters.read(routeParams.write()))
    }
    // LDK's default body (which calls our findRoute above), run against this Kotlin object.
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route {
        viaDefault.incrementAndGet()
        return routerFindRouteWithIdDefault(this, payer, routeParams, firstHops, inflightHtlcs, paymentHash, paymentId)
    }
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> =
        inner.createBlindedPaymentPaths(recipient, localNodeReceiveKey, firstHops, tlvs, amountMsats)
}

private fun nativeOnlyNode(tracker: Tracker) = TestNode(7,
    NodeConfig(keys = KeysMode.WRAPPED, useFilter = true, foreignRouter = true, foreignMessageRouter = true, kotlinScorer = true, dropRefs = true), newChain(), tracker = tracker)

private fun exerciseNativeOnlyNode(holder: Array<TestNode?>) {
    val node = holder[0]!!
    val before = node.entropyCalls.get()
    repeat(20) {
        // Each inbound payment needs fresh entropy: a callback into an object only native code holds.
        val payment = node.cm.createInboundPayment(null, 3600u, null, null)
        checkEq(payment.a.size, 32, "payment hash length")
        Gc.collect()
    }
    check(node.entropyCalls.get() >= before + 20) { "the Kotlin EntropySource was called ${node.entropyCalls.get() - before} times for 20 payments" }
}

private fun eventHandlerChurn(node: TestNode, n: Int): List<WeakReference<*>> {
    val refs = ArrayList<WeakReference<*>>()
    repeat(n) {
        val handler = AnyEventHandler(CollectingEventHandler(ArrayList()))
        refs.add(WeakReference(handler))
        node.cm.asEventsProvider().processPendingEvents(handler)
    }
    return refs
}

/** Two connected nodes, nothing else; returns weak references to one socket and both trackers' contents. */
private fun connectedPairWeak(tracker: Tracker, disconnectFirst: Boolean): WeakReference<MemNet.Sock> {
    val chain = newChain()
    val cfg = NodeConfig(dropRefs = true, p2pGossip = false)
    val a = TestNode(31, cfg, chain, tracker = tracker)
    val b = TestNode(32, cfg, chain, tracker = tracker)
    val net = MemNet()
    val (sa, _) = net.connectSocks(a, b)
    if (disconnectFirst) { net.shutdown(a); net.shutdown(b) }
    return WeakReference(sa)
}

fun registerGcTests() = Registry.group("gc") {

    // 467650b4/b2b0222f/1f873e8a, a46cc8c4 (Option<Trait>): trait implementations no Kotlin code
    // references any more stay usable for as long as native code holds them, and go when it lets go.
    Registry.test("kotlin-impls-referenced-only-by-native-code-stay-alive") {
        val tracker = Tracker()
        val holder = arrayOf<TestNode?>(nativeOnlyNode(tracker))
        val expected = listOf("Logger", "FeeEstimator", "Broadcaster", "WrappedEntropySource", "WrappedNodeSigner", "WrappedSignerProvider",
            "Filter", "Persister", "ForeignRouter", "FailingMessageRouter", "KotlinScore", "UtxoLookup", "CustomMessageHandler").map { "node7.$it" }
        checkEq(tracker.entries.map { it.name }.sorted(), expected.sorted(), "tracked implementations")
        repeat(10) { Gc.collect(); checkEq(tracker.cleared(), emptyList<String>(), "implementations collected while native code still holds them") }
        exerciseNativeOnlyNode(holder)
        checkEq(tracker.cleared(), emptyList<String>(), "implementations collected while native code still holds them")
        holder[0] = null
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "implementations still alive after the node was dropped")
    }

    Registry.test("option-of-trait-argument-stays-alive") {
        // The Filter is passed as an `Option<Filter>` and referenced by nothing else afterwards.
        Gc.Hammer().use {
            val s = Scenario(LifecycleOpts(NodeConfig(useFilter = true, dropRefs = true)))
            s.connect()
            s.openChannel()   // (checks that the filter was told about the funding output)
            check(s.b.filterAdditions.isNotEmpty())
            s.teardown()
        }
    }

    Registry.test("per-call-trait-arguments-are-released-after-the-call") {
        val node = TestNode(8, NodeConfig(), newChain())
        val refs = eventHandlerChurn(node, 300)
        check(Gc.awaitCleared(refs)) { "${refs.count { it.get() != null }} of 300 EventHandlers passed to processPendingEvents were never released" }
    }

    // The old bindings held trait implementations weakly from native code to avoid this; uniffi
    // holds them strongly, so a Kotlin implementation which references the native object that
    // holds it forms a cycle no collector can see through.
    Registry.test("cycle-through-native-code-is-not-collected-until-broken") {
        val tracker = Tracker()
        val router = buildRouterCycle(tracker)
        check(Gc.staysAlive(router, 1500)) { "the Router <-> ChannelManager cycle was collected (good news: update this test)" }
        // Everything the leaked ChannelManager holds leaks with it; what only the (unleaked)
        // PeerManager and gossip sync held is released.
        checkEq(tracker.alive().sorted(), listOf("Broadcaster", "FeeEstimator", "Logger", "Persister").map { "node21.$it" }, "objects kept alive by the leaked ChannelManager")
        checkEq(tracker.cleared().sorted(), listOf("CustomMessageHandler", "UtxoLookup").map { "node21.$it" }, "objects released with the PeerManager")
        // Breaking the cycle on the Kotlin side frees everything.
        breakCycle(router)
        check(Gc.awaitCleared(router)) { "the Router was not collected after the cycle was broken" }
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the cycle was broken")
    }

    Registry.test("cycle-through-native-code-is-broken-by-destroy") {
        val tracker = Tracker()
        val router = buildRouterCycle(tracker)
        check(Gc.staysAlive(router, 300))
        // destroy() releases the Kotlin wrapper's hold on the native ChannelManager; once the
        // PeerManager etc. are gone too it is freed, and with it its handle on the Router.
        destroyManagerOfCycle(router)
        check(managerOfCycleIsDestroyed(router))
        check(Gc.awaitCleared(router)) { "the Router was not collected after its ChannelManager was destroyed" }
        checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after destroy()")
    }

    // 7f53b4ec (`break_cross_peer_refs`): a connected socket descriptor references its
    // PeerManager, which holds the descriptor.
    Registry.test("connected-socket-descriptors-keep-their-peer-managers-alive") {
        val leaked = Tracker()
        val sock = connectedPairWeak(leaked, disconnectFirst = false)
        check(Gc.staysAlive(sock, 1000)) { "a connected SocketDescriptor <-> PeerManager cycle was collected (good news: update this test)" }
        checkEq(leaked.cleared(), emptyList<String>(), "both nodes leak with their connected sockets")
        // Disconnecting makes the PeerManagers drop their descriptors, which frees everything.
        sock.get()!!.dropConnection()
        check(Gc.awaitCleared(sock)) { "the socket was not collected after it disconnected" }
        checkEq(leaked.awaitAllCleared(), emptyList<String>(), "objects alive after disconnecting")

        val clean = Tracker()
        val sock2 = connectedPairWeak(clean, disconnectFirst = true)
        check(Gc.awaitCleared(sock2))
        checkEq(clean.awaitAllCleared(), emptyList<String>(), "objects alive after an orderly shutdown")
    }

    Registry.test("use-after-destroy-is-an-exception") {
        val id = ChannelId.fromBytes(ByteArray(32) { 1 })
        checkEq(id.getA(), ByteArray(32) { 1 }, "before destroy")
        id.destroy()
        val e = expectThrows<IllegalStateException>("method on a destroyed object") { id.getA() }
        check(e.message!!.contains("ChannelId object has already been destroyed")) { "message: ${e.message}" }
        id.destroy()  // twice is fine
        id.close()    // and so is close()
        expectThrows<IllegalStateException>("setter on a destroyed object") { id.setA(ByteArray(32)) }
        // The exported Eq/Hash/Display/Debug go through the native object as well:
        expectThrows<IllegalStateException>("hashCode() of a destroyed object") { id.hashCode() }
        expectThrows<IllegalStateException>("toString() of a destroyed object") { id.toString() }
        expectThrows<IllegalStateException>("equals() on a destroyed object") { id == ChannelId.fromBytes(ByteArray(32) { 1 }) }

        // AutoCloseable
        val op = OutPoint(ByteArray(32) { 2 }, 5u)
        op.use { checkEq(it.getIndex(), 5.toUShort(), "inside use {}") }
        expectThrows<IllegalStateException>("after use {}") { op.getIndex() }

        // Destroying a record destroys the objects in it.
        val inner = ChannelId.fromBytes(ByteArray(32) { 3 })
        val tuple = TupleChannelIdPublicKey(inner, ByteArray(33) { 2 })
        tuple.destroy()
        expectThrows<IllegalStateException>("object inside a destroyed record") { inner.getA() }

        // ... as does destroying an enum value.
        val reason = ErrorMessage(ChannelId.fromBytes(ByteArray(32) { 4 }), "bye")
        val action = ErrorAction.SendErrorMessage(reason)
        action.destroy()
        expectThrows<IllegalStateException>("object inside a destroyed enum value") { reason.getData() }
    }

    Registry.test("destroying-an-object-native-code-still-uses-is-harmless") {
        val logs = AtomicLong()
        val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("g", logs)))
        val n1 = NodeId.fromSlice(ByteArray(33) { if (it == 0) 2 else 1 })
        val n2 = NodeId.fromSlice(ByteArray(33) { if (it == 0) 2 else 3 })
        graph.addChannelFromPartialAnnouncement(77uL, 1000uL, 42uL, ChannelFeatures.empty(), n1, n2)
        val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, AnyLogger(TestLogger("s", logs)))
        val gossip = P2pGossipSync(graph, null, AnyLogger(TestLogger("p", logs)))
        val chainHash = graph.getChainHash()
        val bytes = graph.write()
        graph.destroy()
        expectThrows<IllegalStateException>("destroyed graph") { graph.readOnly().listChannels() }
        // The scorer and the gossip sync share the native graph and are unaffected: the latter
        // still tells a channel it knows (bad signature) from one it does not.
        scorer.debugLogLiquidityStats()
        check(scorer.write().isNotEmpty())
        fun update(scid: ULong) = ChannelUpdate(ByteArray(64) { 1 }, UnsignedChannelUpdate(chainHash, scid, (System.currentTimeMillis() / 1000).toUInt(), 1u, 0u, 6u, 1uL, 1000uL, 1u, 1u, ByteArray(0)))
        val unknown = expectThrows<LightningException.Struct>("update for an unknown channel") { gossip.asRoutingMessageHandler().handleChannelUpdate(null, update(78uL)) }
        val known = expectThrows<LightningException.Struct>("badly signed update for a known channel") { gossip.asRoutingMessageHandler().handleChannelUpdate(null, update(77uL)) }
        check(unknown.err.contains("Couldn't find channel")) { "unknown channel: ${unknown.err}" }
        check(!known.err.contains("Couldn't find channel")) { "known channel: ${known.err}" }
        checkEq(NetworkGraph.read(bytes, AnyLogger(TestLogger("g", logs))).readOnly().listChannels(), listOf(77uL), "graph serialized before destroy")
    }

    Registry.test("destroy-during-a-call-on-another-thread") {
        val node = TestNode(9, NodeConfig(), newChain())
        node.cm.getAndClearNeedsPersistence()
        val future = node.cm.getEventOrPersistenceNeededFuture()
        var result: Any? = null
        val t = Thread { result = try { future.waitTimeout(java.time.Duration.ofMillis(600)) } catch (e: Throwable) { e } }
        t.start()
        Thread.sleep(100)
        future.destroy()
        // uniffi defers the actual destruction until no call is in flight - and until then the
        // "destroyed" object still accepts *new* calls, too.
        checkEq(future.waitTimeout(java.time.Duration.ofMillis(1)), false, "new call on an object destroyed while a call is in flight")
        t.join(10_000)
        checkEq(result, false, "the call which was in flight when the object was destroyed")
        expectThrows<IllegalStateException>("call after the last in-flight call returned") { future.waitTimeout(java.time.Duration.ofMillis(1)) }
    }

    // As generated, uniffi's Kotlin glue only checks the *receiver* of a call for having been
    // destroyed: a destroyed object passed as an argument reached native code as a dangling
    // pointer (observed: the call never returned). tools/FixupBindings.kt makes passing one the
    // same IllegalStateException as calling one; this holds it to that, wherever an object can
    // travel as an argument.
    Registry.test("destroyed-object-passed-as-an-argument-is-refused") {
        val op = OutPoint(ByteArray(32) { 9 }, 0u)
        op.destroy()
        val e = expectThrows<IllegalStateException>("destroyed object as an argument") { ChannelId.v1FromFundingOutpoint(op) }
        check(e.message!!.contains("OutPoint object has already been destroyed")) { "message: ${e.message}" }
        // In a list, in an enum value, in an event
        val hop = RouteHop(ByteArray(33) { if (it == 0) 2 else 1 }, NodeFeatures.empty(), 42uL, ChannelFeatures.empty(), 1000uL, 40u, true)
        hop.destroy()
        expectThrows<IllegalStateException>("destroyed object in a list argument") { Path(listOf(hop), null) }
        val id = ChannelId.fromBytes(ByteArray(32) { 1 })
        id.destroy()
        expectThrows<IllegalStateException>("destroyed object in an enum value") { monitorNameToStr(MonitorName.V2Channel(id)) }
        val path0 = Path(listOf(RouteHop(ByteArray(33) { if (it == 0) 2 else 1 }, NodeFeatures.empty(), 42uL, ChannelFeatures.empty(), 1000uL, 40u, true)), null)
        path0.destroy()
        expectThrows<IllegalStateException>("destroyed object inside an event") { eventWrite(Event.PaymentPathSuccessful(ByteArray(32), null, path0, emptyList())) }
        val params = PaymentParameters.fromNodeId(ByteArray(33) { if (it == 0) 2 else 1 }, 42u)
        params.destroy()
        expectThrows<IllegalStateException>("destroyed object as a constructor argument") { RouteParameters(params, 1000uL, null) }
        // A destroyed handle, and a destroyed view
        val logger = AnyLogger(TestLogger("x", AtomicLong()))
        logger.destroy()
        expectThrows<IllegalStateException>("destroyed handle as an argument") { NetworkGraph(NETWORK, logger) }
        val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("x", AtomicLong())))
        val view = graph.readOnly()
        view.destroy()
        val km = KeysManager(ByteArray(32) { 9 }, 1uL, 1u, true)
        val path = BlindedMessagePath.oneHop(km.asNodeSigner().getNodeId(Recipient.NODE), km.asNodeSigner().getReceiveAuthKey(), MessageContext.Custom(byteArrayOf(1)), false, km.asEntropySource())
        expectThrows<IllegalStateException>("destroyed view as an argument") { path.publicIntroductionNodeId(view) }
        // The receiver is fine, the argument is not; and the live objects involved are unharmed.
        graph.destroy()
        expectThrows<IllegalStateException>("destroyed object handed to a constructor of something else") { P2pGossipSync(graph, null, AnyLogger(TestLogger("x", AtomicLong()))) }
        checkEq(path.blindedHops().size, 1, "the live receiver of a refused call")
        // Destroyed while another thread is passing it: either the call wins or the destroy does, never native code on freed memory.
        repeat(200) {
            val o = OutPoint(ByteArray(32) { 3 }, 7u)
            val t = Thread { o.destroy() }
            t.start()
            try { checkEq(ChannelId.v1FromFundingOutpoint(o).getA()[31], (3 xor 7).toByte(), "channel id from an outpoint destroyed concurrently") } catch (e: IllegalStateException) {}
            t.join()
        }
    }

    // e2aa598a/197962d9, 096b386b, 2c6019a5, 1f8ac33c: results of calls on temporaries, elements
    // of temporaries' tuples, references to interior fields - all while collections are forced.
    Registry.test("chained-calls-on-temporaries-under-gc") {
        val s = Scenario(LifecycleOpts())
        s.connect()
        s.openChannel()
        val (a, b) = Pair(s.a, s.b)
        val monBytes = a.monitors()[0].write()
        val km = KeysManager(a.keySeed, 1uL, 1u, true)
        val invoiceStr = s.createInvoice("temporaries").toString()
        val txid = s.fundingTx.txid()
        val scid = 1uL shl 40
        Gc.Hammer().use { hammer ->
            repeat(150) {
                checkEq(channelMonitorRead(monBytes, km.asEntropySource(), km.asSignerProvider()).b.getFundingTxo().getTxid(), txid, "funding txid of a temporary monitor")
                checkEq(channelMonitorRead(monBytes, km.asEntropySource(), km.asSignerProvider()).b.getCounterpartyNodeId(), b.nodeId, "counterparty of a temporary monitor")
                checkEq(Bolt11Invoice.fromStr(invoiceStr).intoSignedRaw().rawInvoice().description()!!.intoInner().getA(), "temporaries", "description through four temporaries")
                checkEq(a.cm.listChannels()[0].getCounterparty().getNodeId(), b.nodeId, "counterparty of a temporary ChannelDetails")
                checkEq(a.cm.listChannels()[0].getFundingTxo()!!.getTxid(), txid, "funding outpoint of a temporary ChannelDetails")
                checkEq(a.chainMonitor!!.getMonitor(s.channelId).getFundingTxo().getIndex(), 0.toUShort(), "outpoint of a temporary monitor from the ChainMonitor")
                val nodeOne = a.p.graph.readOnly().channel(scid)!!.getNodeOne().asSlice()
                check(nodeOne.contentEquals(a.nodeId) || nodeOne.contentEquals(b.nodeId)) { "interior NodeId of a temporary ChannelInfo: ${nodeOne.hex()}" }
                checkEq(ChannelId.v1FromFundingOutpoint(OutPoint(txid, 0u)).getA(), txid, "temporary as an argument")
                checkEq(a.cm.getCurrentConfig().getChannelHandshakeConfig().getAnnounceForForwarding(), true, "nested config getters")
                check(a.chainMonitor!!.getClaimableBalances(a.cm.listChannels()).isEmpty())
                check(a.chainMonitor!!.getClaimableBalances(emptyList()).size == 1)
            }
            check(hammer.rounds > 0)
        }
        s.teardown()
    }

    // A narrow race in uniffi's generated Kotlin (no reachabilityFence around `lower()`): a
    // temporary passed as an argument may be collected, and its native object freed by the Cleaner
    // thread, between reading its pointer and native code cloning it. Hammer it from many threads.
    Registry.test("temporaries-as-arguments-under-gc-from-many-threads") {
        val errors = ConcurrentLinkedQueue<Throwable>()
        val threads = Runtime.getRuntime().availableProcessors().coerceIn(4, 16)
        Gc.Hammer().use {
            val workers = (0 until threads).map { t ->
                Thread {
                    try {
                        val txid = ByteArray(32) { (it + t).toByte() }
                        for (i in 0 until 4000) {
                            val idx = (i % 200).toUShort()
                            val id = ChannelId.v1FromFundingOutpoint(OutPoint(txid.copyOf(), idx)).getA()
                            val expected = txid.copyOf()
                            expected[30] = (expected[30].toInt() xor (idx.toInt() shr 8)).toByte()
                            expected[31] = (expected[31].toInt() xor (idx.toInt() and 0xff)).toByte()
                            if (!id.contentEquals(expected)) throw CheckFailed("wrong channel id ${id.hex()} for ${txid.hex()}:$idx")
                        }
                    } catch (e: Throwable) { errors.add(e) }
                }.apply { start() }
            }
            workers.forEach { it.join() }
        }
        errors.poll()?.let { throw it }
    }

    // 0d48e557 and friends: objects handed to a callback and kept past its return.
    Registry.test("objects-received-in-callbacks-outlive-the-callback") {
        val records = ConcurrentLinkedQueue<Record>()
        val monitors = ConcurrentLinkedQueue<ChannelMonitor>()
        val tracker = Tracker()
        val chain = newChain()
        val customize = TestNode.Customize(
            logger = { inner -> RecordKeepingLogger(inner, records, 100) },
            persister = { store, entropy, signers -> AnyPersist(MonitorKeepingPersister(AnyPersist(TestPersister(store, false, entropy, signers)), monitors)) },
        )
        val a = TestNode(1, NodeConfig(), chain, tracker = tracker, customize = customize)
        val b = TestNode(2, NodeConfig(), chain, tracker = tracker)
        val s = Scenario(LifecycleOpts(), nodes = Pair(a, b), chain = chain)
        Gc.Hammer().use {
            s.connect()
            s.openChannel()
            val invoice = s.createInvoice("kept objects")
            s.sendPayment(invoice)
            s.claimPayment(invoice)
            a.custom.toSend.add(Pair(b.nodeId, byteArrayOf(1, 2, 3)))
            s.net.settle()
        }
        // Log records kept from the callbacks are still whole.
        checkEq(records.size, 100, "records kept")
        for (r in records) {
            check(r.getModulePath().startsWith("lightning")) { "module path of a kept record: ${r.getModulePath()}" }
            check(r.getArgs().isNotEmpty() && r.getLine() > 0u && r.getFile().endsWith(".rs")) { "kept record: ${r.getFile()}:${r.getLine()} ${r.getArgs()}" }
            r.getLevel()
        }
        // The monitors handed to Persist: usable later, and each is the state as of *its* call
        // (a snapshot), not a live view of the monitor inside the ChainMonitor.
        check(monitors.size >= 3) { "only ${monitors.size} persist calls" }
        val ids = monitors.map { it.getLatestUpdateId() }
        checkEq(ids, ids.sorted(), "update ids of the kept monitors, in call order")
        check(ids.first() < ids.last()) { "kept monitors all show the same update id: $ids" }
        checkEq(monitors.first().getFundingTxo().getTxid(), s.fundingTx.txid(), "funding txid of the first kept monitor")
        val live = a.chainMonitor!!.getMonitor(s.channelId)
        checkEq(live.getLatestUpdateId(), ids.last(), "the ChainMonitor's monitor vs the last one persisted")
        // `getMonitor`, in contrast, hands out a live view of the monitor inside the ChainMonitor
        // (`live` above is one), of which `asChannelMonitor()` takes a snapshot:
        val before = live.asChannelMonitor()
        val invoice2 = s.createInvoice("second", 1_000_000)
        a.cm.payForBolt11Invoice(invoice2, ByteArray(32) { 5 }, null, OptionalBolt11PaymentParams.default())
        s.net.settle()
        check(live.getLatestUpdateId() > before.getLatestUpdateId()) { "the view obtained earlier did not follow a new payment's monitor update" }
        checkEq(a.chainMonitor!!.getMonitor(s.channelId).getLatestUpdateId(), live.getLatestUpdateId(), "a view obtained now vs the one obtained earlier")
        checkEq(before.getLatestUpdateId(), ids.last(), "a copy of the monitor made earlier does not follow later updates")
        // The custom message the handler received (a native handle on the Kotlin object `read` returned).
        checkEq(b.custom.received.peek().payload, byteArrayOf(1, 2, 3), "custom message")
        s.teardown()
    }

    // 5b51b512: objects created inside a callback and referenced by nothing once it returns.
    Registry.test("objects-built-inside-callbacks-under-gc") {
        val built = AtomicInteger()
        val chain = newChain()
        val a = TestNode(1, NodeConfig(keys = KeysMode.FULL_WRAPPED), chain, customize = TestNode.Customize(router = { r, _, _ -> AnyRouter(HandBuildingRouter(r, built)) }))
        val b = TestNode(2, NodeConfig(keys = KeysMode.FULL_WRAPPED), chain)
        val s = Scenario(LifecycleOpts(), nodes = Pair(a, b), chain = chain)
        Gc.Hammer().use {
            s.connect()
            s.openChannel()
            for (i in 0 until 5) {
                val inbound = b.cm.createInboundPayment(null, 3600u, null, null)
                val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(b.nodeId, 42u), 5_000uL)
                // Custom TLVs for the recipient, attached with the builder-style method (which updates the object in place).
                val onion = RecipientOnionFields.secretOnly(inbound.b, 5_000uL)
                onion.withCustomTlvs(RecipientCustomTlvs(listOf(TupleU64Bytes(65537uL, byteArrayOf(i.toByte(), 2, 3)))))
                a.cm.sendPayment(inbound.a, onion, ByteArray(32) { i.toByte() }, params, Retry.Attempts(0u))
                val claimable = s.expectEvent<Event.PaymentClaimable>(b)
                val tlvs = claimable.onionFields!!.customTlvs()
                check(tlvs.size == 1 && tlvs[0].a == 65537uL && tlvs[0].b.contentEquals(byteArrayOf(i.toByte(), 2, 3))) { "custom TLVs received: $tlvs" }
                b.cm.claimFundsWithKnownCustomTlvs(paymentPurposePreimage(claimable.purpose)!!)
                s.expectEvent<Event.PaymentClaimed>(b)
                s.expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
            }
        }
        checkEq(built.get(), 5, "routes built by hand in Kotlin")
        check(a.channelSignerCalls.get() > 50) { "Kotlin channel signer calls: ${a.channelSignerCalls.get()}" }
        s.teardown()
    }

    // 01fa6524: objects which native code consumes. The safe analog of a moved-from C object.
    Registry.test("consumed-one-shot-objects-fail-cleanly-when-reused") {
        val km = KeysManager(ByteArray(32) { 3 }, 1uL, 1u, true)
        val ignoring = IgnoringMessageHandler()
        val erroring = ErroringMessageHandler()
        val logs = AtomicLong()
        val handler = MessageHandler(erroring.asChannelMessageHandler(), ignoring.asRoutingMessageHandler(), ignoring.asOnionMessageHandler(), null, ignoring.asSendOnlyMessageHandler())
        val pm = PeerManager(handler, 1u, ByteArray(32), AnyLogger(TestLogger("pm", logs)), km.asNodeSigner())
        checkEq(pm.listPeers().size, 0, "peers of a fresh PeerManager")
        val e = expectThrows<InternalException>("second use of a consumed MessageHandler") {
            PeerManager(handler, 1u, ByteArray(32), AnyLogger(TestLogger("pm", logs)), km.asNodeSigner())
        }
        Log.v { "reusing a consumed MessageHandler: ${e.message}" }
        handler.destroy()
        checkEq(pm.listPeers().size, 0, "the first PeerManager is unaffected")
    }

    // 29a95739/d236cdeb and friends: by-value arguments are copies; the caller's object stays its own.
    Registry.test("arguments-are-copied-not-shared-or-consumed") {
        val handshake = ChannelHandshakeConfig.default()
        handshake.setMinimumDepth(11u)
        val config = UserConfig.default()
        config.setChannelHandshakeConfig(handshake)
        handshake.setMinimumDepth(12u)
        checkEq(config.getChannelHandshakeConfig().getMinimumDepth(), 11u, "config holds its own copy of what was set")
        // Getters return copies too: changing one does not write through.
        config.getChannelHandshakeConfig().setMinimumDepth(13u)
        checkEq(config.getChannelHandshakeConfig().getMinimumDepth(), 11u, "a getter's result is a copy")
        // The same object can be passed by value again and again and used afterwards.
        val chain = newChain()
        val n1 = TestNode(41, NodeConfig(), chain, customize = TestNode.Customize(userConfig = { it.setChannelHandshakeConfig(handshake) }))
        val n2 = TestNode(42, NodeConfig(), chain, customize = TestNode.Customize(userConfig = { it.setChannelHandshakeConfig(handshake) }))
        checkEq(n1.cm.getCurrentConfig().getChannelHandshakeConfig().getMinimumDepth(), 12u, "first manager's config")
        checkEq(n2.cm.getCurrentConfig().getChannelHandshakeConfig().getMinimumDepth(), 12u, "second manager's config")
        handshake.setMinimumDepth(14u)
        checkEq(n1.cm.getCurrentConfig().getChannelHandshakeConfig().getMinimumDepth(), 12u, "manager's config after the caller changed its object")
        checkEq(handshake.getMinimumDepth(), 14u, "the caller's object")
    }

    // d4846238: equality and hashing follow the native value, not the wrapper's identity.
    Registry.test("equality-and-hashing-follow-the-native-value") {
        val a = OutPoint(ByteArray(32) { 1 }, 4u)
        val b = OutPoint.read(a.write())
        check(a !== b && a == b && a.hashCode() == b.hashCode()) { "equal outpoints" }
        check(a != OutPoint(ByteArray(32) { 1 }, 5u))
        val set = HashSet<OutPoint>()
        check(set.add(a) && !set.add(b) && set.add(OutPoint(ByteArray(32) { 2 }, 4u)))
        val map = HashMap<ChannelId, String>()
        map[ChannelId.v1FromFundingOutpoint(a)] = "x"
        checkEq(map[ChannelId.v1FromFundingOutpoint(b)], "x", "ChannelId as a map key")
        checkEq(ChannelId.v1FromFundingOutpoint(a).getA()[31], (1 xor 4).toByte(), "channel id: txid xor output index")
        checkEq(ChannelId.v1FromFundingOutpoint(OutPoint(ByteArray(32), 4u)).getA()[31], 4.toByte(), "channel id of an all-zero txid, index 4")
        val pk = "02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619".unhex()
        checkEq(NodeId.fromPubkey(pk), NodeId.fromSlice(pk), "NodeId equality")
        checkEq(NodeId.fromPubkey(pk).toString(), pk.hex(), "NodeId Display")
        check(a.toString().isNotEmpty()) { "Debug output of an OutPoint" }
    }
}
