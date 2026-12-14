// What the old suite did through its Java-side ChannelManagerConstructor helper, expressed with
// the raw API: LDK's BackgroundProcessor driving a node (events, persistence and HTLC forwarding
// on a thread spawned by native code, calling into Kotlin), and bringing nodes back from what was
// persisted - including the ways that must fail.
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private const val MANAGER_KEY = "//manager"
private const val GRAPH_KEY = "//network_graph"
private const val SCORER_KEY = "//scorer"

/** Starts a BackgroundProcessor whose Kotlin callbacks nothing else references; returns weak references to them. */
private fun startAndAbandonBackground(node: TestNode, store: MemoryKvStore): List<WeakReference<*>> {
    var handler: BackgroundEventHandler? = null
    val bp = node.startBackground(store) { q -> BackgroundEventHandler(q).also { handler = it } }
    Thread.sleep(150)
    return listOf(WeakReference(bp), WeakReference(handler!!))
}

fun registerBackgroundTests() = Registry.group("background") {
    val logs = AtomicLong()

    // HumanObjectPeerTest's use_chan_manager_constructor: the whole lifecycle with the background
    // processor delivering the events, a restart from what it persisted in the middle.
    Registry.test("lifecycle-driven-by-the-background-processor-with-restart") {
        val s = Scenario(LifecycleOpts(threadedNet = true))
        val stores = listOf(MemoryKvStore(), MemoryKvStore())
        var handlerA: BackgroundEventHandler? = null
        var bpA = s.a.startBackground(stores[0]) { q -> BackgroundEventHandler(q).also { handlerA = it } }
        var bpB = s.b.startBackground(stores[1])
        s.connect()
        s.openChannel()
        val invoice = s.createInvoice("background")
        s.sendPayment(invoice)
        s.claimPayment(invoice)

        // Events and persistence arrived on threads the JVM did not start.
        val main = Thread.currentThread().name
        check(handlerA!!.threads.isNotEmpty() && main !in handlerA!!.threads) { "event handler threads: ${handlerA!!.threads}" }
        check(stores[0].threads.isNotEmpty() && main !in stores[0].threads) { "store threads: ${stores[0].threads}" }
        check(stores[0].writeCount(MANAGER_KEY) >= 1 && stores[0].data[MANAGER_KEY]!!.size > 1) { "the ChannelManager was not persisted: ${stores[0].writes}" }

        // Stopping persists everything a last time: the network graph and the scorer among it.
        // (Off the network first: what is persisted on stopping is then what the nodes are restarted from.)
        s.net.shutdown(s.a); s.net.shutdown(s.b)
        bpA.stop(); bpB.stop()
        for (store in stores) {
            check(store.writeCount(GRAPH_KEY) >= 1 && store.data[GRAPH_KEY]!!.size > 1) { "network graph not persisted on stop: ${store.writes}" }
            check(store.writeCount(SCORER_KEY) >= 1 && store.data[SCORER_KEY]!!.size > 1) { "scorer not persisted on stop: ${store.writes}" }
        }
        expectThrows<InternalException>("stopping a stopped BackgroundProcessor") { bpA.stop() }
        expectThrows<InternalException>("joining a stopped BackgroundProcessor") { bpA.join() }

        // Restart both nodes from what is in the stores (the monitors from the Kotlin Persist's store).
        val oldA = s.a; val oldB = s.b
        fun restore(old: TestNode, store: MemoryKvStore) = TestNode(old.seed, old.cfg, s.chain,
            Restore(store.data[MANAGER_KEY]!!, old.monitorStore.bytes.values.toList(), graphBytes = store.data[GRAPH_KEY], scorerBytes = store.data[SCORER_KEY]),
            tracker = s.tracker, utxos = old.utxos)
        s.a = restore(oldA, stores[0]); s.b = restore(oldB, stores[1])
        checkEq(s.a.p.graph.readOnly().listChannels().size, 1, "channels in the restored network graph")
        checkEq(s.a.cm.listChannels().size, 1, "channels of the restored manager")
        bpA = s.a.startBackground(stores[0]); bpB = s.b.startBackground(stores[1])
        s.connect()
        // (LDK replays the events of recently completed payments after a restart.)
        Thread.sleep(200)
        val replayed = (s.a.drainEvents() + s.b.drainEvents()).map { it::class.simpleName }
        check(replayed.all { it in setOf("PaymentClaimed", "PaymentSent", "PaymentPathSuccessful") }) { "events after the restart: $replayed" }
        // A second payment, then close, all through the new background processors.
        val invoice2 = s.createInvoice("after restart")
        s.a.cm.payForBolt11Invoice(invoice2, ByteArray(32) { 9 }, null, OptionalBolt11PaymentParams.default())
        s.claimPayment(invoice2)
        s.a.cm.closeChannel(s.channelId, s.b.nodeId)
        check(s.expectEvent<Event.ChannelClosed>(s.b).reason is ClosureReason.CounterpartyInitiatedCooperativeClosure)
        check(s.expectEvent<Event.ChannelClosed>(s.a).reason is ClosureReason.LocallyInitiatedCooperativeClosure)
        bpA.stop(); bpB.stop()
        s.teardown()
    }

    // 01bfdc1c (PR #100): what happens to the background thread when nobody holds its handle.
    Registry.test("background-processor-stops-when-it-is-garbage-collected") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val node = TestNode(1, NodeConfig(), chain)
        val store = MemoryKvStore()
        val refs = startAndAbandonBackground(node, store)
        // Dropping the last reference stops and joins the thread (the native Drop, run by uniffi's
        // cleaner thread), which releases the Kotlin callbacks it was using.
        check(Gc.awaitCleared(refs, 15_000)) { "the abandoned BackgroundProcessor (or its EventHandler) was never released" }
        val writesAfterStop = store.writeCount(MANAGER_KEY)
        node.cm.createInboundPayment(null, 3600u, null, null)   // would be noticed and persisted by a live processor
        Thread.sleep(300)
        checkEq(store.writeCount(MANAGER_KEY), writesAfterStop, "manager persists after the processor was collected")
        check(store.writeCount(SCORER_KEY) >= 1) { "the final persistence pass did not run: ${store.writes}" }
        // The node itself is unharmed and can be given a new one.
        val bp = node.startBackground(store)
        bp.stop()
    }

    Registry.test("exception-in-a-callback-on-the-background-thread") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val s = Scenario(LifecycleOpts(threadedNet = true), chain = chain)
        val seen = AtomicInteger()
        val bp = s.b.startBackground(MemoryKvStore()) { _ ->
            object : EventHandler { override fun handleEvent(event: Event) { seen.incrementAndGet(); throw IllegalStateException("handler bug") } }
        }
        s.connect()
        s.a.cm.createChannel(s.b.nodeId, 100_000uL, 0uL, ByteArray(16), null, null)
        s.net.settle()
        waitFor("the event handler to be called") { seen.get() >= 1 }
        // The background thread died of the panic; stopping it reports that rather than hanging or crashing.
        val e = expectThrows<InternalException>("stopping a BackgroundProcessor whose thread panicked") { bp.stop() }
        Log.v { "stop() after a panic on the background thread: ${e.message}" }
        checkEq(seen.get(), 1, "calls of the throwing handler")
        // Other objects are unaffected.
        checkEq(s.a.cm.listChannels().size, 1, "the other node")
        s.net.close()
    }

    // A native Persist (MonitorUpdatingPersister) writing through a Kotlin KVStore, and a restart
    // from nothing but that store - then the same with LDK's FilesystemStore.
    for (kind in listOf("kotlin-kvstore", "filesystem-store")) Registry.test("monitor-updating-persister-over-$kind-and-restart") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val dir = java.nio.file.Files.createTempDirectory("ldk-kotlin-test")
        try {
            val memory = MemoryKvStore()
            fun kv(): AnyKvStoreSync = if (kind == "kotlin-kvstore") AnyKvStoreSync(memory) else FilesystemStore(dir.toString()).asKvStoreSync()
            val customize = { TestNode.Customize(persister = { _, entropy, signers ->
                MonitorUpdatingPersister(kv(), AnyLogger(TestLogger("mup", logs)), 3uL, entropy, signers, AnyBroadcasterInterface(TestBroadcaster(Broadcasts())), AnyFeeEstimator(TestFeeEstimator())).asPersist() }) }
            val a = TestNode(1, NodeConfig(), chain, customize = customize())
            val b = TestNode(2, NodeConfig(), chain)
            val s = Scenario(LifecycleOpts(), nodes = Pair(a, b), chain = chain)
            s.connect(); s.openChannel()
            val invoice = s.createInvoice("persisted")
            s.sendPayment(invoice); s.claimPayment(invoice)
            if (kind == "kotlin-kvstore") {
                check(memory.data.keys.any { it.startsWith("monitors/") }) { "no monitor in the Kotlin store: ${memory.data.keys}" }
                check(memory.data.keys.any { it.startsWith("monitor_updates/") }) { "no monitor updates in the Kotlin store: ${memory.data.keys}" }
            } else {
                check(java.io.File(dir.toFile(), "monitors").list()!!.size == 1) { "no monitor file on disk" }
            }

            // Restart `a` from the store alone.
            s.net.shutdown(a); s.net.shutdown(b)
            val managerBytes = a.cm.write()
            val keys = KeysManager(a.keySeed, 1uL, 1u, true)
            val reader = MonitorUpdatingPersister(kv(), AnyLogger(TestLogger("mup", logs)), 3uL, keys.asEntropySource(), keys.asSignerProvider(), AnyBroadcasterInterface(TestBroadcaster(Broadcasts())), AnyFeeEstimator(TestFeeEstimator()))
            val monitors = reader.readAllChannelMonitorsWithUpdates()
            checkEq(monitors.size, 1, "monitors read back")
            checkEq(monitors[0].b.getFundingTxo().getTxid(), s.fundingTx.txid(), "restored monitor's funding txid")
            checkEq(monitors[0].a.getBlockHash(), chain.tipHash, "restored monitor's best block")
            checkEq(monitors[0].b.getLatestUpdateId(), a.chainMonitor!!.getMonitor(s.channelId).getLatestUpdateId(), "restored monitor's update id")
            val a2 = TestNode(1, NodeConfig(), chain, Restore(managerBytes, emptyList(), monitorObjects = monitors.map { it.b }), customize = customize())
            val b2 = TestNode(2, NodeConfig(), chain, b.snapshot())
            s.a = a2; s.b = b2
            s.connect()
            // (LDK replays the events of recently completed payments after a restart.)
            val replayed = (s.a.drainEvents() + s.b.drainEvents()).map { it::class.simpleName }
            check(replayed.all { it in setOf("PaymentClaimed", "PaymentSent", "PaymentPathSuccessful") }) { "events after the restart: $replayed" }
            val invoice2 = s.createInvoice("after restart")
            s.a.cm.payForBolt11Invoice(invoice2, ByteArray(32) { 3 }, null, OptionalBolt11PaymentParams.default())
            s.claimPayment(invoice2)
            s.extraPaidSat = PAYMENT_MSAT / 1000
            s.closeChannel()
            s.teardown()
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    // ccfdc89b and the other ways ChannelManagerConstructor reported InvalidSerializedDataException.
    Registry.test("restoring-from-bad-data-fails-with-decode-errors") {
        val s = Scenario(LifecycleOpts())
        s.connect(); s.openChannel()
        val early = s.a.snapshot()
        val invoice = s.createInvoice("x")
        s.sendPayment(invoice); s.claimPayment(invoice)
        val late = s.a.snapshot()
        val keys = KeysManager(s.a.keySeed, 1uL, 1u, true)
        fun read(manager: ByteArray, monitors: List<ChannelMonitor>): TupleBlockLocatorChannelManager {
            // A throw-away set of components, as a restarting application would build.
            val logger = AnyLogger(TestLogger("restore", logs))
            val broadcaster = AnyBroadcasterInterface(TestBroadcaster(Broadcasts()))
            val fee = AnyFeeEstimator(TestFeeEstimator())
            val chainMonitor = ChainMonitor(null, broadcaster, logger, fee, AnyPersist(TestPersister(MonitorStore(), false, keys.asEntropySource(), keys.asSignerProvider())),
                keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)
            val graph = NetworkGraph(NETWORK, logger)
            val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, logger)
            return channelManagerRead(manager, keys.asEntropySource(), keys.asNodeSigner(), keys.asSignerProvider(), fee, chainMonitor.asWatch(), broadcaster,
                DefaultRouter(graph, logger, keys.asEntropySource(), scorer.asScore(), ProbabilisticScoringFeeParameters.default()).asRouter(),
                DefaultMessageRouter(graph, keys.asEntropySource()).asMessageRouter(), logger, UserConfig.default(), monitors)
        }
        fun monitor(bytes: ByteArray) = channelMonitorRead(bytes, keys.asEntropySource(), keys.asSignerProvider()).b

        // The good case first, so that the failures below are down to the data.
        val ok = read(late.managerBytes, listOf(monitor(late.monitorBytes[0])))
        checkEq(ok.b.listChannels().size, 1, "channels restored")
        checkEq(ok.a.getBlockHash(), s.chain.tipHash, "restored tip")
        checkEq(ok.a.getHeight(), s.chain.height.toUInt(), "restored height")

        // The same monitor twice (two objects, then the very same object twice): LDK itself keys the
        // monitors by channel and silently keeps one. Rejecting duplicates was the Java helper's
        // doing (ccfdc89b); its check is a one-liner here because OutPoints compare by value.
        val once = monitor(late.monitorBytes[0])
        for (dup in listOf(listOf(monitor(late.monitorBytes[0]), monitor(late.monitorBytes[0])), listOf(once, once))) {
            checkEq(read(late.managerBytes, dup).b.listChannels().size, 1, "channels restored from duplicate monitors")
            check(dup.map { it.getFundingTxo() }.toSet().size < dup.size) { "duplicate monitors not detected by funding outpoint" }
        }
        checkEq(once.getFundingTxo().getTxid(), s.fundingTx.txid(), "a monitor object is still usable after being passed to a restore")
        // A monitor from before the manager's latest state
        expectThrows<DecodeException>("stale monitor") { read(late.managerBytes, listOf(monitor(early.monitorBytes[0]))) }
        // Garbage and truncation
        expectThrows<DecodeException>("garbage manager") { read(byteArrayOf(0, 1, 2, 3), emptyList()) }
        expectThrows<DecodeException>("truncated manager") { read(late.managerBytes.copyOf(late.managerBytes.size / 2), listOf(monitor(late.monitorBytes[0]))) }
        expectThrows<DecodeException>("garbage monitor") { monitor(ByteArray(8)) }
        expectThrows<DecodeException>("truncated monitor") { monitor(late.monitorBytes[0].copyOf(100)) }
        expectThrows<DecodeException>("empty input") { read(ByteArray(0), emptyList()) }
        s.teardown()
    }

    // The monitor objects handed to a restored node are copied in: the caller's are snapshots.
    Registry.test("restore-with-load-existing-monitor-and-monitor-object-reuse") {
        val s = Scenario(LifecycleOpts())
        s.connect(); s.openChannel()
        s.net.shutdown(s.a); s.net.shutdown(s.b)
        val snap = s.a.snapshot()

        val keys = KeysManager(s.a.keySeed, 1uL, 1u, true)
        val logger = AnyLogger(TestLogger("node1", logs))
        val broadcasts = Broadcasts()
        val broadcaster = AnyBroadcasterInterface(TestBroadcaster(broadcasts))
        val fee = AnyFeeEstimator(TestFeeEstimator())
        val store = MonitorStore()
        val chainMonitor = ChainMonitor(null, broadcaster, logger, fee, AnyPersist(TestPersister(store, false, keys.asEntropySource(), keys.asSignerProvider(), strict = false)),
            keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)
        val graph = NetworkGraph(NETWORK, logger)
        val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, logger)
        val mon = channelMonitorRead(snap.monitorBytes[0], keys.asEntropySource(), keys.asSignerProvider()).b
        val cm = channelManagerRead(snap.managerBytes, keys.asEntropySource(), keys.asNodeSigner(), keys.asSignerProvider(), fee, chainMonitor.asWatch(), broadcaster,
            DefaultRouter(graph, logger, keys.asEntropySource(), scorer.asScore(), ProbabilisticScoringFeeParameters.default()).asRouter(),
            DefaultMessageRouter(graph, keys.asEntropySource()).asMessageRouter(), logger, UserConfig.default(), listOf(mon)).b
        // `load_existing_monitor`: registers a monitor known to be persisted already, without a persist call.
        checkEq(chainMonitor.loadExistingMonitor(mon.channelId(), mon), ChannelMonitorUpdateStatus.COMPLETED, "load_existing_monitor")
        checkEq(store.newCalls.get(), 0L, "persist calls for an existing monitor")
        checkEq(chainMonitor.listMonitors(), listOf(s.channelId), "monitors in the ChainMonitor")
        expectThrows<UnitException.Unit>("loading the same monitor twice") { chainMonitor.loadExistingMonitor(mon.channelId(), mon) }
        // Our `mon` was copied into the ChainMonitor: still usable, and a snapshot from here on.
        val idAtLoad = mon.getLatestUpdateId()
        checkEq(cm.listChannels().size, 1, "channels")
        cm.forceCloseAllChannelsBroadcastingLatestTxn("bye")
        check(chainMonitor.getMonitor(s.channelId).getLatestUpdateId() > idAtLoad) { "the ChainMonitor's monitor did not see the force-close" }
        checkEq(mon.getLatestUpdateId(), idAtLoad, "the caller's monitor object after the ChainMonitor's copy was updated")
        checkEq(broadcasts.size(), 1, "commitment transactions broadcast")
    }
}
