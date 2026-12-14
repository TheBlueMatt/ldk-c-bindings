// A complete LDK node assembled from the bindings alone - the Kotlin equivalent of
// ldk-uniffi-tests/node.py, with every pluggable component selectable between LDK's native
// implementation and one written in Kotlin (see NodeConfig).
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

const val NETWORK: String = "regtest"

enum class KeysMode { NATIVE, WRAPPED, FULL_WRAPPED }
enum class WatchMode { CHAIN_MONITOR, MANUAL }
enum class ChainSyncMode { LISTEN, CONFIRM }

data class NodeConfig(
    /** Key management: the native `KeysManager`, Kotlin wrappers around it, or also Kotlin channel signers. */
    val keys: KeysMode = KeysMode.NATIVE,
    /** `chain::Watch`: LDK's `ChainMonitor` (with a Kotlin `Persist`), or a `Watch` written in Kotlin. */
    val watch: WatchMode = WatchMode.CHAIN_MONITOR,
    /** The Kotlin `Persist` returns `IN_PROGRESS` and completes monitor updates later. */
    val asyncPersist: Boolean = false,
    /**
     * How an async `Persist` reports completion: through its own `getAndClearCompletedUpdates` (the
     * provided trait method, implemented in Kotlin), or by the node calling `channelMonitorUpdated`.
     */
    val completeViaPersist: Boolean = false,
    /** Score routes with a `Score` written in Kotlin (in the `DefaultRouter`, and in a Kotlin router's `findRoute` call). */
    val kotlinScorer: Boolean = false,
    /** A `Router` written in Kotlin (delegating to `DefaultRouter`) rather than the native one directly. */
    val foreignRouter: Boolean = false,
    /** A Kotlin `MessageRouter` which fails everything (as in the old test) rather than `DefaultMessageRouter`. */
    val foreignMessageRouter: Boolean = false,
    /** Give the `ChainMonitor` a Kotlin `chain::Filter`. */
    val useFilter: Boolean = false,
    /** `P2PGossipSync` (with a Kotlin `UtxoLookup`) as routing handler, or `IgnoringMessageHandler`. */
    val p2pGossip: Boolean = true,
    /** A Kotlin `CustomMessageHandler`, or the default native `IgnoringMessageHandler`. */
    val customMessages: Boolean = true,
    val chainSync: ChainSyncMode = ChainSyncMode.LISTEN,
    val announceChannels: Boolean = true,
    /** Negotiate anchor channels (LDK's default; force-closing them needs a wallet to pay the fees - see AnchorTests). */
    val anchors: Boolean = false,
    /** Drop every Kotlin reference to objects only native code needs once the node is built. */
    val dropRefs: Boolean = false,
)

/** Weak references to objects which must (not) be collectable at various points of a test. */
class Tracker {
    class Entry(val name: String, val ref: WeakReference<Any>)
    val entries = java.util.concurrent.ConcurrentLinkedQueue<Entry>()
    fun <T : Any> track(name: String, obj: T): T { entries.add(Entry(name, WeakReference(obj))); return obj }
    fun alive(): List<String> = entries.filter { it.ref.get() != null }.map { it.name }
    fun cleared(): List<String> = entries.filter { it.ref.get() == null }.map { it.name }
    fun awaitAllCleared(timeoutMs: Long = 10_000): List<String> {
        val t0 = System.currentTimeMillis()
        Gc.awaitCleared(entries.map { it.ref }, timeoutMs)
        Log.v { "waited ${System.currentTimeMillis() - t0}ms for ${entries.size} tracked objects to be collected; alive: ${alive()}" }
        return alive()
    }
}

/** What is needed to bring a node back: its serialized manager and monitors (bytes and/or objects). */
class Restore(
    val managerBytes: ByteArray,
    val monitorBytes: List<ByteArray>,
    /** If set, these already-deserialized monitors (made with *another* node object's keys) are used as they are. */
    val monitorObjects: List<ChannelMonitor>? = null,
    val graphBytes: ByteArray? = null,
    val scorerBytes: ByteArray? = null,
)

/** The LDK objects which only native code needs once the node is built. */
class Parts(
    // Every trait slot is filled with a handle: `AnyX(kotlinImplementation)`, or a native object's `asX()`.
    val logger: AnyLogger, val feeEstimator: AnyFeeEstimator, val broadcaster: AnyBroadcasterInterface,
    val keysManager: KeysManager, val entropy: AnyEntropySource, val nodeSigner: AnyNodeSigner, val signerProvider: AnySignerProvider,
    val persister: AnyPersist?, val filter: AnyFilter?, val graph: NetworkGraph, val scorer: ProbabilisticScorer,
    /** What routers and the background processor score with: the native scorer's handle, or one wrapping a Kotlin `Score`. */
    val scorerHandle: AnyScore,
    val defaultRouter: DefaultRouter, val router: AnyRouter, val messageRouter: AnyMessageRouter, val userConfig: UserConfig,
    val gossip: P2pGossipSync?, val onionMessenger: OnionMessenger, val customHandler: AnyCustomMessageHandler?,
)

class TestNode(
    val seed: Int,
    val cfg: NodeConfig,
    val chain: FakeChain,
    restore: Restore? = null,
    val tracker: Tracker = Tracker(),
    val utxos: UtxoState = UtxoState(),
    /** Lets a test replace or wrap components before the node is assembled. */
    customize: Customize = Customize(),
) : NetPeer {
    class Liquidity(val service: LiquidityServiceConfig?, val client: LiquidityClientConfig?, val store: KvStoreSync, val timeProvider: TimeProvider? = null)
    class Customize(
        val router: ((AnyRouter, NetworkGraph, AnyEntropySource) -> AnyRouter)? = null,
        val persister: ((MonitorStore, AnyEntropySource, AnySignerProvider) -> AnyPersist)? = null,
        /** Replaces the scorer handle the routers use (given the native scorer's own handle). */
        val scorerHandle: ((AnyScore) -> AnyScore)? = null,
        /** Gives the node a `LiquidityManagerSync` (which then is its custom message handler). */
        val liquidity: Liquidity? = null,
        val dnsResolver: AnyDnsResolverMessageHandler? = null,
        val logger: ((Logger) -> Logger)? = null,
        /** Wraps the node's Kotlin CustomMessageHandler (with `cfg.customMessages`). */
        val customHandler: ((CustomMessageHandler, CustomMessages) -> CustomMessageHandler)? = null,
        val messageRouter: ((AnyMessageRouter, AnyEntropySource) -> AnyMessageRouter)? = null,
        val customOnionHandler: AnyCustomOnionMessageHandler? = null,
        val onionHandler: ((AnyOnionMessageHandler) -> AnyOnionMessageHandler)? = null,
        val offersHandler: ((AnyOffersMessageHandler) -> AnyOffersMessageHandler)? = null,
        val userConfig: ((UserConfig) -> Unit)? = null,
    )

    // --- Kotlin-side state; never references LDK objects.
    val name = "node$seed"
    val keySeed = ByteArray(32) { (it xor seed).toByte() }
    val broadcasts = Broadcasts()
    val monitorStore = MonitorStore()
    val filterAdditions: MutableSet<String> = java.util.Collections.synchronizedSet(HashSet())
    val custom = CustomMessages()
    val logCount = AtomicLong()
    val entropyCalls = AtomicLong()
    val nodeSignerCalls = AtomicLong()
    val signerProviderCalls = AtomicLong()
    val channelSignerCalls = AtomicLong()
    val routerCalls = AtomicLong()
    val kotlinScore = KotlinScoreState()
    val messageRouterCalls = AtomicLong()
    var syncedHeight = 0

    // --- The LDK objects a test needs to drive the node.
    val cm: ChannelManager
    override val pm: PeerManager
    /** null with a Kotlin `Watch` - and after `forgetChainMonitor()`. */
    var chainMonitor: ChainMonitor?
        private set
    val manualWatch: ManualWatch?
    val liquidity: LiquidityManagerSync?
    override val nodeId: ByteArray
    /** The tip the manager was at when restored (null for a fresh node). */
    val restoredTip: BlockLocator?

    // --- Everything else; dropped right after construction with `cfg.dropRefs`.
    var parts: Parts?
    val p: Parts get() = parts ?: throw IllegalStateException("this node dropped its references (cfg.dropRefs)")

    init {
        val now = System.currentTimeMillis()
        val logger0: Logger = tracker.track("$name.Logger", TestLogger(name, logCount))
        val logger = AnyLogger(customize.logger?.invoke(logger0) ?: logger0)
        val feeEstimator = AnyFeeEstimator(tracker.track("$name.FeeEstimator", TestFeeEstimator()))
        val broadcaster = AnyBroadcasterInterface(tracker.track("$name.Broadcaster", TestBroadcaster(broadcasts)))

        val keysManager = KeysManager(keySeed, (now / 1000).toULong(), ((now % 1000) * 1_000_000).toUInt(), true)
        val entropy: AnyEntropySource
        val nodeSigner: AnyNodeSigner
        val signerProvider: AnySignerProvider
        if (cfg.keys == KeysMode.NATIVE) {
            entropy = keysManager.asEntropySource()
            nodeSigner = keysManager.asNodeSigner()
            signerProvider = keysManager.asSignerProvider()
        } else {
            entropy = AnyEntropySource(tracker.track("$name.WrappedEntropySource", WrappedEntropySource(keysManager.asEntropySource(), entropyCalls)))
            nodeSigner = AnyNodeSigner(tracker.track("$name.WrappedNodeSigner", WrappedNodeSigner(keysManager.asNodeSigner(), nodeSignerCalls)))
            signerProvider = AnySignerProvider(tracker.track("$name.WrappedSignerProvider",
                WrappedSignerProvider(keysManager.asSignerProvider(), cfg.keys == KeysMode.FULL_WRAPPED, signerProviderCalls, channelSignerCalls, tracker)))
        }

        val filter: AnyFilter? = if (cfg.useFilter) AnyFilter(tracker.track("$name.Filter", TestFilter(filterAdditions))) else null
        val persister: AnyPersist?
        val watch: AnyWatch
        if (cfg.watch == WatchMode.CHAIN_MONITOR) {
            persister = customize.persister?.invoke(monitorStore, entropy, signerProvider)
                ?: AnyPersist(tracker.track("$name.Persister", TestPersister(monitorStore, cfg.asyncPersist, entropy, signerProvider, viaCompletedUpdates = cfg.completeViaPersist)))
            val monitor = ChainMonitor(filter, broadcaster, logger, feeEstimator, persister, entropy, nodeSigner.getPeerStorageKey(), false)
            chainMonitor = monitor
            manualWatch = null
            watch = monitor.asWatch()
        } else {
            persister = null
            chainMonitor = null
            manualWatch = tracker.track("$name.ManualWatch", ManualWatch(broadcaster, feeEstimator, logger))
            watch = AnyWatch(manualWatch)
        }

        val graph = if (restore?.graphBytes != null) NetworkGraph.read(restore.graphBytes, logger) else NetworkGraph(NETWORK, logger)
        val decay = ProbabilisticScoringDecayParameters.default()
        val scorer = if (restore?.scorerBytes != null) ProbabilisticScorer.read(restore.scorerBytes, decay, graph, logger) else ProbabilisticScorer(decay, graph, logger)
        // Scorers reach routers as a handle: the built-in scorer's own, or one wrapping a Kotlin `Score`.
        var scorerHandle = if (cfg.kotlinScorer) AnyScore(tracker.track("$name.KotlinScore", KotlinScore(kotlinScore)))
        else scorer.asScore()
        customize.scorerHandle?.let { scorerHandle = it(scorerHandle) }
        val defaultRouter = DefaultRouter(graph, logger, entropy, scorerHandle, ProbabilisticScoringFeeParameters.default())
        // (The Kotlin router is told the node id rather than handed the ChannelManager: holding
        // the manager would make a reference cycle through native code - see GcTests.)
        val ourNodeId = nodeSigner.getNodeId(Recipient.NODE)
        var router: AnyRouter = if (cfg.foreignRouter)
            AnyRouter(tracker.track("$name.ForeignRouter", ForeignRouter(defaultRouter.asRouter(), graph, ourNodeId, cfg.p2pGossip && cfg.announceChannels, routerCalls,
                if (cfg.kotlinScorer) ForeignRouter.FreeFindRoute(scorerHandle, logger) else null)))
        else defaultRouter.asRouter()
        customize.router?.let { router = it(router, graph, entropy) }
        var messageRouter: AnyMessageRouter = if (cfg.foreignMessageRouter) AnyMessageRouter(tracker.track("$name.FailingMessageRouter", FailingMessageRouter(messageRouterCalls)))
        else DefaultMessageRouter(graph, entropy).asMessageRouter()
        customize.messageRouter?.let { messageRouter = it(messageRouter, entropy) }

        val userConfig = UserConfig.default()
        val handshake = userConfig.getChannelHandshakeConfig()
        handshake.setAnnounceForForwarding(cfg.announceChannels)
        handshake.setNegotiateAnchorsZeroFeeHtlcTx(cfg.anchors)
        userConfig.setChannelHandshakeConfig(handshake)
        customize.userConfig?.invoke(userConfig)

        if (restore == null) {
            val best = BlockLocator.fromNetwork(NETWORK)
            val params = ChainParameters(NETWORK, best)
            cm = ChannelManager(feeEstimator, watch, broadcaster, router, messageRouter, logger, entropy, nodeSigner, signerProvider, userConfig, params, (now / 1000).toUInt())
            restoredTip = null
        } else {
            val monitors = restore.monitorObjects ?: restore.monitorBytes.map { channelMonitorRead(it, entropy, signerProvider).b }
            val read = channelManagerRead(restore.managerBytes, entropy, nodeSigner, signerProvider, feeEstimator, watch, broadcaster, router, messageRouter, logger, userConfig, monitors)
            cm = read.b
            restoredTip = read.a
            syncedHeight = read.a.getHeight().toInt()
            for (mon in monitors) {
                val status = watch.watchChannel(mon.channelId(), mon)
                check(status != ChannelMonitorUpdateStatus.UNRECOVERABLE_ERROR) { "watchChannel failed on restore" }
            }
        }
        nodeId = cm.getOurNodeId()
        checkEq(nodeId, ourNodeId, "ChannelManager node id vs NodeSigner node id")

        val gossip = if (cfg.p2pGossip) P2pGossipSync(graph, AnyUtxoLookup(tracker.track("$name.UtxoLookup", TestUtxoLookup(utxos))), logger) else null
        val onionMessenger = OnionMessenger(entropy, nodeSigner, logger, cm.asNodeIdLookUp(), messageRouter,
            customize.offersHandler?.invoke(cm.asOffersMessageHandler()) ?: cm.asOffersMessageHandler(),
            cm.asAsyncPaymentsMessageHandler(), customize.dnsResolver, customize.customOnionHandler)
        liquidity = customize.liquidity?.let {
            LiquidityManagerSync.newWithCustomTimeProvider(entropy, nodeSigner, cm, AnyKvStoreSync(it.store), broadcaster, it.service, it.client, it.timeProvider?.let { tp -> AnyTimeProvider(tp) })
        }
        val customHandler = liquidity?.asCustomMessageHandler()
            ?: if (cfg.customMessages) tracker.track("$name.CustomMessageHandler", TestCustomMessageHandler(custom)).let { AnyCustomMessageHandler(customize.customHandler?.invoke(it, custom) ?: it) } else null
        val ignoring = IgnoringMessageHandler()
        val messageHandler = MessageHandler(
            cm.asChannelMessageHandler(),
            gossip?.asRoutingMessageHandler() ?: ignoring.asRoutingMessageHandler(),
            customize.onionHandler?.invoke(onionMessenger.asOnionMessageHandler()) ?: onionMessenger.asOnionMessageHandler(),
            customHandler,
            chainMonitor?.asSendOnlyMessageHandler() ?: ignoring.asSendOnlyMessageHandler(),
        )
        pm = PeerManager(messageHandler, (now / 1000).toUInt(), entropy.getSecureRandomBytes(), logger, nodeSigner)

        parts = if (cfg.dropRefs) null else Parts(logger, feeEstimator, broadcaster, keysManager, entropy, nodeSigner, signerProvider,
            persister, filter, graph, scorer, scorerHandle, defaultRouter, router, messageRouter, userConfig, gossip, onionMessenger, customHandler)
    }

    // --- Chain

    /** Feeds every block of the shared chain this node has not seen yet. Returns the manual watch's monitors' new outputs. */
    fun syncChain(): List<List<TupleTxidVecTupleU32TxOut>> {
        val watched = ArrayList<List<TupleTxidVecTupleU32TxOut>>()
        while (syncedHeight < chain.height) {
            val block = chain.blocks[syncedHeight]
            watched.addAll(connectBlock(block))
            syncedHeight = block.height
        }
        return watched
    }

    fun connectBlock(block: Block): List<List<TupleTxidVecTupleU32TxOut>> {
        val txdata = block.txs.mapIndexed { i, tx -> TupleU64Transaction(i.toULong(), tx) }
        val height = block.height.toUInt()
        val chainMonitor = chainMonitor
        check(chainMonitor != null || manualWatch != null) { "this node forgot its ChainMonitor: it cannot be told about blocks any more" }
        if (chainMonitor != null && cfg.chainSync == ChainSyncMode.LISTEN) {
            // The whole block, as the old test fed it (`Listen::block_connected`).
            cm.asListen().blockConnected(block.serialize(), height)
            chainMonitor.asListen().blockConnected(block.serialize(), height)
            return emptyList()
        }
        cm.asConfirm().transactionsConfirmed(block.header, txdata, height)
        cm.asConfirm().bestBlockUpdated(block.header, height)
        if (chainMonitor != null) {
            chainMonitor.asConfirm().transactionsConfirmed(block.header, txdata, height)
            chainMonitor.asConfirm().bestBlockUpdated(block.header, height)
            return emptyList()
        }
        // A Kotlin Watch drives its monitors itself, with whichever broadcaster etc. it likes.
        val logger = AnyLogger(TestLogger(name, logCount))
        val broadcaster = AnyBroadcasterInterface(TestBroadcaster(broadcasts))
        val fee = AnyFeeEstimator(TestFeeEstimator())
        return manualWatch!!.all().map { it.blockConnected(block.header, txdata, height, broadcaster, fee, logger) }
    }

    // --- Events and housekeeping

    /** Set while a BackgroundProcessor handles this node's events: where its EventHandler puts them. */
    @Volatile var backgroundEvents: java.util.concurrent.ConcurrentLinkedQueue<Event>? = null
    override val hasBackgroundThread: Boolean get() = backgroundEvents != null

    /**
     * Starts LDK's BackgroundProcessor for this node, with a Kotlin KVStore and EventHandler: from
     * here on events, persistence and HTLC forwarding happen on a thread native code spawned.
     */
    fun startBackground(store: KvStoreSync, handler: (java.util.concurrent.ConcurrentLinkedQueue<Event>) -> EventHandler = { BackgroundEventHandler(it) }): BackgroundProcessor {
        val queue = java.util.concurrent.ConcurrentLinkedQueue<Event>()
        backgroundEvents = queue
        val gossip = p.gossip
        return BackgroundProcessor.start(AnyKvStoreSync(store), AnyEventHandler(handler(queue)), chainMonitor!!, cm, p.onionMessenger,
            if (gossip != null) GossipSync.P2p(gossip) else GossipSync.None, pm, liquidity, null, p.logger, p.scorerHandle)
    }

    /** Hands the manager's pending events to a fresh Kotlin `EventHandler` (or takes what the background handler collected). */
    fun drainEvents(): List<Event> {
        val out = ArrayList<Event>()
        val bg = backgroundEvents
        if (bg != null) { while (true) out.add(bg.poll() ?: break); return out }
        cm.asEventsProvider().processPendingEvents(AnyEventHandler(CollectingEventHandler(out)))
        return out
    }

    /** Events from the chain monitor (or the Kotlin watch's monitors): spendable outputs etc. */
    fun drainMonitorEvents(): List<Event> {
        val out = ArrayList<Event>()
        if (backgroundEvents != null) return drainEvents()
        val chainMonitor = chainMonitor
        if (chainMonitor != null) chainMonitor.asEventsProvider().processPendingEvents(AnyEventHandler(CollectingEventHandler(out)))
        else for (mon in manualWatch!!.all()) mon.processPendingEvents(AnyEventHandler(CollectingEventHandler(out)), AnyLogger(TestLogger(name, logCount)))
        return out
    }

    /** Completes monitor updates an async `Persist` left `IN_PROGRESS`. Returns how many. */
    fun completePendingPersists(): Int {
        var n = 0
        while (true) {
            val pending = monitorStore.pending.poll() ?: break
            chainMonitor!!.channelMonitorUpdated(pending.channelId, pending.updateId)
            n++
        }
        return n
    }

    /** Work of the application's own which a test wants done on every round (returns whether it did anything). */
    @Volatile var periodicWork: (() -> Boolean)? = null

    /**
     * Forgets the Kotlin object of the ChainMonitor, as an application does which keeps only its
     * ChannelManager: native code (the manager's `Watch`) goes on using the monitor itself, but
     * this node object can no longer feed it blocks or complete its updates.
     */
    fun forgetChainMonitor() { chainMonitor = null }

    /** One round of what a background processor would do. Returns whether anything might have happened. */
    override fun tick(): Boolean {
        var busy = !cfg.completeViaPersist && completePendingPersists() > 0
        if (periodicWork?.invoke() == true) busy = true
        // (Not "busy": this stays true for as long as a payment may still be retried, and whatever
        // the forwarding produces shows up as messages on the next round anyway.)
        if (cm.needsPendingHtlcProcessing()) cm.processPendingHtlcForwards()
        return busy
    }

    fun monitors(): List<ChannelMonitor> =
        chainMonitor?.let { cmon -> cmon.listMonitors().map { cmon.getMonitor(it).asChannelMonitor() } } ?: manualWatch!!.all()

    /** Serializes the node the way a persisting application would have it on disk. */
    fun snapshot(viaObjects: Boolean = false): Restore {
        if (!cfg.completeViaPersist) completePendingPersists()
        val mons = monitors()
        return Restore(cm.write(), mons.map { it.write() },
            monitorObjects = if (viaObjects) (if (chainMonitor != null) ArrayList(monitorStore.roundTripped.values) else mons) else null,
            graphBytes = parts?.graph?.write(), scorerBytes = parts?.scorer?.write())
    }
}
