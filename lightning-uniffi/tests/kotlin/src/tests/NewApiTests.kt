// View objects (lifetime-bound guards), provided trait methods implemented in Kotlin and their
// `...Default` functions, in-place builders, objects consumed by being passed by value, scorers
// written in Kotlin, and lightning-liquidity - with the lifetime questions each of them raises.
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

// secp256k1's G, 2G, ... 6G: the public keys of the secret keys 1..6
private val PK = listOf(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
    "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
    "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556").map { it.unhex() }
private fun sk(n: Int) = ByteArray(32).also { it[31] = n.toByte() }
private fun chanKeys(a: Int, b: Int) = ChannelPublicKeys(PK[a], RevocationBasepoint(PK[b]), PK[a], DelayedPaymentBasepoint(PK[b]), HtlcBasepoint(PK[a]))
private fun chanParams(holder: Pair<Int, Int> = Pair(0, 1), counterparty: Pair<Int, Int> = Pair(2, 3), holderDelay: Int = 144, counterpartyDelay: Int = 720) =
    ChannelTransactionParameters(chanKeys(holder.first, holder.second), holderDelay.toUShort(), true,
        CounterpartyChannelTransactionParameters(chanKeys(counterparty.first, counterparty.second), counterpartyDelay.toUShort()),
        OutPoint(ByteArray(32) { 7 }, 1u), null, ChannelTypeFeatures.onlyStaticRemoteKey(), 1_000_000uL)
private fun commitmentTx(params: ChannelTransactionParameters) =
    CommitmentTransaction(42uL, PK[4], 600_000uL, 399_000uL, 253u, emptyList(), params.asHolderBroadcastable())

// Each of these returns a view whose parent no Kotlin code references any more.
private fun viewOfTemporary(delay: Int): DirectedChannelTransactionParameters = chanParams(holderDelay = delay).asCounterpartyBroadcastable()
private fun trustedOfTemporary(): TrustedCommitmentTransaction = commitmentTx(chanParams()).trust()
private fun viewAndWeakParent(): Pair<DirectedChannelTransactionParameters, WeakReference<ChannelTransactionParameters>> {
    val params = chanParams(holderDelay = 333)
    return Pair(params.asCounterpartyBroadcastable(), WeakReference(params))
}
private fun readOnlyOfTemporaryGraph(logs: AtomicLong): ReadOnlyNetworkGraph {
    val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("g", logs)))
    graph.addChannelFromPartialAnnouncement(5uL, 1000uL, 42uL, ChannelFeatures.empty(), NodeId.fromPubkey(PK[0]), NodeId.fromPubkey(PK[1]))
    return graph.readOnly()
}
/** Gives a channel its two directions (a channel is only "directed" once both sides have sent an update). */
private fun addUpdates(graph: NetworkGraph, scid: ULong) {
    for (direction in 0..1) graph.updateChannelUnsigned(UnsignedChannelUpdate(graph.getChainHash(), scid, (System.currentTimeMillis() / 1000).toUInt(),
        1u, direction.toUByte(), 40u, 1uL, 1_000_000uL, 1000u, 10u, ByteArray(0)))
}
private fun directedOfTemporaryChannel(graph: NetworkGraph): TupleDirectedChannelInfoNodeId =
    graph.readOnly().channel(5uL)!!.asDirectedTo(NodeId.fromPubkey(PK[1]))!!

/** A Listen in Kotlin whose `blockConnected` (a provided method natively) is LDK's default. */
class DefaultingListen : Listen {
    class Filtered(val header: ByteArray, val txdata: List<TupleU64Transaction>, val height: UInt)
    val filtered = ArrayList<Filtered>()
    val ownCalls = AtomicInteger()
    override fun filteredBlockConnected(header: Header, txdata: List<TupleU64Transaction>, height: UInt) { filtered.add(Filtered(header, txdata, height)) }
    override fun blockConnected(block: ByteArray, height: UInt) { ownCalls.incrementAndGet(); listenBlockConnectedDefault(this, block, height) }
    override fun blocksDisconnected(forkPointBlock: BlockLocator) {}
}

/** A DNS resolver handler which resolves nothing; its two provided methods are LDK's defaults. */
class DefaultingDnsResolver : DnsResolverMessageHandler {
    val featureCalls = AtomicInteger()
    val releaseCalls = AtomicInteger()
    override fun handleDnssecQuery(message: DnssecQuery, responder: Responder?): TupleDnsResolverMessageResponseInstruction? = null
    override fun handleDnssecProof(message: DnssecProof, context: DnsResolverContext) {}
    override fun providedNodeFeatures(): NodeFeatures { featureCalls.incrementAndGet(); return dnsResolverMessageHandlerProvidedNodeFeaturesDefault(this) }
    override fun releasePendingMessages(): List<TupleDnsResolverMessageMessageSendInstructions> { releaseCalls.incrementAndGet(); return dnsResolverMessageHandlerReleasePendingMessagesDefault(this) }
}

/** A scorer which fails on demand, and one which holds the handle it is wrapped in. */
class ScriptedScore(private val state: KotlinScoreState, @Volatile var failLookups: Boolean = false, @Volatile var failUpdates: Boolean = false) : Score {
    @Volatile var handle: AnyScore? = null
    private val inner = KotlinScore(state)
    override fun channelPenaltyMsat(candidate: CandidateRouteHop, usage: ChannelUsage, scoreParams: ProbabilisticScoringFeeParameters): ULong {
        if (failLookups) throw IllegalStateException("kaboom in channelPenaltyMsat")
        return inner.channelPenaltyMsat(candidate, usage, scoreParams)
    }
    override fun paymentPathFailed(path: Path, shortChannelId: ULong, durationSinceEpoch: Duration) {
        if (failUpdates) throw IllegalStateException("kaboom in paymentPathFailed")
        inner.paymentPathFailed(path, shortChannelId, durationSinceEpoch)
    }
    override fun paymentPathSuccessful(path: Path, durationSinceEpoch: Duration) = inner.paymentPathSuccessful(path, durationSinceEpoch)
    override fun probeFailed(path: Path, shortChannelId: ULong, durationSinceEpoch: Duration) {}
    override fun probeSuccessful(path: Path, durationSinceEpoch: Duration) {}
    override fun timePassed(durationSinceEpoch: Duration) = inner.timePassed(durationSinceEpoch)
    override fun write(): ByteArray = inner.write()
}
private fun selfHoldingScore(): WeakReference<ScriptedScore> {
    val score = ScriptedScore(KotlinScoreState())
    score.handle = AnyScore(score)
    return WeakReference(score)
}

/** A TimeProvider which holds the LiquidityManagerSync it tells the time. */
class CyclicClock : TimeProvider {
    @Volatile var manager: LiquidityManagerSync? = null
    val calls = AtomicInteger()
    override fun durationSinceEpoch(): Duration { calls.incrementAndGet(); return Duration.ofMillis(System.currentTimeMillis()) }
}
private fun lspConfig() = LiquidityServiceConfig(null, Lsps2ServiceConfig(ByteArray(32) { 42 }), Lsps5ServiceConfig.default(), true)
private fun clientConfig() = LiquidityClientConfig(Lsps1ClientConfig(null), Lsps2ClientConfig(), Lsps5ClientConfig())
private fun liquidityNode(seed: Int, chain: FakeChain, service: LiquidityServiceConfig?, client: LiquidityClientConfig?, tracker: Tracker = Tracker(),
                          clock: TimeProvider? = null, dropRefs: Boolean = false, store: MemoryKvStore = MemoryKvStore()) =
    TestNode(seed, NodeConfig(dropRefs = dropRefs, announceChannels = false), chain, tracker = tracker,
        customize = TestNode.Customize(liquidity = TestNode.Liquidity(service, client, store, clock)))
private fun liquidityCycle(tracker: Tracker): WeakReference<CyclicClock> {
    val clock = CyclicClock()
    val node = liquidityNode(61, FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash()), lspConfig(), null, tracker, clock, dropRefs = true)
    clock.manager = node.liquidity
    return WeakReference(clock)
}
private fun breakLiquidityCycle(ref: WeakReference<CyclicClock>) { ref.get()!!.manager = null }

fun registerNewApiTests() {
    val logs = AtomicLong()
    fun newChain() = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())

    Registry.group("views") {
        Registry.test("borrow-only-views-show-the-value-they-were-created-from") {
            val params = chanParams()
            val holder = params.asHolderBroadcastable()
            val cp = params.asCounterpartyBroadcastable()
            checkEq(holder.contestDelay(), 720.toUShort(), "holder-broadcastable contest delay")
            checkEq(cp.contestDelay(), 144.toUShort(), "counterparty-broadcastable contest delay")
            check(holder.isOutbound() && !cp.isOutbound())
            checkEq(holder.broadcasterPubkeys().getFundingPubkey(), PK[0], "broadcaster funding key")
            checkEq(holder.countersignatoryPubkeys().getFundingPubkey(), PK[2], "countersignatory funding key")
            checkEq(holder.fundingOutpoint(), ByteArray(32) { 7 } + byteArrayOf(1, 0, 0, 0), "funding outpoint")
            // The parent changes: existing views do not, new ones do.
            params.setHolderSelectedContestDelay(200u)
            params.setChannelValueSatoshis(2_000_000uL)
            checkEq(cp.contestDelay(), 144.toUShort(), "old view after the parent's setter")
            checkEq(holder.channelValueSatoshis(), 1_000_000uL, "old view after the parent's setter")
            checkEq(params.asCounterpartyBroadcastable().contestDelay(), 200.toUShort(), "new view")
            checkEq(params.getHolderSelectedContestDelay(), 200.toUShort(), "the parent itself")
            // The parent is destroyed: views keep their share of the value.
            params.destroy()
            checkEq(cp.contestDelay(), 144.toUShort(), "view of a destroyed parent")
            checkEq(holder.broadcasterPubkeys().getFundingPubkey(), PK[0], "object read through a view of a destroyed parent")

            // free(): the native guard is gone; calls fail like on a consumed object; twice is fine.
            cp.free()
            val freed = expectThrows<InternalException>("method on a freed view") { cp.contestDelay() }
            check(freed.message!!.contains("was freed")) { "message: ${freed.message}" }
            cp.free()
            // A freed view as an argument is refused just the same.
            val p2 = chanParams()
            val freedArg = p2.asHolderBroadcastable()
            freedArg.free()
            expectThrows<InternalException>("freed view as an argument") { CommitmentTransaction(42uL, PK[4], 600_000uL, 399_000uL, 253u, emptyList(), freedArg) }
            // destroy() of the Kotlin wrapper is the usual IllegalStateException.
            holder.destroy()
            expectThrows<IllegalStateException>("method on a destroyed view") { holder.contestDelay() }
        }

        Registry.test("views-taken-as-arguments-and-returned-by-fallible-producers") {
            val params = chanParams()
            val tx = commitmentTx(params)
            val trusted = tx.trust()
            val txid = trusted.txid()
            checkEq(txid.size, 32, "txid length")
            checkEq(trusted.builtTransaction().getTxid(), txid, "built transaction's txid")
            checkEq(trusted.keys().getPerCommitmentPoint(), PK[4], "per-commitment point")
            check(trusted.revokeableOutputIndex() != null)
            checkEq(tx.verify(params.asHolderBroadcastable()).txid(), txid, "verified view")
            expectThrows<UnitException.Unit>("verify against other channel keys") { tx.verify(chanParams(Pair(1, 0), Pair(3, 2)).asHolderBroadcastable()) }
            expectThrows<UnitException.Unit>("verify against the other direction") { tx.verify(params.asCounterpartyBroadcastable()) }
            val km = KeysManager(ByteArray(32) { 9 }, 1uL, 1u, true)
            checkEq(trusted.getHtlcSigs(sk(1), params.asHolderBroadcastable(), km.asEntropySource()).size, 0, "HTLC signatures of an HTLC-less transaction")
            val closing = ClosingTransaction(500_000uL, 400_000uL, "0014".unhex() + ByteArray(20), "0014".unhex() + ByteArray(20), ByteArray(32) { 7 } + byteArrayOf(1, 0, 0, 0))
            checkEq(closing.verify(ByteArray(32) { 7 } + byteArrayOf(1, 0, 0, 0)).builtTransaction(), closing.trust().builtTransaction(), "closing transaction views")
            expectThrows<UnitException.Unit>("closing transaction against another outpoint") { closing.verify(ByteArray(32) { 8 } + byteArrayOf(1, 0, 0, 0)) }
            checkEq(closing.trust().sign(sk(1), "0014".unhex() + ByteArray(20), 1_000_000uL).size, 64, "signature through a view")
        }

        Registry.test("views-outlive-parents-nothing-references-under-gc") {
            Gc.Hammer().use {
                val views = (0 until 150).map { viewOfTemporary(100 + it) }
                val trusted = (0 until 50).map { trustedOfTemporary() }
                repeat(3) { Gc.collect() }
                views.forEachIndexed { i, v -> checkEq(v.contestDelay(), (100 + i).toUShort(), "view $i of a collected parent") }
                val txid = trusted[0].txid()
                for (t in trusted) { checkEq(t.txid(), txid, "trusted view of a collected transaction"); checkEq(t.keys().getPerCommitmentPoint(), PK[4], "keys through the view") }
                // Chains of temporaries: parent, view and result all short-lived.
                repeat(300) { checkEq(chanParams(holderDelay = 100 + it % 50).asCounterpartyBroadcastable().contestDelay(), (100 + it % 50).toUShort(), "view of a temporary") }
                repeat(100) { checkEq(commitmentTx(chanParams()).trust().builtTransaction().getTxid(), txid, "view of a temporary of a temporary") }
            }
            // The parent's wrapper really is collected while its view lives on.
            val (view, parent) = viewAndWeakParent()
            check(Gc.awaitCleared(parent)) { "a view keeps its parent's Kotlin wrapper alive" }
            checkEq(view.contestDelay(), 333.toUShort(), "view after its parent's wrapper was collected")
        }

        Registry.test("read-only-network-graph-view-takes-the-lock-per-call") {
            val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("g", logs)))
            val n = (0..2).map { NodeId.fromPubkey(PK[it]) }
            val view = graph.readOnly()
            checkEq(view.listChannels().size, 0, "channels seen by a view of an empty graph")
            // Not a snapshot, and not a held lock: writing with views outstanding neither blocks nor goes unseen.
            val views = (0 until 500).map { graph.readOnly() }
            graph.addChannelFromPartialAnnouncement(5uL, 1000uL, 42uL, ChannelFeatures.empty(), n[0], n[1])
            checkEq(view.listChannels(), listOf(5uL), "channels seen by a view created before the write")
            checkEq(views[499].listNodes().size, 2, "nodes seen by another view")
            checkEq(view.node(n[0])!!.getChannels(), listOf(5uL), "node info through the view")
            check(view.channel(6uL) == null && view.node(n[2]) == null)
            // Readers on views and a writer on the graph, concurrently.
            val errors = ConcurrentLinkedQueue<Throwable>()
            val threads = (0 until 4).map { t -> Thread {
                try { for (i in 0 until 300) { if (t == 0) graph.addChannelFromPartialAnnouncement((100 + i).toULong(), 1000uL, 42uL, ChannelFeatures.empty(), n[0], n[1]) else check(views[i].listChannels().isNotEmpty()) } }
                catch (e: Throwable) { errors.add(e) }
            }.apply { start() } }
            threads.forEach { it.join(30_000); check(!it.isAlive) { "deadlock between graph views and a writer" } }
            errors.poll()?.let { throw it }
            checkEq(view.listChannels().size, 301, "channels after the concurrent writes")

            // A view argument, and a view-returning method of an object obtained through a view.
            val km = KeysManager(ByteArray(32) { 9 }, 1uL, 1u, true)
            val path = BlindedMessagePath.oneHop(PK[0], km.asNodeSigner().getReceiveAuthKey(), MessageContext.Custom(byteArrayOf(1)), false, km.asEntropySource())
            checkEq(path.publicIntroductionNodeId(graph.readOnly()), n[0], "introduction node resolved against a graph view")
            check(view.channel(5uL)!!.asDirectedTo(n[1]) == null) { "a channel without updates has no directions yet" }
            addUpdates(graph, 5uL)
            val directed = view.channel(5uL)!!.asDirectedTo(n[1])!!
            checkEq(directed.b, n[0], "source node of the directed channel")
            check(directed.a.source() == n[0] && directed.a.target() == n[1]) { "directed view's endpoints" }
            check(view.channel(5uL)!!.asDirectedTo(n[2]) == null) { "direction towards a node which is not a party" }
            check(view.channel(5uL)!!.asDirectedFrom(n[1])!!.b == n[0])

            // Views whose graph (and channel info) nothing else references.
            Gc.Hammer().use {
                val orphan = readOnlyOfTemporaryGraph(logs)
                val orphanDirected = directedOfTemporaryChannel(graph)
                repeat(3) { Gc.collect() }
                checkEq(orphan.listChannels(), listOf(5uL), "view of a graph nothing else references")
                checkEq(orphanDirected.a.channel().getNodeOne(), n[0], "directed view of a channel info nothing else references")
                check(effectiveCapacityAsMsat(orphanDirected.a.effectiveCapacity()) > 0uL)
            }
            // destroy() of the graph's wrapper leaves its views working (they hold the graph); of a view, not.
            graph.destroy()
            checkEq(view.listChannels().size, 301, "view of a destroyed graph wrapper")
            view.destroy()
            expectThrows<IllegalStateException>("destroyed view") { view.listChannels() }
        }
    }

    Registry.group("defaults") {
        Registry.test("kotlin-listen-using-the-default-block-connected") {
            val chain = newChain()
            val txs = listOf(Tx.funding(ByteArray(34), 1000, 1).serialize(), Tx.funding(ByteArray(34), 2000, 2).serialize())
            val block = chain.mine(txs)
            val listen = DefaultingListen()
            // LDK's default body, run against the Kotlin object: it splits the block and calls filteredBlockConnected.
            listenBlockConnectedDefault(listen, block.serialize(), 7u)
            checkEq(listen.ownCalls.get(), 0, "calls of the implementation's own blockConnected by the default function")
            checkEq(listen.filtered.size, 1, "filteredBlockConnected calls")
            checkEq(listen.filtered[0].header, block.header, "header")
            checkEq(listen.filtered[0].height, 7u, "height")
            checkEq(listen.filtered[0].txdata.map { it.a.toInt() to it.b.hex() }, txs.mapIndexed { i, tx -> i to tx.hex() }, "transactions with their positions")
            // The Kotlin method itself (which uses the default) behaves the same.
            listen.blockConnected(chain.mine().serialize(), 8u)
            check(listen.ownCalls.get() == 1 && listen.filtered.size == 2 && listen.filtered[1].txdata.isEmpty())
            // Something which is not a block is refused at the boundary.
            expectThrows<InternalException>("garbage block") { listenBlockConnectedDefault(listen, byteArrayOf(1, 2, 3), 9u) }
            checkEq(listen.filtered.size, 2, "calls after the garbage block")
        }

        Registry.test("kotlin-dns-resolver-handler-using-the-default-provided-methods") {
            val chain = newChain()
            val resolver = DefaultingDnsResolver()
            val a = TestNode(1, NodeConfig(), chain, customize = TestNode.Customize(dnsResolver = AnyDnsResolverMessageHandler(resolver)))
            val b = TestNode(2, NodeConfig(), chain)
            MemNet().use { net ->
                net.connect(a, b)
                net.settle()
                check(resolver.releaseCalls.get() > 0) { "the OnionMessenger never asked the Kotlin DNS resolver for pending messages" }
                Log.v { "DNS resolver handler: ${resolver.featureCalls.get()} providedNodeFeatures and ${resolver.releaseCalls.get()} releasePendingMessages calls" }
                checkEq(dnsResolverMessageHandlerProvidedNodeFeaturesDefault(resolver), NodeFeatures.empty(), "default node features")
                net.shutdown(a); net.shutdown(b)
            }
        }
        // (`Router.findRouteWithId` and `Persist.getAndClearCompletedUpdates` in Kotlin, with and without
        // their default functions: the lifecycle tests - see ForeignImpls.kt.)
    }

    Registry.group("builders") {
        Registry.test("builder-style-methods-update-the-object-in-place") {
            val onion = RecipientOnionFields.secretOnly(ByteArray(32) { 1 }, 1000uL)
            checkEq(onion.customTlvs().size, 0, "custom TLVs to begin with")
            onion.withCustomTlvs(RecipientCustomTlvs(listOf(TupleU64Bytes(65537uL, byteArrayOf(1, 2)), TupleU64Bytes(65539uL, byteArrayOf(3)))))
            checkEq(onion.customTlvs().map { it.a }, listOf(65537uL, 65539uL), "custom TLVs after the builder-style call")
            checkEq(RecipientOnionFields.read(onion.write(), 1000uL).customTlvs().size, 2, "... and after serialization")
            // A second call replaces them; the object stays the same one.
            onion.withCustomTlvs(RecipientCustomTlvs(listOf(TupleU64Bytes(65541uL, byteArrayOf(9)))))
            checkEq(onion.customTlvs().map { it.a }, listOf(65541uL), "custom TLVs after a second call")
            checkEq(onion.getPaymentSecret(), ByteArray(32) { 1 }, "the rest of the object")
            // Invalid TLVs (a type below 2^16) are refused, wherever the check is made, and leave the object as it was.
            expectThrows<UnitException.Unit>("custom TLV of a reserved type") { onion.withCustomTlvs(RecipientCustomTlvs(listOf(TupleU64Bytes(4uL, byteArrayOf(9))))) }
            checkEq(onion.customTlvs().map { it.a }, listOf(65541uL), "custom TLVs after a refused call")
        }
    }

    Registry.group("consumed") {
        Registry.test("objects-passed-by-value-are-consumed-and-fail-cleanly-afterwards") {
            val node = TestNode(1, NodeConfig(), newChain())
            node.cm.getAndClearNeedsPersistence()
            val f1 = node.cm.getEventOrPersistenceNeededFuture()
            val f2 = node.chainMonitor!!.getUpdateFuture()
            // from_single_future borrows natively: the future stays usable.
            val single = Sleeper.fromSingleFuture(f1)
            check(!single.waitTimeout(Duration.ofMillis(5)) && !f1.waitTimeout(Duration.ofMillis(1)))
            // Sleeper::new takes the futures by value: they are moved out of their wrappers.
            val sleeper = Sleeper(listOf(f1, f2))
            val e = expectThrows<InternalException>("future moved into a Sleeper") { f1.waitTimeout(Duration.ofMillis(1)) }
            check(e.message!!.contains("consumed")) { "message: ${e.message}" }
            expectThrows<InternalException>("moved future as an argument") { Sleeper.fromSingleFuture(f2) }
            expectThrows<InternalException>("moving a moved future again") { Sleeper(listOf(f2)) }
            check(!sleeper.waitTimeout(Duration.ofMillis(5)))
            // Something for the manager to persist completes the future it handed out.
            val peer = TestNode(2, NodeConfig(), node.chain)
            MemNet().use { net ->
                net.connect(node, peer)
                node.cm.createChannel(peer.nodeId, 100_000uL, 0uL, ByteArray(16), null, null)
                check(sleeper.waitTimeout(Duration.ofSeconds(5))) { "the Sleeper holding the moved futures did not wake up" }
                net.shutdown(node); net.shutdown(peer)
            }
            f1.destroy(); f2.destroy()   // still destroyable

            // A MessageHandler is readable and changeable until a PeerManager takes it.
            val km = KeysManager(ByteArray(32) { 3 }, 1uL, 1u, true)
            val ignoring = IgnoringMessageHandler()
            val handler = MessageHandler(ErroringMessageHandler().asChannelMessageHandler(), ignoring.asRoutingMessageHandler(), ignoring.asOnionMessageHandler(), null, ignoring.asSendOnlyMessageHandler())
            // (A slot left to its default reads back as that default - the native IgnoringMessageHandler - not as null.)
            checkEq(handler.getCustomMessageHandler()!!.getAndClearPendingMsg().size, 0, "the default custom message handler, read back")
            val recording = RecordingRoutingHandler()
            handler.setRouteHandler(AnyRoutingMessageHandler(recording))
            handler.getRouteHandler().peerDisconnected(PK[0])
            checkEq(recording.calls.toList(), listOf("peerDisconnected"), "calls through the handler read back from the MessageHandler")
            val pm = PeerManager(handler, 1u, ByteArray(32), AnyLogger(TestLogger("pm", logs)), km.asNodeSigner())
            expectThrows<InternalException>("getter of a consumed MessageHandler") { handler.getRouteHandler() }
            expectThrows<InternalException>("setter of a consumed MessageHandler") { handler.setRouteHandler(AnyRoutingMessageHandler(recording)) }
            checkEq(pm.listPeers().size, 0, "the PeerManager which consumed it")

            // A scorer moved into a CombinedScorer - refused while a handle of it is alive.
            val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("g", logs)))
            val prob = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, AnyLogger(TestLogger("s", logs)))
            val handle = prob.asScore()
            val shared = expectThrows<InternalException>("moving a scorer which a handle shares") { CombinedScorer(prob) }
            check(shared.message!!.contains("shared")) { "message: ${shared.message}" }
            check(prob.write().isNotEmpty()) { "the scorer after the refused move" }
            handle.destroy()   // (an explicit destroy: waiting for the collector to drop the handle would do, eventually)
            val combined = CombinedScorer(prob)
            val moved = expectThrows<InternalException>("the scorer moved into a CombinedScorer") { prob.write() }
            check(moved.message!!.contains("consumed")) { "message: ${moved.message}" }
            expectThrows<InternalException>("handle of a moved scorer") { prob.asScore() }
            check(combined.write().isNotEmpty())
            DefaultRouter(graph, AnyLogger(TestLogger("r", logs)), km.asEntropySource(), combined.asScore(), ProbabilisticScoringFeeParameters.default())
        }
    }

    Registry.group("scorer") {
        // The old suite's Java scorer inside a Java router calling find_route - see also
        // lifecycle/kotlin-scorer* for the same through real payments.
        Registry.test("kotlin-score-through-find-route-with-updates-and-errors") {
            val s = Scenario(LifecycleOpts(NodeConfig(kotlinScorer = true)))
            s.connect(); s.openChannel()
            val (a, b) = Pair(s.a, s.b)
            val handle = a.p.scorerHandle
            val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(b.nodeId, 42u), 5_000uL)
            val before = a.kotlinScore.lookups.get()
            val route = findRoute(a.nodeId, params, a.p.graph, a.cm.listUsableChannels(), AnyLogger(TestLogger("fr", logs)), handle, ProbabilisticScoringFeeParameters.default(), ByteArray(32))
            checkEq(route.getPaths().single().getHops().single().getPubkey(), b.nodeId, "route found with the Kotlin scorer")
            check(a.kotlinScore.lookups.get() > before) { "find_route did not consult the Kotlin scorer" }
            check(a.kotlinScore.scids.contains(1uL shl 40)) { "channels the scorer was asked about: ${a.kotlinScore.scids}" }
            // The same through the node's DefaultRouter (and its Router view's provided method).
            val viaRouter = a.p.defaultRouter.asRouter().findRouteWithId(a.nodeId, params, a.cm.listUsableChannels(), InFlightHtlcs(), ByteArray(32), ByteArray(32))
            checkEq(viaRouter.getTotalAmount(), 5_000uL, "route through the DefaultRouter")
            // Payment results reach it through the handle's ScoreUpdate view.
            val path = route.getPaths()[0]
            handle.asScoreUpdate().paymentPathFailed(path, 1uL shl 40, Duration.ofSeconds(System.currentTimeMillis() / 1000))
            handle.asScoreUpdate().paymentPathSuccessful(path, Duration.ofSeconds(System.currentTimeMillis() / 1000))
            handle.asScoreUpdate().timePassed(Duration.ofSeconds(System.currentTimeMillis() / 1000))
            check(a.kotlinScore.failures.get() == 1L && a.kotlinScore.successes.get() == 1L && a.kotlinScore.timePassed.get() == 1L) { "updates seen by the Kotlin scorer" }
            checkEq(handle.write(), byteArrayOf(0x4b, 0x53), "the scorer's own serialization through the handle")
            checkEq(a.kotlinScore.problems.toList(), emptyList<String>(), "problems seen by the scorer")

            // A scorer which throws: InternalException from the lookup (read lock: the handle stays usable) ...
            val state = KotlinScoreState()
            val scripted = ScriptedScore(state, failLookups = true)
            val h2 = AnyScore(scripted)
            val e = expectThrows<InternalException>("find_route with a throwing scorer") {
                findRoute(a.nodeId, params, a.p.graph, a.cm.listUsableChannels(), AnyLogger(TestLogger("fr", logs)), h2, ProbabilisticScoringFeeParameters.default(), ByteArray(32))
            }
            check(e.message!!.contains("kaboom in channelPenaltyMsat")) { "message: ${e.message}" }
            scripted.failLookups = false
            findRoute(a.nodeId, params, a.p.graph, a.cm.listUsableChannels(), AnyLogger(TestLogger("fr", logs)), h2, ProbabilisticScoringFeeParameters.default(), ByteArray(32))
            // ... and from an update (write lock: the handle is poisoned; the scorer is fine in a new one).
            scripted.failUpdates = true
            val e2 = expectThrows<InternalException>("update of a throwing scorer") { h2.asScoreUpdate().paymentPathFailed(path, 1uL shl 40, Duration.ofSeconds(1)) }
            check(e2.message!!.contains("kaboom in paymentPathFailed")) { "message: ${e2.message}" }
            scripted.failUpdates = false
            val poisoned = expectThrows<InternalException>("the handle after a panic under its write lock") { h2.write() }
            check(poisoned.message!!.contains("Poison")) { "message: ${poisoned.message}" }
            checkEq(AnyScore(scripted).write(), byteArrayOf(0x4b, 0x53), "the same scorer in a new handle")
            s.teardown()
        }

        Registry.test("background-processor-feeds-payment-results-to-a-kotlin-scorer") {
            val s = Scenario(LifecycleOpts(NodeConfig(kotlinScorer = true), threadedNet = true))
            val store = MemoryKvStore()
            val bpA = s.a.startBackground(store)
            val bpB = s.b.startBackground(MemoryKvStore())
            s.connect(); s.openChannel()
            val invoice = s.createInvoice("scored")
            val lookupsBefore = s.a.kotlinScore.lookups.get()
            s.sendPayment(invoice)
            check(s.a.kotlinScore.lookups.get() > lookupsBefore) { "routing the payment did not consult the Kotlin scorer" }
            s.claimPayment(invoice)
            // The background processor (a native thread) tells the scorer how the payment went...
            waitFor("the Kotlin scorer to be told of the successful path") { s.a.kotlinScore.successes.get() >= 1 }
            bpA.stop(); bpB.stop()
            // ... and persists it, with the bytes its Kotlin write() produced.
            check(s.a.kotlinScore.writes.get() >= 1) { "the scorer was never asked to serialize itself" }
            checkEq(store.data["//scorer"], byteArrayOf(0x4b, 0x53), "persisted scorer")
            checkEq(s.a.kotlinScore.problems.toList(), emptyList<String>(), "problems seen by the scorer")
            s.teardown()
        }

        Registry.test("kotlin-score-holding-its-own-handle-is-a-cycle") {
            val score = selfHoldingScore()
            check(Gc.staysAlive(score, 1000)) { "a Score <-> handle cycle was collected (good news: update this test)" }
            score.get()!!.handle = null
            check(Gc.awaitCleared(score)) { "the Score was not collected after the cycle was broken" }
            val score2 = selfHoldingScore()
            score2.get()!!.handle!!.destroy()
            check(Gc.awaitCleared(score2)) { "the Score was not collected after its handle was destroyed" }
        }
    }

    Registry.group("liquidity") {
        Registry.test("lsps0-and-lsps2-round-trip-between-two-nodes-under-gc") {
            val chain = newChain()
            val clock = CyclicClock()
            val lsp = liquidityNode(21, chain, lspConfig(), null, clock = clock)
            val cli = liquidityNode(22, chain, null, clientConfig())
            val (lm, cm) = Pair(lsp.liquidity!!, cli.liquidity!!)
            // Only the configured handlers exist; each is a view of its manager.
            check(lm.lsps2ServiceHandler() != null && lm.lsps5ServiceHandler() != null && lm.lsps1ServiceHandler() == null && lm.lsps2ClientHandler() == null)
            check(cm.lsps2ClientHandler() != null && cm.lsps1ClientHandler() != null && cm.lsps5ClientHandler() != null && cm.lsps2ServiceHandler() == null)
            checkEq(lm.lsps2ServiceHandler()!!.config().getPromiseSecret(), ByteArray(32) { 42 }, "service config through the handler view")
            val freed = cm.lsps2ClientHandler()!!
            freed.free()
            check(expectThrows<InternalException>("freed handler view") { freed.config() }.message!!.contains("was freed"))
            check(lm.asCustomMessageHandler().providedInitFeatures(cli.nodeId).supportsUnknownBits()) { "the LSP does not advertise the LSPS feature" }

            Gc.Hammer().use {
                MemNet().use { net ->
                    net.connect(cli, lsp)
                    // LSPS0: which protocols does the LSP speak?
                    cm.lsps0ClientHandler().listProtocols(lsp.nodeId)
                    net.settle()
                    val listed = (cm.nextEvent() as? LiquidityEvent.Lsps0Client)?.v1 as? Lsps0ClientEvent.ListProtocolsResponse ?: throw CheckFailed("no LSPS0 response")
                    checkEq(listed.counterpartyNodeId, lsp.nodeId, "LSPS0 response sender")
                    checkEq(listed.protocols.sorted(), listOf<UShort>(2u, 5u), "protocols the LSP supports")
                    check(cm.nextEvent() == null && lm.getAndClearPendingEvents().isEmpty())

                    // LSPS2: opening parameters...
                    val requestId = cm.lsps2ClientHandler()!!.requestOpeningParams(lsp.nodeId, "a-token")
                    net.settle()
                    val getInfo = (lm.getAndClearPendingEvents().single() as LiquidityEvent.Lsps2Service).v1 as? Lsps2ServiceEvent.GetInfo ?: throw CheckFailed("no GetInfo")
                    check(getInfo.requestId.getA() == requestId.getA() && getInfo.token == "a-token" && getInfo.counterpartyNodeId.contentEquals(cli.nodeId)) { "GetInfo $getInfo" }
                    val validUntil = LspsDateTime.fromStr("2035-05-20T08:30:45Z")
                    check(!validUntil.isPast() && validUntil.toRfc3339().startsWith("2035-05-20T08:30:45"))
                    val raw = Lsps2RawOpeningFeeParams(1000uL, 21u, validUntil, 144u, 128u, 1uL, 100_000_000uL)
                    lm.lsps2ServiceHandler()!!.openingFeeParamsGenerated(cli.nodeId, getInfo.requestId, listOf(raw))
                    checkEq(raw.getMinFeeMsat(), 1000uL, "an element of a by-value list is still usable")
                    net.settle()
                    val ready = (cm.getAndClearPendingEvents().single() as LiquidityEvent.Lsps2Client).v1 as? Lsps2ClientEvent.OpeningParametersReady ?: throw CheckFailed("no OpeningParametersReady")
                    val offered = ready.openingFeeParamsMenu.single()
                    check(offered.getMinFeeMsat() == 1000uL && offered.getProportional() == 21u && offered.getPromise().length == 64) { "offered parameters" }
                    // ... and a purchase.
                    val buyId = cm.lsps2ClientHandler()!!.selectOpeningParams(lsp.nodeId, 1_000_000uL, offered)
                    net.settle()
                    val buy = (lm.getAndClearPendingEvents().single() as LiquidityEvent.Lsps2Service).v1 as? Lsps2ServiceEvent.BuyRequest ?: throw CheckFailed("no BuyRequest")
                    check(buy.requestId.getA() == buyId.getA() && buy.paymentSizeMsat == 1_000_000uL)
                    val scid = lsp.cm.getInterceptScid()
                    lm.lsps2ServiceHandler()!!.invoiceParametersGenerated(cli.nodeId, buy.requestId, scid, 144u, false, ByteArray(16) { 7 })
                    net.settle()
                    val inv = (cm.getAndClearPendingEvents().single() as LiquidityEvent.Lsps2Client).v1 as? Lsps2ClientEvent.InvoiceParametersReady ?: throw CheckFailed("no InvoiceParametersReady")
                    check(inv.interceptScid == scid && inv.cltvExpiryDelta == 144u && inv.paymentSizeMsat == 1_000_000uL) { "invoice parameters $inv" }
                    // Errors are the native ones.
                    val err = expectThrows<ApiException.ApiMisuseException>("answering a request nobody made") { lm.lsps2ServiceHandler()!!.invalidTokenProvided(cli.nodeId, LspsRequestId("no-such-request")) }
                    check(err.err.isNotEmpty())
                    check(clock.calls.get() > 0) { "the Kotlin TimeProvider was never asked" }

                    // The manager also slots into the BackgroundProcessor, which persists it through the Kotlin store.
                    val bp = lsp.startBackground(MemoryKvStore())
                    Thread.sleep(150)
                    bp.stop()
                    net.shutdown(cli); net.shutdown(lsp)
                }
            }
        }

        Registry.test("liquidity-manager-referenced-by-its-own-time-provider-is-a-cycle") {
            val tracker = Tracker()
            val clock = liquidityCycle(tracker)
            check(Gc.staysAlive(clock, 1200)) { "a TimeProvider <-> LiquidityManagerSync cycle was collected (good news: update this test)" }
            // The leaked manager holds the ChannelManager, and with it what that holds.
            check(tracker.alive().containsAll(listOf("node61.Logger", "node61.Broadcaster", "node61.FeeEstimator"))) { "alive: ${tracker.alive()}" }
            breakLiquidityCycle(clock)
            check(Gc.awaitCleared(clock)) { "the TimeProvider was not collected after the cycle was broken" }
            checkEq(tracker.awaitAllCleared(), emptyList<String>(), "objects alive after the cycle was broken")
        }
    }
}
