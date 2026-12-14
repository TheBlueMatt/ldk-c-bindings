// Kotlin implementations of LDK's traits ("foreign" implementations, from the bindings' point of
// view), as used by the test node. The Kotlin-side state they collect lives in separate plain
// objects (`Broadcasts`, `MonitorStore`, ...) so that a test can keep the state while dropping
// every reference to the implementation itself, leaving native code its only owner.
//
// Provided trait methods (those with a default body natively) are required of Kotlin
// implementations like any other; the ones here show the three ways of meeting that: their own
// logic, the generated `{trait}{Method}Default` function, or delegation to a native implementation.
package ldktest

import uniffi.ldk.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong

/**
 * Threads spawned by native code (the BackgroundProcessor's) are attached to the JVM by JNA for
 * each callback and detached when it returns - which fails, with "JNA: could not detach thread"
 * on stderr, whenever a callback is made from inside another one. The commonest case here is a
 * Kotlin implementation calling the `...Default` function of one of its own methods: native code
 * wraps the implementation in a temporary trait object for the call, and releasing that is a
 * callback (`uniffiFree`) inside the one being answered. Telling JNA to leave the thread attached
 * avoids both the noise and the cost. An application wants the same.
 */
fun keepNativeThreadAttached() {
    if (KEEP_ATTACHED) com.sun.jna.Native.detach(false)
}
val KEEP_ATTACHED: Boolean = System.getProperty("ldktest.jnaDetach") == null

class TestLogger(private val name: String, private val count: AtomicLong) : Logger {
    override fun log(record: Record) {
        keepNativeThreadAttached()
        count.incrementAndGet()
        if (Log.ldkLogs) println("        [$name] ${record.getLevel()} ${record.getModulePath()}: ${record.getArgs()}")
        else if (record.getLevel() == Level.ERROR) Log.v { "[$name] ERROR ${record.getModulePath()}: ${record.getArgs()}" }
    }
}

class TestFeeEstimator : FeeEstimator {
    override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt = 253u
}

class Broadcasts {
    private val txs = ArrayList<ByteArray>()
    @Synchronized fun add(tx: ByteArray) { txs.add(tx) }
    @Synchronized fun all(): List<ByteArray> = ArrayList(txs)
    @Synchronized fun size() = txs.size
    @Synchronized fun clear() = txs.clear()
}

class TestBroadcaster(private val out: Broadcasts) : BroadcasterInterface {
    override fun broadcastTransactions(txs: List<TupleTransactionTransactionType>) {
        for (tx in txs) out.add(tx.a)
    }
}

class TestFilter(private val additions: MutableSet<String>) : Filter {
    override fun registerTx(txid: Txid, scriptPubkey: ScriptBuf) { additions.add(txid.hex()) }
    override fun registerOutput(output: WatchedOutput) {
        val op = output.getOutpoint()
        additions.add(op.getTxid().hex() + ":" + op.getIndex())
    }
}

/** What a `Persist` implementation wrote, by monitor name, plus the async completions it owes. */
class MonitorStore {
    class Pending(val channelId: ChannelId, val updateId: ULong)
    val bytes = ConcurrentHashMap<String, ByteArray>()
    /** Deserialized copies of the latest state (made with the persisting node's keys). */
    val roundTripped = ConcurrentHashMap<String, ChannelMonitor>()
    val pending = ConcurrentLinkedQueue<Pending>()
    val newCalls = AtomicLong()
    val updateCalls = AtomicLong()
    val archived = ConcurrentLinkedQueue<String>()
    val completedPolls = AtomicLong()
}

/**
 * Persists monitors into a `MonitorStore`. Like the old Java test, every persist call also
 * deserializes what it just wrote and checks the copy - an object graph created and used entirely
 * inside a callback from native code.
 *
 * In async mode it either leaves completion to the node (which calls `channelMonitorUpdated`), or
 * reports it through its own `getAndClearCompletedUpdates` - a provided trait method written in
 * Kotlin; otherwise that method is LDK's default, called through the generated function.
 */
class TestPersister(
    private val store: MonitorStore,
    private val async: Boolean,
    private val entropy: AnyEntropySource,
    private val signerProvider: AnySignerProvider,
    /** Insist on persist_new_channel coming first (not the case for monitors loaded as already persisted). */
    private val strict: Boolean = true,
    private val viaCompletedUpdates: Boolean = false,
) : Persist {
    override fun getAndClearCompletedUpdates(): List<TupleChannelIdU64> {
        if (!viaCompletedUpdates) return persistGetAndClearCompletedUpdatesDefault(this)
        store.completedPolls.incrementAndGet()
        val out = ArrayList<TupleChannelIdU64>()
        while (true) { val p = store.pending.poll() ?: break; out.add(TupleChannelIdU64(p.channelId, p.updateId)) }
        return out
    }
    private fun persist(monitorName: MonitorName, monitor: ChannelMonitor): ChannelMonitorUpdateStatus {
        val name = monitorNameToStr(monitorName)
        val ser = monitor.write()
        val copy = channelMonitorRead(ser, entropy, signerProvider).b
        val expected = monitor.getFundingTxo()
        // (`getFundingTxo` on a temporary: the old bindings could free the monitor under it.)
        check(channelMonitorRead(ser, entropy, signerProvider).b.getFundingTxo() == expected) { "round-tripped monitor has a different funding outpoint" }
        checkEq(copy.getFundingTxo().getTxid(), expected.getTxid(), "round-tripped funding txid")
        checkEq(copy.getLatestUpdateId(), monitor.getLatestUpdateId(), "round-tripped update id")
        store.bytes[name] = ser
        store.roundTripped[name] = copy
        if (async) {
            store.pending.add(MonitorStore.Pending(monitor.channelId(), monitor.getLatestUpdateId()))
            return ChannelMonitorUpdateStatus.IN_PROGRESS
        }
        return ChannelMonitorUpdateStatus.COMPLETED
    }
    override fun persistNewChannel(monitorName: MonitorName, monitor: ChannelMonitor): ChannelMonitorUpdateStatus {
        store.newCalls.incrementAndGet()
        check(!store.bytes.containsKey(monitorNameToStr(monitorName))) { "persistNewChannel for a known monitor" }
        return persist(monitorName, monitor)
    }
    override fun updatePersistedChannel(monitorName: MonitorName, monitorUpdate: ChannelMonitorUpdate?, monitor: ChannelMonitor): ChannelMonitorUpdateStatus {
        store.updateCalls.incrementAndGet()
        if (strict) check(store.bytes.containsKey(monitorNameToStr(monitorName))) { "updatePersistedChannel for an unknown monitor" }
        return persist(monitorName, monitor)
    }
    override fun archivePersistedChannel(monitorName: MonitorName) { store.archived.add(monitorNameToStr(monitorName)) }
}

/**
 * A `chain::Watch` written in Kotlin, holding the `ChannelMonitor`s itself instead of handing
 * them to a `ChainMonitor` (the old test's `use_manual_watch`).
 */
class ManualWatch(
    private val broadcaster: AnyBroadcasterInterface,
    private val feeEstimator: AnyFeeEstimator,
    private val logger: AnyLogger,
) : Watch {
    val monitors = LinkedHashMap<String, ChannelMonitor>()
    private fun key(id: ChannelId) = id.getA().hex()

    override fun watchChannel(channelId: ChannelId, monitor: ChannelMonitor): ChannelMonitorUpdateStatus {
        synchronized(monitors) {
            check(monitors.put(key(channelId), monitor) == null) { "watchChannel called twice for a channel" }
        }
        return ChannelMonitorUpdateStatus.COMPLETED
    }
    override fun updateChannel(channelId: ChannelId, update: ChannelMonitorUpdate): ChannelMonitorUpdateStatus {
        synchronized(monitors) {
            val mon = monitors[key(channelId)] ?: throw CheckFailed("updateChannel for an unknown channel")
            mon.updateMonitor(update, broadcaster, feeEstimator, logger)
        }
        return ChannelMonitorUpdateStatus.COMPLETED
    }
    override fun releasePendingMonitorEvents(): List<TupleOutPointChannelIdVecMonitorEventPublicKey> {
        synchronized(monitors) {
            return monitors.values.mapNotNull { mon ->
                val events = mon.getAndClearPendingMonitorEvents()
                if (events.isEmpty()) null
                else TupleOutPointChannelIdVecMonitorEventPublicKey(mon.getFundingTxo(), mon.channelId(), events, mon.getCounterpartyNodeId())
            }
        }
    }
    fun all(): List<ChannelMonitor> = synchronized(monitors) { ArrayList(monitors.values) }
}

/** Key material implemented in Kotlin by delegating to a `KeysManager`'s views (`use_km_wrapper`). */
class WrappedEntropySource(private val inner: AnyEntropySource, private val calls: AtomicLong) : EntropySource {
    override fun getSecureRandomBytes(): Bytes32 { calls.incrementAndGet(); return inner.getSecureRandomBytes() }
}

class WrappedNodeSigner(private val inner: AnyNodeSigner, private val calls: AtomicLong) : NodeSigner {
    override fun getExpandedKey(): ExpandedKey { calls.incrementAndGet(); return inner.getExpandedKey() }
    override fun getPeerStorageKey(): PeerStorageKey { calls.incrementAndGet(); return inner.getPeerStorageKey() }
    override fun getReceiveAuthKey(): ReceiveAuthKey { calls.incrementAndGet(); return inner.getReceiveAuthKey() }
    override fun getNodeId(recipient: Recipient): PublicKey { calls.incrementAndGet(); return inner.getNodeId(recipient) }
    override fun ecdh(recipient: Recipient, otherKey: PublicKey, tweak: Scalar?): SharedSecret { calls.incrementAndGet(); return inner.ecdh(recipient, otherKey, tweak) }
    override fun signInvoice(invoice: RawBolt11Invoice, recipient: Recipient): RecoverableSignature { calls.incrementAndGet(); return inner.signInvoice(invoice, recipient) }
    override fun signBolt12Invoice(invoice: UnsignedBolt12Invoice): SchnorrSignature { calls.incrementAndGet(); return inner.signBolt12Invoice(invoice) }
    override fun signGossipMessage(msg: UnsignedGossipMessage): EcdsaSignature { calls.incrementAndGet(); return inner.signGossipMessage(msg) }
    override fun signMessage(msg: ByteArray): String { calls.incrementAndGet(); return inner.signMessage(msg) }
}

/**
 * `fullWrap == false`: hands LDK the native signer it got from the `KeysManager`.
 * `fullWrap == true`: hands LDK a signer implemented in Kotlin (`use_full_km_wrapper`), which
 * then sits in the signing path of the `ChannelManager` and every `ChannelMonitor`.
 */
class WrappedSignerProvider(
    private val inner: AnySignerProvider,
    private val fullWrap: Boolean,
    private val calls: AtomicLong,
    private val signerCalls: AtomicLong,
    private val tracker: Tracker,
) : SignerProvider {
    override fun generateChannelKeysId(inbound: Boolean, userChannelId: U128): Bytes32 { calls.incrementAndGet(); return inner.generateChannelKeysId(inbound, userChannelId) }
    override fun deriveChannelSigner(channelKeysId: Bytes32): AnyEcdsaChannelSigner {
        calls.incrementAndGet()
        // The handle of the KeysManager's native signer: handed on as it is (LDK then calls it
        // natively), or wrapped in a signer written in Kotlin.
        val native = inner.deriveChannelSigner(channelKeysId)
        return if (fullWrap) AnyEcdsaChannelSigner(tracker.track("WrappedChannelSigner", WrappedChannelSigner(native, signerCalls))) else native
    }
    override fun getDestinationScript(channelKeysId: Bytes32): ScriptBuf { calls.incrementAndGet(); return inner.getDestinationScript(channelKeysId) }
    override fun getShutdownScriptpubkey(): ShutdownScript { calls.incrementAndGet(); return inner.getShutdownScriptpubkey() }
}

/** A channel signer written in Kotlin: the flattened ChannelSigner/BaseEcdsaChannelSigner/EcdsaChannelSigner chain. */
class WrappedChannelSigner(private val inner: AnyEcdsaChannelSigner, private val calls: AtomicLong) : EcdsaChannelSigner {
    private fun <T> c(f: () -> T): T { calls.incrementAndGet(); return f() }
    override fun getPerCommitmentPoint(idx: ULong) = c { inner.getPerCommitmentPoint(idx) }
    override fun releaseCommitmentSecret(idx: ULong) = c { inner.releaseCommitmentSecret(idx) }
    override fun validateHolderCommitment(holderTx: HolderCommitmentTransaction, outboundHtlcPreimages: List<PaymentPreimage>) = c { inner.validateHolderCommitment(holderTx, outboundHtlcPreimages) }
    override fun validateCounterpartyRevocation(idx: ULong, secret: SecretKey) = c { inner.validateCounterpartyRevocation(idx, secret) }
    override fun pubkeys() = c { inner.pubkeys() }
    override fun newFundingPubkey(spliceParentFundingTxid: Txid) = c { inner.newFundingPubkey(spliceParentFundingTxid) }
    override fun channelKeysId() = c { inner.channelKeysId() }
    override fun signCounterpartyCommitment(channelParameters: ChannelTransactionParameters, commitmentTx: CommitmentTransaction, inboundHtlcPreimages: List<PaymentPreimage>, outboundHtlcPreimages: List<PaymentPreimage>): TupleEcdsaSignatureVecEcdsaSignature {
        // A signer looks at what it signs, through the views of the objects it is handed: the
        // trusted view of the commitment transaction, the directed views of the channel parameters.
        val trusted = commitmentTx.trust()
        val txid = trusted.txid()
        checkEq(trusted.builtTransaction().getTxid(), txid, "txid of the built commitment transaction")
        checkEq(sha256d(Tx.parse(trusted.builtTransaction().getTransaction()).serializeNoWitness()), txid, "txid recomputed from the transaction")
        // (It is the counterparty's transaction, so it verifies against the counterparty-broadcastable view only.)
        val counterparty = channelParameters.asCounterpartyBroadcastable()
        checkEq(commitmentTx.verify(counterparty).txid(), txid, "txid of the verified commitment transaction")
        check(counterparty.contestDelay() > 0u && channelParameters.asHolderBroadcastable().contestDelay() > 0u) { "contest delays" }
        check(channelParameters.asHolderBroadcastable().isOutbound() != counterparty.isOutbound()) { "directions of the two views" }
        checkEq(counterparty.channelValueSatoshis(), 100_000uL, "channel value in the parameters handed to the signer")
        trusted.free(); counterparty.free()
        return c { inner.signCounterpartyCommitment(channelParameters, commitmentTx, inboundHtlcPreimages, outboundHtlcPreimages) }
    }
    override fun signHolderCommitment(channelParameters: ChannelTransactionParameters, commitmentTx: HolderCommitmentTransaction) = c { inner.signHolderCommitment(channelParameters, commitmentTx) }
    override fun signJusticeRevokedOutput(channelParameters: ChannelTransactionParameters, justiceTx: Transaction, input: ULong, amount: ULong, perCommitmentKey: SecretKey) =
        c { inner.signJusticeRevokedOutput(channelParameters, justiceTx, input, amount, perCommitmentKey) }
    override fun signJusticeRevokedHtlc(channelParameters: ChannelTransactionParameters, justiceTx: Transaction, input: ULong, amount: ULong, perCommitmentKey: SecretKey, htlc: HtlcOutputInCommitment) =
        c { inner.signJusticeRevokedHtlc(channelParameters, justiceTx, input, amount, perCommitmentKey, htlc) }
    override fun signHolderHtlcTransaction(htlcTx: Transaction, input: ULong, htlcDescriptor: HtlcDescriptor) = c { inner.signHolderHtlcTransaction(htlcTx, input, htlcDescriptor) }
    override fun signCounterpartyHtlcTransaction(channelParameters: ChannelTransactionParameters, htlcTx: Transaction, input: ULong, amount: ULong, perCommitmentPoint: PublicKey, htlc: HtlcOutputInCommitment) =
        c { inner.signCounterpartyHtlcTransaction(channelParameters, htlcTx, input, amount, perCommitmentPoint, htlc) }
    override fun signClosingTransaction(channelParameters: ChannelTransactionParameters, closingTx: ClosingTransaction) = c { inner.signClosingTransaction(channelParameters, closingTx) }
    override fun signHolderKeyedAnchorInput(channelParameters: ChannelTransactionParameters, anchorTx: Transaction, input: ULong) = c { inner.signHolderKeyedAnchorInput(channelParameters, anchorTx, input) }
    override fun signChannelAnnouncementWithFundingKey(channelParameters: ChannelTransactionParameters, msg: UnsignedChannelAnnouncement) = c { inner.signChannelAnnouncementWithFundingKey(channelParameters, msg) }
    override fun signSpliceSharedInput(channelParameters: ChannelTransactionParameters, tx: Transaction, inputIndex: ULong) = c { inner.signSpliceSharedInput(channelParameters, tx, inputIndex) }
}

/**
 * A `Router` written in Kotlin which inspects the network graph (like the old test's router) and
 * then asks LDK's `DefaultRouter`. (The old test called the free-standing `find_route` with a
 * Java `ScoreLookUp`; neither is mapped - see UNMAPPED.md `lightning::routing::router::find_route`
 * and `lightning::routing::scoring::ScoreLookUp`.) With `free` set it is that old router to the
 * letter: it calls the free-standing `findRoute` itself, with a scorer handle of its choosing.
 */
class ForeignRouter(
    private val inner: AnyRouter,
    private val graph: NetworkGraph,
    private val ourNodeId: ByteArray,
    private val expectGraphChannel: Boolean,
    private val calls: AtomicLong,
    private val free: FreeFindRoute? = null,
) : Router {
    class FreeFindRoute(val scorer: AnyScore, val logger: AnyLogger)
    // Like the old test's router: the id-taking variant just routes.
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route {
        check(paymentHash.size == 32 && paymentId.size == 32)
        return findRoute(payer, routeParams, firstHops, inflightHtlcs)
    }
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route {
        calls.incrementAndGet()
        check(graph.readOnly().channel(424242uL) == null) { "unknown channel should be null" }
        if (expectGraphChannel) {
            val channels = graph.readOnly().listChannels()
            checkEq(channels.size, 1, "channels in the network graph")
            val chan = graph.readOnly().channel(channels[0])!!
            // Interior references used to come back shifted by a byte from the old bindings.
            checkEq(chan.getNodeOne().asSlice(), chan.getNodeOne().write(), "NodeId slice vs serialization")
            check(chan.getNodeOne().asSlice().contentEquals(ourNodeId) || chan.getNodeTwo().asSlice().contentEquals(ourNodeId)) { "we are not a party of the graph's only channel" }
        }
        if (free != null) return uniffi.ldk.findRoute(payer, routeParams, graph, firstHops, free.logger, free.scorer, ProbabilisticScoringFeeParameters.default(), ByteArray(32))
        return inner.findRoute(payer, routeParams, firstHops, inflightHtlcs)
    }
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> {
        calls.incrementAndGet()
        return inner.createBlindedPaymentPaths(recipient, localNodeReceiveKey, firstHops, tlvs, amountMsats)
    }
}

/** A `MessageRouter` which, like the old test's, cannot route anything. */
class FailingMessageRouter(private val calls: AtomicLong) : MessageRouter {
    override fun findPath(sender: PublicKey, peers: List<PublicKey>, destination: Destination): OnionMessagePath { calls.incrementAndGet(); throw UnitException.Unit() }
    override fun createBlindedPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, context: MessageContext, peers: List<MessageForwardNode>): List<BlindedMessagePath> { calls.incrementAndGet(); throw UnitException.Unit() }
}

/** Answers gossip UTXO lookups with whatever funding output the test registered. */
class UtxoState { @Volatile var txOut: ByteArray? = null; val lookups = AtomicLong() }
class TestUtxoLookup(private val state: UtxoState) : UtxoLookup {
    override fun getUtxo(chainHash: ChainHash, shortChannelId: ULong, asyncCompletionNotifier: UtxoCompletionNotifier): UtxoResult {
        state.lookups.incrementAndGet()
        val out = state.txOut ?: return UtxoResult.Sync(ResultTxOutUtxoLookupError.Err(UtxoLookupError.UNKNOWN_TX))
        return UtxoResult.Sync(ResultTxOutUtxoLookupError.Ok(out))
    }
}

/** An application-defined p2p message. */
class CustomMsg(private val id: UShort, private val payload: ByteArray) : Type {
    override fun typeId(): UShort = id
    override fun write(): ByteArray = payload
}

class CustomMessages {
    class Received(val type: UShort, val payload: ByteArray, val from: ByteArray)
    val received = ConcurrentLinkedQueue<Received>()
    val toSend = ConcurrentLinkedQueue<Pair<ByteArray, ByteArray>>()  // (destination node id, payload)
    companion object { const val TYPE = 4096 }
}

class TestCustomMessageHandler(private val state: CustomMessages) : CustomMessageHandler {
    override fun read(messageType: UShort, buffer: ByteArray): AnyType? =
        if (messageType.toInt() == CustomMessages.TYPE) AnyType(CustomMsg(messageType, buffer)) else null
    override fun handleCustomMessage(msg: AnyType, senderNodeId: PublicKey) {
        // `msg` is the native side's handle on the `CustomMsg` we returned from `read`.
        state.received.add(CustomMessages.Received(msg.typeId(), msg.write(), senderNodeId))
    }
    override fun getAndClearPendingMsg(): List<TuplePublicKeyType> {
        val out = ArrayList<TuplePublicKeyType>()
        while (true) {
            val (dest, payload) = state.toSend.poll() ?: break
            out.add(TuplePublicKeyType(dest, AnyType(CustomMsg(CustomMessages.TYPE.toUShort(), payload))))
        }
        return out
    }
    override fun peerDisconnected(theirNodeId: PublicKey) {}
    override fun peerConnected(theirNodeId: PublicKey, msg: Init, inbound: Boolean) {}
    override fun providedNodeFeatures(): NodeFeatures = NodeFeatures.empty()
    override fun providedInitFeatures(theirNodeId: PublicKey): InitFeatures = InitFeatures.empty()
}

/** The EventHandler given to a BackgroundProcessor: called on a thread spawned by native code. */
class BackgroundEventHandler(private val out: java.util.concurrent.ConcurrentLinkedQueue<Event>) : EventHandler {
    val threads: MutableSet<String> = ConcurrentHashMap.newKeySet()
    override fun handleEvent(event: Event) {
        keepNativeThreadAttached()
        threads.add(Thread.currentThread().name)
        out.add(event)
    }
}

/** A KVStore in a Kotlin map. */
class MemoryKvStore : KvStoreSync {
    val data = ConcurrentHashMap<String, ByteArray>()
    val writes = ConcurrentHashMap<String, AtomicLong>()
    val threads: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private fun k(p: String, s: String, key: String) = "$p/$s/$key"
    override fun read(primaryNamespace: String, secondaryNamespace: String, key: String): ByteArray =
        data[k(primaryNamespace, secondaryNamespace, key)] ?: throw IoException.NotFound("no ${k(primaryNamespace, secondaryNamespace, key)}")
    override fun write(primaryNamespace: String, secondaryNamespace: String, key: String, buf: ByteArray) {
        threads.add(Thread.currentThread().name)
        data[k(primaryNamespace, secondaryNamespace, key)] = buf
        writes.computeIfAbsent(k(primaryNamespace, secondaryNamespace, key)) { AtomicLong() }.incrementAndGet()
    }
    override fun remove(primaryNamespace: String, secondaryNamespace: String, key: String, lazy: Boolean) { data.remove(k(primaryNamespace, secondaryNamespace, key)) }
    override fun list(primaryNamespace: String, secondaryNamespace: String): List<String> {
        val prefix = "$primaryNamespace/$secondaryNamespace/"
        return data.keys.filter { it.startsWith(prefix) }.map { it.substring(prefix.length) }
    }
    fun writeCount(key: String): Long = writes[key]?.get() ?: 0
}

/** Collects events; optionally asks for a replay of the first `replays` events it sees. */
class CollectingEventHandler(private val out: MutableList<Event>, private var replays: Int = 0) : EventHandler {
    override fun handleEvent(event: Event) {
        if (replays > 0) { replays--; throw ReplayEvent.Struct() }
        synchronized(out) { out.add(event) }
    }
}

/** What a Kotlin scorer saw. */
class KotlinScoreState {
    val lookups = AtomicLong()
    val successes = AtomicLong()
    val failures = AtomicLong()
    val timePassed = AtomicLong()
    val writes = AtomicLong()
    val problems = ConcurrentLinkedQueue<String>()
    val scids: MutableSet<ULong> = ConcurrentHashMap.newKeySet()
}

/**
 * A `Score` written in Kotlin: the old test's Java scorer (the penalty is a byte of the
 * candidate's source node id), which also records the payment results it is told of. Native code
 * calls it with the scorer handle's lock held, so it needs no locking of its own.
 */
class KotlinScore(private val state: KotlinScoreState) : Score {
    override fun channelPenaltyMsat(candidate: CandidateRouteHop, usage: ChannelUsage, scoreParams: ProbabilisticScoringFeeParameters): ULong {
        state.lookups.incrementAndGet()
        candidate.globallyUniqueShortChannelId?.let { state.scids.add(it) }
        val source = candidate.source.asSlice()
        if (source.size != 33) state.problems.add("candidate source of ${source.size} bytes")
        if (usage.getAmountMsat() == 0uL) state.problems.add("zero-amount usage")
        return (source[1].toInt() and 0xff).toULong()
    }
    override fun paymentPathFailed(path: Path, shortChannelId: ULong, durationSinceEpoch: java.time.Duration) { state.failures.incrementAndGet() }
    override fun paymentPathSuccessful(path: Path, durationSinceEpoch: java.time.Duration) {
        if (path.getHops().isEmpty()) state.problems.add("successful path without hops")
        state.successes.incrementAndGet()
    }
    override fun probeFailed(path: Path, shortChannelId: ULong, durationSinceEpoch: java.time.Duration) {}
    override fun probeSuccessful(path: Path, durationSinceEpoch: java.time.Duration) {}
    override fun timePassed(durationSinceEpoch: java.time.Duration) { state.timePassed.incrementAndGet() }
    override fun write(): ByteArray { state.writes.incrementAndGet(); return byteArrayOf(0x4b, 0x53) }
}
