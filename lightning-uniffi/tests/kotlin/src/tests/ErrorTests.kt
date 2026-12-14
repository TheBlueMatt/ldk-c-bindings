// Errors in both directions. Native errors arrive as typed Kotlin exceptions. A Kotlin trait
// implementation may throw the error type its method declares, which native code sees as the
// corresponding `Err`. Anything else it throws is, as documented in the bindings' README, a bug in
// that implementation: uniffi turns it into a panic inside the native call, which surfaces as an
// `InternalException` to whoever made the outermost call, and poisons any lock held at the time.
// These tests pin down that documented behaviour (the old bindings segfaulted or FatalError'd).
package ldktest

import uniffi.ldk.*
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class ScriptedStore(private val mode: String) : KvStoreSync {
    val reads = AtomicInteger()
    override fun read(primaryNamespace: String, secondaryNamespace: String, key: String): ByteArray {
        reads.incrementAndGet()
        when (mode) {
            "notfound" -> throw IoException.NotFound("no such key $key")
            "denied" -> throw IoException.PermissionDenied("hands off $key")
            "boom" -> throw IllegalStateException("disk on fire")
        }
        return ByteArray(0)
    }
    override fun write(primaryNamespace: String, secondaryNamespace: String, key: String, buf: ByteArray) {}
    override fun remove(primaryNamespace: String, secondaryNamespace: String, key: String, lazy: Boolean) {}
    override fun list(primaryNamespace: String, secondaryNamespace: String): List<String> = emptyList()
}

/** A NodeSigner of which only `ecdh` matters here, failing in a chosen way. */
class EcdhSigner(private val inner: AnyNodeSigner, private val mode: String) : NodeSigner {
    val calls = AtomicInteger()
    override fun getExpandedKey() = inner.getExpandedKey()
    override fun getPeerStorageKey() = inner.getPeerStorageKey()
    override fun getReceiveAuthKey() = inner.getReceiveAuthKey()
    override fun getNodeId(recipient: Recipient) = inner.getNodeId(recipient)
    override fun ecdh(recipient: Recipient, otherKey: PublicKey, tweak: Scalar?): SharedSecret {
        calls.incrementAndGet()
        when (mode) {
            "unit" -> throw UnitException.Unit()
            "runtime" -> throw RuntimeException("kaboom")
            "short" -> return ByteArray(31)
        }
        return inner.ecdh(recipient, otherKey, tweak)
    }
    override fun signInvoice(invoice: RawBolt11Invoice, recipient: Recipient) = inner.signInvoice(invoice, recipient)
    override fun signBolt12Invoice(invoice: UnsignedBolt12Invoice) = inner.signBolt12Invoice(invoice)
    override fun signGossipMessage(msg: UnsignedGossipMessage) = inner.signGossipMessage(msg)
    override fun signMessage(msg: ByteArray) = inner.signMessage(msg)
}

class FailingRouter(private val mode: String) : Router {
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route {
        if (mode == "str") throw StrException.Str("computer says no")
        throw UnsupportedOperationException("not a router at all")
    }
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route =
        routerFindRouteWithIdDefault(this, payer, routeParams, firstHops, inflightHtlcs, paymentHash, paymentId)
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> = emptyList()
}

class ThrowingFeeEstimator(private val armed: java.util.concurrent.atomic.AtomicBoolean) : FeeEstimator {
    override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt {
        if (armed.get()) throw ArithmeticException("fee estimator exploded")
        return 253u
    }
}

fun registerErrorTests() = Registry.group("errors") {
    val logs = AtomicLong()
    fun km(seed: Int = 9) = KeysManager(ByteArray(32) { seed.toByte() }, 1uL, 1u, true)

    Registry.test("typed-native-errors") {
        // Enum errors, with and without fields
        expectThrows<DecodeException.ShortRead>("ChannelId.read of nothing") { ChannelId.read(ByteArray(0)) }
        val parse = expectThrows<ParseOrSemanticException.ParseException>("garbage BOLT 11 invoice") { Bolt11Invoice.fromStr("lnbc1garbage") }
        Log.v { "bad invoice: variant ${parse.v1.variantName()}, display '${parseOrSemanticErrorToStr(parse)}'" }
        check(parse.v1.variantName().isNotEmpty())
        expectThrows<SocketAddressParseException>("garbage socket address") { socketAddressFromStr("not an address") }
        // Objects used as errors (whose named constructors are exported as functions, so that Kotlin can lift them)
        val b11 = expectThrows<Bolt11ParseException>("garbage signed raw invoice") { SignedRawBolt11Invoice.fromStr("lnbc1garbage") }
        check(b11.variantName().isNotEmpty()) { "variant of the Bolt11ParseError object" }
        expectThrows<Bolt11ParseException>("unknown SI prefix") { siPrefixFromStr("x") }
        val b12 = expectThrows<Bolt12ParseException>("garbage offer") { Offer.fromStr("lno1garbage") }
        check(b12.variantName().isNotEmpty()) { "variant of the Bolt12ParseError object" }
        checkEq(bolt11ParseErrorBadPrefix().variantName(), "BadPrefix", "Bolt11ParseError built by its constructor function")
        checkEq(bolt12ParseErrorFromDecodeError(DecodeException.ShortRead()).variantName(), "Decode", "Bolt12ParseError built from a DecodeError")
        expectThrows<Bolt12ParseException>("offer with the wrong prefix") { Offer.fromStr("lni1pgx9getnwss8vetrw3hhyuckyypwa3eyt44h6txtxquqh7lz5djge4afgfjn7k4rgrkuag0jsd5xvxg") }
        // Struct errors
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val node = TestNode(1, NodeConfig(), chain)
        val api = expectThrows<ApiException.ApiMisuseException>("channel to a peer we are not connected to") {
            node.cm.createChannel(ByteArray(33) { if (it == 0) 2 else 7 }, 100_000uL, 0uL, ByteArray(16), null, null)
        }
        check(api.err.startsWith("Not connected to node")) { "APIMisuseError: ${api.err}" }
        expectThrows<ApiException.ChannelUnavailable>("closing a channel which does not exist") {
            node.cm.closeChannel(ChannelId.fromBytes(ByteArray(32)), ByteArray(33) { if (it == 0) 2 else 7 })
        }
        // An object error without content: a second handshake on the same descriptor.
        val net = MemNet()
        val other = TestNode(2, NodeConfig(), chain)
        val (sa, _) = net.connectSocks(node, other)
        check(!sa.closed)
        expectThrows<PeerHandleException>("bytes from a descriptor the PeerManager does not know") { node.pm.readEvent(net.Sock(node.pm).handle(), ByteArray(50)) }
        // Unit and string errors
        expectThrows<UnitException.Unit>("feature bit out of range") { NodeFeatures.empty().setRequiredFeatureBit(300uL) }
        expectThrows<UnitException.Unit>("empty human readable name") { HumanReadableName("", "") }
        val str = expectThrows<StrException.Str>("route over a hop we have no channel to") {
            buildRouteFromHops(node.nodeId, listOf(other.nodeId), RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(other.nodeId, 42u), 1000uL),
                node.p.graph, AnyLogger(TestLogger("x", logs)), ByteArray(32))
        }
        check(str.msg.isNotEmpty())
        expectThrows<Secp256k1Exception>("garbage message signature") { recoverPk("msg".toByteArray(), "zzzz") }
        net.shutdown(node); net.shutdown(other)
    }

    Registry.test("wrong-length-byte-arrays-are-rejected-at-the-boundary") {
        // 490adeaa: the old bindings only checked lengths in debug builds.
        val e = expectThrows<InternalException>("31-byte seed") { KeysManager(ByteArray(31), 0uL, 0u, true) }
        Log.v { "31-byte seed: ${e.message}" }
        expectThrows<InternalException>("33-byte channel id") { ChannelId.fromBytes(ByteArray(33)) }
        expectThrows<InternalException>("32-byte public key") { NodeId.fromPubkey(ByteArray(32) { 2 }) }
        expectThrows<InternalException>("public key not on the curve") { NodeId.fromPubkey(ByteArray(33) { 0xff.toByte() }) }
        expectThrows<InternalException>("unknown network name") { NetworkGraph("notanetwork", AnyLogger(TestLogger("x", logs))) }
        val node = TestNode(3, NodeConfig(), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash()))
        val raw = Tx.funding(ByteArray(34), 1000).serialize()
        expectThrows<InternalException>("truncated transaction") {
            node.cm.fundingTransactionGenerated(ChannelId.fromBytes(ByteArray(32)), ByteArray(33) { if (it == 0) 2 else 7 }, raw.copyOf(raw.size - 3))
        }
        // (And the right lengths work.)
        checkEq(KeysManager(ByteArray(32), 0uL, 0u, true).getNodeSecretKey().size, 32, "node secret length")
    }

    Registry.test("declared-errors-thrown-by-kotlin-implementations-reach-native-code") {
        val keys = km()
        // IoError::NotFound from a Kotlin KVStore comes back out as the same kind, with its message.
        val mup = MonitorUpdatingPersister(AnyKvStoreSync(ScriptedStore("notfound")), AnyLogger(TestLogger("x", logs)), 10uL, keys.asEntropySource(), keys.asSignerProvider(), AnyBroadcasterInterface(TestBroadcaster(Broadcasts())), AnyFeeEstimator(TestFeeEstimator()))
        val notFound = expectThrows<IoException.NotFound>("monitor missing from a Kotlin store") { mup.readChannelMonitorWithUpdates("00".repeat(32)) }
        check(notFound.msg.contains("no such key")) { "message: ${notFound.msg}" }
        val mup2 = MonitorUpdatingPersister(AnyKvStoreSync(ScriptedStore("denied")), AnyLogger(TestLogger("x", logs)), 10uL, keys.asEntropySource(), keys.asSignerProvider(), AnyBroadcasterInterface(TestBroadcaster(Broadcasts())), AnyFeeEstimator(TestFeeEstimator()))
        expectThrows<IoException.PermissionDenied>("another io::ErrorKind") { mup2.readChannelMonitorWithUpdates("00".repeat(32)) }

        // Err(()) from a Kotlin NodeSigner: the native method reports its own Err(()), and nothing is poisoned.
        val nodeId = keys.asNodeSigner().getNodeId(Recipient.NODE)
        val lookup = TestNode(4, NodeConfig(), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())).cm.asNodeIdLookUp()
        fun twoHopPath() = BlindedMessagePath(listOf(MessageForwardNode(nodeId, null)), nodeId, keys.asNodeSigner().getReceiveAuthKey(),
            MessageContext.Custom("hi".toByteArray()), false, keys.asEntropySource())
        val path = twoHopPath()
        val failing = EcdhSigner(keys.asNodeSigner(), "unit")
        expectThrows<UnitException.Unit>("advance with a signer returning Err(())") { path.advancePathByOne(AnyNodeSigner(failing), lookup) }
        expectThrows<UnitException.Unit>("and again (nothing was poisoned)") { path.advancePathByOne(AnyNodeSigner(failing), lookup) }
        checkEq(failing.calls.get(), 2, "ecdh calls")
        path.advancePathByOne(keys.asNodeSigner(), lookup)

        // A &'static str error from a Kotlin Router: the payment fails as "no route".
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val node = TestNode(5, NodeConfig(), chain, customize = TestNode.Customize(router = { _, _, _ -> AnyRouter(FailingRouter("str")) }))
        expectThrows<RetryableSendFailure.RouteNotFound>("payment through a router which says no") {
            node.cm.sendPayment(ByteArray(32), RecipientOnionFields.spontaneousEmpty(1000uL), ByteArray(32),
                RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(nodeId, 42u), 1000uL), Retry.Attempts(0u))
        }
    }

    Registry.test("replay-event-from-a-kotlin-event-handler-redelivers-the-event") {
        val s = Scenario(LifecycleOpts())
        s.connect()
        val temp = s.a.cm.createChannel(s.b.nodeId, 100_000uL, 0uL, ByteArray(16), null, null)
        s.net.settle()
        // The handler asks for a replay: the event stays queued...
        val first = ArrayList<Event>()
        s.b.cm.asEventsProvider().processPendingEvents(AnyEventHandler(CollectingEventHandler(first, replays = 1)))
        checkEq(first.size, 0, "events accepted by a handler which asked for a replay")
        // ... and is delivered again to the next handler.
        val second = s.b.drainEvents()
        checkEq(second.size, 1, "replayed events")
        val request = second[0] as? Event.OpenChannelRequest ?: throw CheckFailed("replayed event ${second[0]}")
        checkEq(request.temporaryChannelId, temp, "replayed event's channel")
        checkEq(s.b.drainEvents().size, 0, "events after the replay was handled")
        s.teardown()
    }

    Registry.test("unexpected-exception-in-a-callback-is-a-panic-surfacing-as-internal-exception") {
        val keys = km()
        // Under a read lock: InternalException carrying the Kotlin exception, each time.
        val store = ScriptedStore("boom")
        val mup = MonitorUpdatingPersister(AnyKvStoreSync(store), AnyLogger(TestLogger("x", logs)), 10uL, keys.asEntropySource(), keys.asSignerProvider(), AnyBroadcasterInterface(TestBroadcaster(Broadcasts())), AnyFeeEstimator(TestFeeEstimator()))
        val e = expectThrows<InternalException>("store throwing IllegalStateException") { mup.readChannelMonitorWithUpdates("00".repeat(32)) }
        check(e.message!!.contains("disk on fire")) { "the panic message does not carry the Kotlin exception: ${e.message}" }
        expectThrows<InternalException>("again (read lock: not poisoned, same failure)") { mup.readChannelMonitorWithUpdates("00".repeat(32)) }
        checkEq(store.reads.get(), 2, "the store was consulted both times")

        // Under a write lock: the object is poisoned and unusable from then on.
        val nodeId = keys.asNodeSigner().getNodeId(Recipient.NODE)
        val lookup = TestNode(4, NodeConfig(), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())).cm.asNodeIdLookUp()
        val path = BlindedMessagePath(listOf(MessageForwardNode(nodeId, null)), nodeId, keys.asNodeSigner().getReceiveAuthKey(),
            MessageContext.Custom("hi".toByteArray()), false, keys.asEntropySource())
        val raising = EcdhSigner(keys.asNodeSigner(), "runtime")
        val e2 = expectThrows<InternalException>("signer throwing RuntimeException") { path.advancePathByOne(AnyNodeSigner(raising), lookup) }
        check(e2.message!!.contains("kaboom")) { "message: ${e2.message}" }
        val poisoned = expectThrows<InternalException>("a good signer on the poisoned path") { path.advancePathByOne(keys.asNodeSigner(), lookup) }
        check(poisoned.message!!.contains("Poison")) { "message: ${poisoned.message}" }
        expectThrows<InternalException>("reading the poisoned path") { path.blindingPoint() }
        path.destroy()  // still destroyable

        // A wrong-length fixed-size return value is the same kind of bug.
        val path2 = BlindedMessagePath(listOf(MessageForwardNode(nodeId, null)), nodeId, keys.asNodeSigner().getReceiveAuthKey(),
            MessageContext.Custom("hi".toByteArray()), false, keys.asEntropySource())
        val e3 = expectThrows<InternalException>("signer returning a 31-byte shared secret") { path2.advancePathByOne(AnyNodeSigner(EcdhSigner(keys.asNodeSigner(), "short")), lookup) }
        Log.v { "31-byte shared secret: ${e3.message}" }

        // An undeclared exception where an error type *is* declared is still a panic, not that error.
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val node = TestNode(5, NodeConfig(), chain, customize = TestNode.Customize(router = { _, _, _ -> AnyRouter(FailingRouter("other")) }))
        val e4 = expectThrows<InternalException>("router throwing UnsupportedOperationException") {
            node.cm.sendPayment(ByteArray(32), RecipientOnionFields.spontaneousEmpty(1000uL), ByteArray(32),
                RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(nodeId, 42u), 1000uL), Retry.Attempts(0u))
        }
        check(e4.message!!.contains("not a router at all")) { "message: ${e4.message}" }
    }

    Registry.test("panic-inside-a-channel-manager-call-poisons-it-but-not-the-process") {
        // A FeeEstimator which throws while the ChannelManager is in the middle of opening a
        // channel. What is and is not usable afterwards is up to which native locks were held.
        val armed = java.util.concurrent.atomic.AtomicBoolean(false)
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        // (the node's own fee estimator cannot be swapped, so build the manager around ours)
        val keys = km(11)
        val logger = AnyLogger(TestLogger("victim", logs))
        val broadcaster = AnyBroadcasterInterface(TestBroadcaster(Broadcasts()))
        val fee = AnyFeeEstimator(ThrowingFeeEstimator(armed))
        val store = MonitorStore()
        val chainMonitor = ChainMonitor(null, broadcaster, logger, fee, AnyPersist(TestPersister(store, false, keys.asEntropySource(), keys.asSignerProvider())),
            keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)
        val graph = NetworkGraph(NETWORK, logger)
        val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, logger)
        val router = DefaultRouter(graph, logger, keys.asEntropySource(), scorer.asScore(), ProbabilisticScoringFeeParameters.default())
        val cm = ChannelManager(fee, chainMonitor.asWatch(), broadcaster, router.asRouter(), DefaultMessageRouter(graph, keys.asEntropySource()).asMessageRouter(),
            logger, keys.asEntropySource(), keys.asNodeSigner(), keys.asSignerProvider(), UserConfig.default(), ChainParameters(NETWORK, BlockLocator.fromNetwork(NETWORK)), 42u)
        val peer = TestNode(6, NodeConfig(announceChannels = false), chain)
        val features = peer.cm.asChannelMessageHandler().providedInitFeatures(cm.getOurNodeId())
        cm.asChannelMessageHandler().peerConnected(peer.nodeId, Init(features, null, null), false)

        armed.set(true)
        val e = expectThrows<InternalException>("create_channel with a throwing fee estimator") { cm.createChannel(peer.nodeId, 100_000uL, 0uL, ByteArray(16), null, null) }
        check(e.message!!.contains("fee estimator exploded")) { "message: ${e.message}" }
        armed.set(false)
        // The process, and unrelated objects, are fine.
        checkEq(peer.cm.listChannels().size, 0, "an unrelated manager")
        checkEq(cm.getOurNodeId(), keys.asNodeSigner().getNodeId(Recipient.NODE), "lock-free calls on the victim")
        // The victim itself: either it recovered or its locks are poisoned (InternalException) - but
        // never a crash, and never a hang.
        val after = try { cm.createChannel(peer.nodeId, 100_000uL, 0uL, ByteArray(16), null, null); "usable" } catch (e: InternalException) { "poisoned: ${e.message}" }
        val list = try { cm.listChannels().size.toString() + " channel(s) listed" } catch (e: InternalException) { "poisoned: ${e.message}" }
        Log.v { "after the panic: create_channel is $after; list_channels: $list" }
        check(after == "usable" || after.contains("Poison")) { "unexpected state after the panic: $after" }
    }

    // uniffi's Kotlin callback glue is `try { ... } catch (e: kotlin.Exception)`, and a java.lang.Error
    // is not an Exception: as generated, `TODO()` (kotlin.NotImplementedError), a failed `assert`,
    // a stack overflow... thrown by a Kotlin trait implementation escaped into JNA, which logged it
    // and returned to native code with the call "successful" and no return value written (a void
    // callback silently succeeded, an integer one returned 0, one returning an object crashed the
    // JVM). tools/FixupBindings.kt widens the catch to Throwable; these tests hold it to that.
    Registry.test("error-thrown-by-a-void-callback-is-reported") {
        val keys = km(12)
        val throwingLogger = object : Logger { override fun log(record: Record) { throw AssertionError("logger assertion") } }
        val e = expectThrows<InternalException>("a Logger failing an assertion") {
            createPhantomInvoice(1000uL, null, "x", 3600u, listOf(PhantomRouteHints(emptyList(), 42uL, keys.asNodeSigner().getNodeId(Recipient.NODE))),
                keys.asEntropySource(), PhantomKeysManager(ByteArray(32) { 12 }, 1uL, 1u, ByteArray(32), true).asNodeSigner(), AnyLogger(throwingLogger),
                Currency.REGTEST, null, java.time.Duration.ofSeconds(System.currentTimeMillis() / 1000))
        }
        check(e.message!!.contains("AssertionError") && e.message!!.contains("logger assertion")) { "message: ${e.message}" }
    }

    Registry.test("error-thrown-by-a-value-returning-callback-is-reported") {
        val unfinished = object : FeeEstimator { override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt = TODO("fee estimation") }
        val (cm, _) = bareManager(13, AnyFeeEstimator(unfinished), logs)
        val peer = TestNode(6, NodeConfig(announceChannels = false), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash()))
        cm.asChannelMessageHandler().peerConnected(peer.nodeId, Init(peer.cm.asChannelMessageHandler().providedInitFeatures(cm.getOurNodeId()), null, null), false)
        val e = expectThrows<InternalException>("a FeeEstimator which is still a TODO()") { cm.createChannel(peer.nodeId, 100_000uL, 0uL, ByteArray(16), null, null) }
        check(e.message!!.contains("NotImplementedError") && e.message!!.contains("fee estimation")) { "message: ${e.message}" }
    }

    Registry.test("error-thrown-by-an-object-returning-callback-is-reported") {
        // (As generated this one was a SIGSEGV: native code was left with a null handle for the signer.)
        val keys = km(14)
        val broken = object : SignerProvider {
            val inner = keys.asSignerProvider()
            override fun generateChannelKeysId(inbound: Boolean, userChannelId: U128): Bytes32 = inner.generateChannelKeysId(inbound, userChannelId)
            override fun deriveChannelSigner(channelKeysId: Bytes32): AnyEcdsaChannelSigner = TODO("signer derivation")
            override fun getDestinationScript(channelKeysId: Bytes32): ScriptBuf = inner.getDestinationScript(channelKeysId)
            override fun getShutdownScriptpubkey(): ShutdownScript = inner.getShutdownScriptpubkey()
        }
        val (cm, _) = bareManager(14, AnyFeeEstimator(TestFeeEstimator()), logs, AnySignerProvider(broken))
        val peer = TestNode(6, NodeConfig(announceChannels = false), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash()))
        cm.asChannelMessageHandler().peerConnected(peer.nodeId, Init(peer.cm.asChannelMessageHandler().providedInitFeatures(cm.getOurNodeId()), null, null), false)
        val e = expectThrows<InternalException>("a SignerProvider which is still a TODO()") { cm.createChannel(peer.nodeId, 100_000uL, 0uL, ByteArray(16), null, null) }
        check(e.message!!.contains("signer derivation")) { "message: ${e.message}" }
    }

    Registry.test("stack-overflow-in-a-callback-is-reported") {
        // The description of the error for native code is produced with next to no stack left.
        fun recurse(n: Long): Long = recurse(n + 1) + 1
        val overflowing = object : EntropySource { override fun getSecureRandomBytes(): Bytes32 { recurse(0); return ByteArray(32) } }
        repeat(3) {
            expectThrows<InternalException>("an EntropySource which overflows the stack") { Nonce.fromEntropySource(AnyEntropySource(overflowing)) }
        }
        // The thread, and the bindings, are fine afterwards.
        checkEq(Nonce.fromEntropySource(km(15).asEntropySource()).asSlice().size, 16, "a nonce from a working entropy source")
    }
}

/** A ChannelManager assembled around a given FeeEstimator (and optionally SignerProvider), with nothing else attached. */
fun bareManager(seed: Int, fee: AnyFeeEstimator, logs: AtomicLong, signerProvider: AnySignerProvider? = null): Pair<ChannelManager, KeysManager> {
    val keys = KeysManager(ByteArray(32) { seed.toByte() }, 1uL, 1u, true)
    val signers = signerProvider ?: keys.asSignerProvider()
    val logger = AnyLogger(TestLogger("bare$seed", logs))
    val broadcaster = AnyBroadcasterInterface(TestBroadcaster(Broadcasts()))
    val chainMonitor = ChainMonitor(null, broadcaster, logger, fee, AnyPersist(TestPersister(MonitorStore(), false, keys.asEntropySource(), signers)),
        keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)
    val graph = NetworkGraph(NETWORK, logger)
    val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, logger)
    val router = DefaultRouter(graph, logger, keys.asEntropySource(), scorer.asScore(), ProbabilisticScoringFeeParameters.default())
    val cm = ChannelManager(fee, chainMonitor.asWatch(), broadcaster, router.asRouter(), DefaultMessageRouter(graph, keys.asEntropySource()).asMessageRouter(),
        logger, keys.asEntropySource(), keys.asNodeSigner(), signers, UserConfig.default(), ChainParameters(NETWORK, BlockLocator.fromNetwork(NETWORK)), 42u)
    return Pair(cm, keys)
}
