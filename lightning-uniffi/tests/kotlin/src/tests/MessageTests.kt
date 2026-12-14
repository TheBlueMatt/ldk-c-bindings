// Raw message handling: the ports of the old PeerTest / ManualMsgHandlingPeerTest, of the
// TypeScript tests (hand-carried channel messages, synchronous sockets, the persistence future,
// custom onion messages through a wrapped OnionMessageHandler) and of the C# NodeTest (0-conf
// channel by hand, batch funding, a BOLT 12 payment whose onion messages are carried by hand).
package ldktest

import uniffi.ldk.*
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * A Router and MessageRouter written in Kotlin, like the C# test's `TestRouter`: routes come from
 * LDK's routers, blinded paths are built here as one-hop paths to ourselves.
 */
class OneHopRouter(private val inner: AnyRouter?, private val innerMsg: AnyMessageRouter?, private val entropy: AnyEntropySource) : Router, MessageRouter {
    val paymentPathCalls = AtomicInteger()
    val messagePathCalls = AtomicInteger()
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route =
        inner!!.findRoute(payer, routeParams, firstHops, inflightHtlcs)
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route =
        inner!!.findRouteWithId(payer, routeParams, firstHops, inflightHtlcs, paymentHash, paymentId)
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> {
        paymentPathCalls.incrementAndGet()
        return listOf(BlindedPaymentPath.oneHop(recipient, localNodeReceiveKey, tlvs, 40u, entropy))
    }
    override fun findPath(sender: PublicKey, peers: List<PublicKey>, destination: Destination): OnionMessagePath =
        innerMsg!!.findPath(sender, peers, destination)
    override fun createBlindedPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, context: MessageContext, peers: List<MessageForwardNode>): List<BlindedMessagePath> {
        messagePathCalls.incrementAndGet()
        return listOf(BlindedMessagePath.oneHop(recipient, localNodeReceiveKey, context, false, entropy))
    }
}

/** Hands every pending message of `from`'s ChannelManager straight to `to`'s. Returns what was delivered. */
fun deliverChannelMessages(from: TestNode, to: TestNode): List<String> {
    val h = to.cm.asChannelMessageHandler()
    val id = from.nodeId
    val names = ArrayList<String>()
    for (ev in from.cm.asChannelMessageHandler().getAndClearPendingMsgEvents()) {
        names.add(ev::class.simpleName!!)
        when (ev) {
            is MessageSendEvent.SendOpenChannel -> { checkEq(ev.nodeId, to.nodeId, "destination"); h.handleOpenChannel(id, ev.msg) }
            is MessageSendEvent.SendAcceptChannel -> { checkEq(ev.nodeId, to.nodeId, "destination"); h.handleAcceptChannel(id, ev.msg) }
            is MessageSendEvent.SendFundingCreated -> h.handleFundingCreated(id, ev.msg)
            is MessageSendEvent.SendFundingSigned -> h.handleFundingSigned(id, ev.msg)
            is MessageSendEvent.SendChannelReady -> h.handleChannelReady(id, ev.msg)
            is MessageSendEvent.SendAnnouncementSignatures -> h.handleAnnouncementSignatures(id, ev.msg)
            is MessageSendEvent.UpdateHtlCs -> {
                val u = ev.updates
                for (m in u.getUpdateAddHtlcs()) h.handleUpdateAddHtlc(id, m)
                for (m in u.getUpdateFulfillHtlcs()) h.handleUpdateFulfillHtlc(id, m)
                for (m in u.getUpdateFailHtlcs()) h.handleUpdateFailHtlc(id, m)
                for (m in u.getUpdateFailMalformedHtlcs()) h.handleUpdateFailMalformedHtlc(id, m)
                u.getUpdateFee()?.let { h.handleUpdateFee(id, it) }
                for (m in u.getCommitmentSigned()) h.handleCommitmentSigned(id, m)
            }
            is MessageSendEvent.SendRevokeAndAck -> h.handleRevokeAndAck(id, ev.msg)
            is MessageSendEvent.SendShutdown -> h.handleShutdown(id, ev.msg)
            is MessageSendEvent.SendClosingSigned -> h.handleClosingSigned(id, ev.msg)
            is MessageSendEvent.SendChannelReestablish -> h.handleChannelReestablish(id, ev.msg)
            is MessageSendEvent.SendChannelUpdate -> h.handleChannelUpdate(id, ev.msg)
            is MessageSendEvent.BroadcastChannelAnnouncement, is MessageSendEvent.BroadcastChannelUpdate, is MessageSendEvent.BroadcastNodeAnnouncement -> {}
            else -> throw CheckFailed("unexpected message from ${from.name}: $ev")
        }
    }
    return names
}

/** Carries channel messages back and forth until neither side has anything to say. */
fun exchangeChannelMessages(a: TestNode, b: TestNode): List<String> {
    val all = ArrayList<String>()
    while (true) {
        a.tick(); b.tick()
        val ab = deliverChannelMessages(a, b).map { "${a.name}:$it" }
        val ba = deliverChannelMessages(b, a).map { "${b.name}:$it" }
        all.addAll(ab); all.addAll(ba)
        if (ab.isEmpty() && ba.isEmpty()) return all
    }
}

fun oneEvent(node: TestNode): Event {
    val events = node.drainEvents()
    if (events.size != 1) throw CheckFailed("${node.name}: expected one event, got ${events.map { it::class.simpleName }}")
    return events[0]
}

/** Every ChannelMessageHandler method, implemented in Kotlin: records what it is told and says what it is given to say. */
class RecordingChannelHandler : ChannelMessageHandler {
    val calls = ConcurrentLinkedQueue<String>()
    val outbox = ConcurrentLinkedQueue<MessageSendEvent>()
    val connected = ConcurrentLinkedQueue<Triple<ByteArray, Init, Boolean>>()
    val disconnected = ConcurrentLinkedQueue<ByteArray>()
    val openChannels = ConcurrentLinkedQueue<OpenChannel>()
    val errors = ConcurrentLinkedQueue<ErrorMessage>()
    private fun r(name: String) { calls.add(name) }
    override fun getAndClearPendingMsgEvents(): List<MessageSendEvent> { val out = ArrayList<MessageSendEvent>(); while (true) out.add(outbox.poll() ?: break); return out }
    override fun peerDisconnected(theirNodeId: PublicKey) { r("peerDisconnected"); disconnected.add(theirNodeId) }
    override fun providedNodeFeatures(): NodeFeatures = NodeFeatures.empty()
    // (What a ChannelManager would advertise - peers refuse to talk to a node without the basics.)
    override fun providedInitFeatures(theirNodeId: PublicKey): InitFeatures = providedInitFeatures(UserConfig.default())
    override fun peerConnected(theirNodeId: PublicKey, msg: Init, inbound: Boolean) { r("peerConnected"); connected.add(Triple(theirNodeId, msg, inbound)) }
    override fun handleOpenChannel(theirNodeId: PublicKey, msg: OpenChannel) { r("handleOpenChannel"); openChannels.add(msg) }
    override fun handleOpenChannelV2(theirNodeId: PublicKey, msg: OpenChannelV2) = r("handleOpenChannelV2")
    override fun handleAcceptChannel(theirNodeId: PublicKey, msg: AcceptChannel) = r("handleAcceptChannel")
    override fun handleAcceptChannelV2(theirNodeId: PublicKey, msg: AcceptChannelV2) = r("handleAcceptChannelV2")
    override fun handleFundingCreated(theirNodeId: PublicKey, msg: FundingCreated) = r("handleFundingCreated")
    override fun handleFundingSigned(theirNodeId: PublicKey, msg: FundingSigned) = r("handleFundingSigned")
    override fun handleChannelReady(theirNodeId: PublicKey, msg: ChannelReady) = r("handleChannelReady")
    override fun handlePeerStorage(theirNodeId: PublicKey, msg: PeerStorage) = r("handlePeerStorage")
    override fun handlePeerStorageRetrieval(theirNodeId: PublicKey, msg: PeerStorageRetrieval) = r("handlePeerStorageRetrieval")
    override fun handleShutdown(theirNodeId: PublicKey, msg: Shutdown) = r("handleShutdown")
    override fun handleClosingSigned(theirNodeId: PublicKey, msg: ClosingSigned) = r("handleClosingSigned")
    override fun handleStfu(theirNodeId: PublicKey, msg: Stfu) = r("handleStfu")
    override fun handleSpliceInit(theirNodeId: PublicKey, msg: SpliceInit) = r("handleSpliceInit")
    override fun handleSpliceAck(theirNodeId: PublicKey, msg: SpliceAck) = r("handleSpliceAck")
    override fun handleSpliceLocked(theirNodeId: PublicKey, msg: SpliceLocked) = r("handleSpliceLocked")
    override fun handleTxAddInput(theirNodeId: PublicKey, msg: TxAddInput) = r("handleTxAddInput")
    override fun handleTxAddOutput(theirNodeId: PublicKey, msg: TxAddOutput) = r("handleTxAddOutput")
    override fun handleTxRemoveInput(theirNodeId: PublicKey, msg: TxRemoveInput) = r("handleTxRemoveInput")
    override fun handleTxRemoveOutput(theirNodeId: PublicKey, msg: TxRemoveOutput) = r("handleTxRemoveOutput")
    override fun handleTxComplete(theirNodeId: PublicKey, msg: TxComplete) = r("handleTxComplete")
    override fun handleTxSignatures(theirNodeId: PublicKey, msg: TxSignatures) = r("handleTxSignatures")
    override fun handleTxInitRbf(theirNodeId: PublicKey, msg: TxInitRbf) = r("handleTxInitRbf")
    override fun handleTxAckRbf(theirNodeId: PublicKey, msg: TxAckRbf) = r("handleTxAckRbf")
    override fun handleTxAbort(theirNodeId: PublicKey, msg: TxAbort) = r("handleTxAbort")
    override fun handleUpdateAddHtlc(theirNodeId: PublicKey, msg: UpdateAddHtlc) = r("handleUpdateAddHtlc")
    override fun handleUpdateFulfillHtlc(theirNodeId: PublicKey, msg: UpdateFulfillHtlc) = r("handleUpdateFulfillHtlc")
    override fun handleUpdateFailHtlc(theirNodeId: PublicKey, msg: UpdateFailHtlc) = r("handleUpdateFailHtlc")
    override fun handleUpdateFailMalformedHtlc(theirNodeId: PublicKey, msg: UpdateFailMalformedHtlc) = r("handleUpdateFailMalformedHtlc")
    override fun handleCommitmentSigned(theirNodeId: PublicKey, msg: CommitmentSigned) = r("handleCommitmentSigned")
    override fun handleCommitmentSignedBatch(theirNodeId: PublicKey, channelId: ChannelId, batch: List<CommitmentSigned>) = r("handleCommitmentSignedBatch")
    override fun handleRevokeAndAck(theirNodeId: PublicKey, msg: RevokeAndAck) = r("handleRevokeAndAck")
    override fun handleUpdateFee(theirNodeId: PublicKey, msg: UpdateFee) = r("handleUpdateFee")
    override fun handleAnnouncementSignatures(theirNodeId: PublicKey, msg: AnnouncementSignatures) = r("handleAnnouncementSignatures")
    override fun handleChannelReestablish(theirNodeId: PublicKey, msg: ChannelReestablish) = r("handleChannelReestablish")
    override fun handleChannelUpdate(theirNodeId: PublicKey, msg: ChannelUpdate) = r("handleChannelUpdate")
    override fun handleError(theirNodeId: PublicKey, msg: ErrorMessage) { r("handleError"); errors.add(msg) }
    override fun getChainHashes(): List<ChainHash>? = null
    override fun messageReceived() = r("messageReceived")
}

/** Every RoutingMessageHandler method, implemented in Kotlin. */
class RecordingRoutingHandler : RoutingMessageHandler {
    val calls = ConcurrentLinkedQueue<String>()
    @Volatile var rejectAnnouncements = false
    private fun r(name: String) { calls.add(name) }
    override fun getAndClearPendingMsgEvents(): List<MessageSendEvent> = emptyList()
    override fun peerDisconnected(theirNodeId: PublicKey) = r("peerDisconnected")
    override fun providedNodeFeatures(): NodeFeatures = NodeFeatures.empty()
    override fun providedInitFeatures(theirNodeId: PublicKey): InitFeatures = InitFeatures.empty()
    override fun peerConnected(theirNodeId: PublicKey, msg: Init, inbound: Boolean) = r("peerConnected")
    override fun handleNodeAnnouncement(theirNodeId: PublicKey?, msg: NodeAnnouncement): Boolean { r("handleNodeAnnouncement"); return false }
    override fun handleChannelAnnouncement(theirNodeId: PublicKey?, msg: ChannelAnnouncement): Boolean {
        r("handleChannelAnnouncement")
        if (rejectAnnouncements) throw LightningException.Struct("no gossip please", ErrorAction.IgnoreAndLog(Level.WARN))
        return false
    }
    override fun handleChannelUpdate(theirNodeId: PublicKey?, msg: ChannelUpdate): TupleNodeIdNodeId? { r("handleChannelUpdate"); return null }
    override fun getNextChannelAnnouncement(startingPoint: ULong): TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate? = null
    override fun getNextNodeAnnouncement(startingPoint: NodeId?): NodeAnnouncement? = null
    override fun handleReplyChannelRange(theirNodeId: PublicKey, msg: ReplyChannelRange) = r("handleReplyChannelRange")
    override fun handleReplyShortChannelIdsEnd(theirNodeId: PublicKey, msg: ReplyShortChannelIdsEnd) = r("handleReplyShortChannelIdsEnd")
    override fun handleQueryChannelRange(theirNodeId: PublicKey, msg: QueryChannelRange) = r("handleQueryChannelRange")
    override fun handleQueryShortChannelIds(theirNodeId: PublicKey, msg: QueryShortChannelIds) = r("handleQueryShortChannelIds")
    override fun processingQueueHigh(): Boolean = false
}

/** An OnionMessageHandler in Kotlin which passes everything on to a native one (the TS test's `om_a`). */
class ForwardingOnionHandler(private val inner: AnyOnionMessageHandler) : OnionMessageHandler {
    val calls = ConcurrentLinkedQueue<String>()
    override fun getAndClearPendingMsgEvents(): List<MessageSendEvent> = inner.getAndClearPendingMsgEvents()
    override fun peerDisconnected(theirNodeId: PublicKey) { calls.add("peerDisconnected"); inner.peerDisconnected(theirNodeId) }
    override fun providedNodeFeatures(): NodeFeatures = inner.providedNodeFeatures()
    override fun providedInitFeatures(theirNodeId: PublicKey): InitFeatures = inner.providedInitFeatures(theirNodeId)
    override fun peerConnected(theirNodeId: PublicKey, msg: Init, inbound: Boolean) { calls.add("peerConnected"); inner.peerConnected(theirNodeId, msg, inbound) }
    override fun handleOnionMessage(peerNodeId: PublicKey, msg: OnionMessage) { calls.add("handleOnionMessage"); inner.handleOnionMessage(peerNodeId, msg) }
    override fun nextOnionMessageForPeer(peerNodeId: PublicKey): OnionMessage? {
        val msg = inner.nextOnionMessageForPeer(peerNodeId)
        if (msg != null) calls.add("nextOnionMessageForPeer")
        return msg
    }
    override fun timerTickOccurred() = inner.timerTickOccurred()
}

class CustomOnionContents(private val tlv: ULong, private val bytes: ByteArray?) : OnionMessageContents {
    override fun tlvType(): ULong = tlv
    override fun msgType(): String = "Custom Kotlin Message"
    override fun write(): ByteArray = bytes ?: throw IllegalStateException("a received message is never re-serialized")
}

/** A CustomOnionMessageHandler which expects one particular message and decodes it as another type. */
class ExpectingOnionHandler(private val expectType: ULong, private val expectLen: Int, private val expectByte: Byte, private val decodedAs: ULong) : CustomOnionMessageHandler {
    val handled = AtomicInteger()
    val problems = ConcurrentLinkedQueue<String>()
    override fun handleCustomMessage(message: AnyOnionMessageContents, context: ByteArray?, responder: Responder?): TupleOnionMessageContentsResponseInstruction? {
        if (message.tlvType() != decodedAs) problems.add("handled tlv type ${message.tlvType()}")
        if (message.msgType() != "Custom Kotlin Message") problems.add("msg type ${message.msgType()}")
        handled.incrementAndGet()
        return null
    }
    override fun readCustomMessage(messageType: ULong, buffer: ByteArray): AnyOnionMessageContents? {
        if (messageType != expectType) problems.add("read type $messageType")
        if (buffer.size != expectLen || buffer.any { it != expectByte }) problems.add("read contents ${buffer.hex()}")
        return AnyOnionMessageContents(CustomOnionContents(decodedAs, null))
    }
    override fun releasePendingCustomMessages(): List<TupleOnionMessageContentsMessageSendInstructions> = emptyList()
}

/** Sockets which hand bytes to the other PeerManager from inside `sendData` (the TS tests' sockets). */
class SyncSock(private val id: ULong) : SocketDescriptor {
    lateinit var peer: SyncSock
    lateinit var peerPm: PeerManager
    val disconnects = AtomicInteger()
    val continueReadFalse = AtomicInteger()
    override fun sendData(data: ByteArray, continueRead: Boolean): ULong {
        if (!continueRead) continueReadFalse.incrementAndGet()
        peerPm.readEvent(peer.handle(), data)
        return data.size.toULong()
    }
    override fun disconnectSocket() { disconnects.incrementAndGet() }
    override fun eq(other: SocketDescriptor): Boolean = other.hash() == hash()
    override fun hash(): ULong = id
    fun handle(): AnySocketDescriptor = AnySocketDescriptor(this)
}

fun registerMessageTests() = Registry.group("messages") {

    // ts/test/tests.mts (create_channel error + exchange_messages) and c_sharp NodeTest.
    Registry.test("channel-and-bolt12-payment-by-hand-carried-messages") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val cfg = NodeConfig(announceChannels = false)
        val routers = ArrayList<OneHopRouter>()
        val msgRouters = ArrayList<OneHopRouter>()
        fun customize() = TestNode.Customize(
            router = { r, _, entropy -> AnyRouter(OneHopRouter(r, null, entropy).also { routers.add(it) }) },
            messageRouter = { m, entropy -> AnyMessageRouter(OneHopRouter(null, m, entropy).also { msgRouters.add(it) }) },
        )
        val a = TestNode(1, cfg, chain, customize = customize())
        val b = TestNode(2, cfg, chain, customize = customize())
        val ha = a.cm.asChannelMessageHandler()
        val hb = b.cm.asChannelMessageHandler()

        val features = ha.providedInitFeatures(b.nodeId)
        // (Onion message support is the OnionMessenger's to advertise; by hand, we set it ourselves.)
        check(!features.supportsOnionMessages())
        features.setOnionMessagesOptional()
        check(features.supportsOnionMessages() && !features.requiresOnionMessages()) { "feature setter did not take effect" }
        ha.peerConnected(b.nodeId, Init(features, null, null), false)
        hb.peerConnected(a.nodeId, Init(features, null, null), true)
        a.p.onionMessenger.asOnionMessageHandler().peerConnected(b.nodeId, Init(features, null, null), false)
        b.p.onionMessenger.asOnionMessageHandler().peerConnected(a.nodeId, Init(features, null, null), true)

        // A typed error with its message: far too small a channel.
        val err = expectThrows<ApiException.ApiMisuseException>("create_channel with no value") {
            a.cm.createChannel(b.nodeId, 0uL, 400uL, ByteArray(16), null, null)
        }
        checkEq(err.err, "Channel value must be at least 1000 satoshis. It was 0", "APIMisuseError message")

        a.cm.createChannel(b.nodeId, 100_000uL, 42uL, ByteArray(16) { 43 }, null, null)
        checkEq(deliverChannelMessages(a, b), listOf("SendOpenChannel"), "messages after create_channel")

        val request = oneEvent(b) as? Event.OpenChannelRequest ?: throw CheckFailed("expected OpenChannelRequest")
        b.cm.acceptInboundChannelFromTrustedPeer(request.temporaryChannelId, request.counterpartyNodeId, request.inboundChannelRequestCounter,
            ByteArray(16) { 42 }, TrustedChannelFeatures.ZERO_CONF, null)
        checkEq(deliverChannelMessages(b, a), listOf("SendAcceptChannel"), "messages after accepting")

        val ready = oneEvent(a) as? Event.FundingGenerationReady ?: throw CheckFailed("expected FundingGenerationReady")
        checkEq(ready.outputScript.size, 34, "funding script length")
        // We could use fundingTransactionGenerated here, but test batching.
        val funding = Tx.funding(ready.outputScript, 100_000)
        a.cm.batchFundingTransactionGenerated(listOf(TupleChannelIdPublicKey(ready.temporaryChannelId, ready.counterpartyNodeId)), funding.serialize())
        checkEq(deliverChannelMessages(a, b), listOf("SendFundingCreated"), "messages after funding")
        check(oneEvent(b) is Event.ChannelPending)

        // Zero-conf: the acceptor sends channel_ready right behind funding_signed.
        checkEq(deliverChannelMessages(b, a), listOf("SendFundingSigned", "SendChannelReady"), "acceptor's messages")
        checkEq(a.broadcasts.all().map { it.hex() }, listOf(funding.serialize().hex()), "funding broadcast")
        val exchanged = exchangeChannelMessages(a, b)
        check(exchanged.contains("node1:SendChannelReady")) { "exchanged $exchanged" }
        val eventsA = a.drainEvents().map { it::class.simpleName }
        val eventsB = b.drainEvents().map { it::class.simpleName }
        checkEq(eventsA, listOf("ChannelPending", "ChannelReady"), "opener's events")
        checkEq(eventsB, listOf("ChannelReady"), "acceptor's events")
        checkEq(a.cm.listUsableChannels().size, 1, "usable channels")

        // Now that we have a channel, pay using a BOLT 12 offer!
        val offer = b.cm.createOfferBuilder().build()
        check(msgRouters[1].messagePathCalls.get() > 0) { "the Kotlin MessageRouter was not asked for blinded paths" }
        checkEq(Offer.fromStr(offer.toString()), offer, "offer string round trip")
        val paymentId = ByteArray(32) { 7 }
        a.cm.payForOffer(offer, 42_000uL, paymentId, OptionalOfferPaymentParams.default())

        val invoiceRequest = a.p.onionMessenger.asOnionMessageHandler().nextOnionMessageForPeer(b.nodeId) ?: throw CheckFailed("no invoice_request onion message")
        b.p.onionMessenger.asOnionMessageHandler().handleOnionMessage(a.nodeId, invoiceRequest)
        val invoice = b.p.onionMessenger.asOnionMessageHandler().nextOnionMessageForPeer(a.nodeId) ?: throw CheckFailed("no invoice onion message")
        check(a.p.onionMessenger.asOnionMessageHandler().nextOnionMessageForPeer(b.nodeId) == null) { "unexpected second onion message" }
        a.p.onionMessenger.asOnionMessageHandler().handleOnionMessage(b.nodeId, invoice)

        // The payer now sends the HTLC; carry the commitment dance to its end.
        val dance = exchangeChannelMessages(a, b)
        checkEq(dance.first(), "node1:UpdateHtlCs", "first message of the payment")
        val claimable = oneEvent(b) as? Event.PaymentClaimable ?: throw CheckFailed("expected PaymentClaimable")
        check(routers[1].paymentPathCalls.get() > 0) { "the Kotlin Router was not asked for blinded payment paths" }
        checkEq(claimable.amountMsat, 42_000uL, "claimable amount")
        val purpose = claimable.purpose as? PaymentPurpose.Bolt12OfferPayment ?: throw CheckFailed("purpose ${claimable.purpose}")
        checkEq(purpose.paymentContext.getOfferId(), offer.id(), "offer id in the payment context")
        b.cm.claimFunds(purpose.paymentPreimage!!)
        exchangeChannelMessages(a, b)
        check(oneEvent(b) is Event.PaymentClaimed)
        var sent: Event.PaymentSent? = null
        repeat(5) { exchangeChannelMessages(a, b); for (e in a.drainEvents()) if (e is Event.PaymentSent) sent = e }
        val paymentSent = sent ?: throw CheckFailed("no PaymentSent")
        checkEq(paymentSent.paymentId, paymentId, "payment id")
        val paid = paymentSent.bolt12Invoice ?: throw CheckFailed("PaymentSent carries no BOLT 12 invoice")
        val bolt12 = paidBolt12InvoiceBolt12Invoice(paid) ?: throw CheckFailed("not a Bolt12Invoice: $paid")
        checkEq(bolt12.amountMsats(), 42_000uL, "invoice amount")
        checkEq(bolt12.paymentHash(), paymentSent.paymentHash, "invoice payment hash")
        check(paid is PaidBolt12Invoice.Bolt12InvoiceVariant && paid.v1 == bolt12) { "variant field of a variant named like its type" }

        // And prove it: a payer proof, built with an in-place builder. (The builder is `Clone` natively, so
        // its finisher works on a copy and leaves it usable - whatever the bindings' README says of it.)
        val builder = paidBolt12InvoiceProvePayerDerived(paid, paymentSent.paymentPreimage, a.p.nodeSigner.getExpandedKey(), paymentId)
        builder.includeInvoiceAmount()
        builder.withProofNote("paid in a Kotlin test")
        val proof = builder.buildAndSign()
        checkEq(proof.paymentHash(), paymentSent.paymentHash, "payment hash in the proof")
        checkEq(proof.paymentPreimage(), paymentSent.paymentPreimage, "preimage in the proof")
        checkEq(proof.proofNote(), "paid in a Kotlin test", "proof note")
        checkEq(proof.invoiceAmountMsats(), 42_000uL, "disclosed invoice amount")
        checkEq(proof.offerDescription(), null, "undisclosed offer description")
        checkEq(proof.issuerSigningPubkey(), offer.issuerSigningPubkey(), "issuer key in the proof")
        checkEq(PayerProof.fromStr(proof.toString()).merkleRoot(), proof.merkleRoot(), "proof string round trip")
        checkEq(proof.invoiceCreatedAt(), null, "undisclosed creation time")
        expectThrows<PayerProofException>("including a TLV type which may not be disclosed") { builder.includeType(0uL) }
        builder.includeInvoiceCreatedAt()
        val proof2 = builder.buildAndSign()
        check(proof2.invoiceCreatedAt() != null && proof2.proofNote() == "paid in a Kotlin test" && proof2.invoiceAmountMsats() == 42_000uL) { "a second proof from the same builder, after a refused and an accepted change" }
        expectThrows<PayerProofException>("a proof with the wrong preimage") { paidBolt12InvoiceProvePayer(paid, ByteArray(32) { 1 }) }
    }

    // PeerTest: a payment over an explicitly computed route, with features built by hand.
    Registry.test("payment-over-explicit-route") {
        val s = Scenario(LifecycleOpts(NodeConfig(watch = WatchMode.MANUAL, p2pGossip = false)))
        s.connect()
        s.openChannel()
        val (a, b) = Pair(s.a, s.b)
        val inbound = b.cm.createInboundPayment(null, 7200u, null, null)
        val features = Bolt11InvoiceFeatures.empty()
        features.setPaymentSecretRequired()
        features.setVariableLengthOnionRequired()
        check(features.supportsPaymentSecret() && features.requiresPaymentSecret() && !features.supportsBasicMpp())
        val payParams = PaymentParameters(Payee.Clear(b.nodeId, emptyList(), features, 42u), null, (6 * 24 * 14).toUInt(), 1u, 6u, 1u, emptyList(), emptyList())
        val routeParams = RouteParameters(payParams, 1_000uL, null)
        // (`find_route` itself is unmapped; the DefaultRouter's Router view is its mapped equivalent.)
        val route = a.p.defaultRouter.asRouter().findRoute(a.nodeId, routeParams, a.cm.listUsableChannels(), InFlightHtlcs())
        checkEq(route.getPaths().size, 1, "paths")
        checkEq(route.getTotalAmount(), 1_000uL, "route amount")
        checkEq(route.getPaths()[0].getHops()[0].getShortChannelId(), 1uL shl 40, "route channel")
        checkEq(Route.read(route.write()), route, "route serialization round trip")
        a.cm.sendPaymentWithRoute(route, inbound.a, RecipientOnionFields.secretOnly(inbound.b, 1_000uL), ByteArray(32))

        val claimable = s.expectEvent<Event.PaymentClaimable>(b)
        val purpose = claimable.purpose as PaymentPurpose.Bolt11InvoicePayment
        checkEq(purpose.paymentSecret, inbound.b, "payment secret")
        b.cm.claimFunds(purpose.paymentPreimage!!)
        check(s.expectEvent<Event.PaymentClaimed>(b).amountMsat == 1_000uL)
        val sent = s.expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
        checkEq((sent[0] as Event.PaymentSent).paymentHash, inbound.a, "payment hash")
        s.teardown()
    }

    // ManualMsgHandlingPeerTest: a PeerManager whose channel and routing handlers are Kotlin objects.
    Registry.test("kotlin-channel-and-routing-message-handlers") {
        check(levelMax() == Level.GOSSIP) { "Level::max()" }
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val real = TestNode(1, NodeConfig(), chain)
        val km = KeysManager(ByteArray(32) { 0x55 }, 1uL, 2u, true)
        val chanHandler = RecordingChannelHandler()
        val routeHandler = RecordingRoutingHandler()
        val ignoring = IgnoringMessageHandler()
        val logs = java.util.concurrent.atomic.AtomicLong()
        val pm = PeerManager(MessageHandler(AnyChannelMessageHandler(chanHandler), AnyRoutingMessageHandler(routeHandler), ignoring.asOnionMessageHandler(), null, ignoring.asSendOnlyMessageHandler()),
            42u, ByteArray(32) { it.toByte() }, AnyLogger(TestLogger("manual", logs)), km.asNodeSigner())
        val manual = BarePeer(pm, km.asNodeSigner().getNodeId(Recipient.NODE))

        MemNet().use { net ->
            net.connect(real, manual)
            checkEq(chanHandler.connected.size, 1, "peerConnected calls on the Kotlin channel handler")
            val (peerId, init, inbound) = chanHandler.connected.peek()
            checkEq(peerId, real.nodeId, "connected peer")
            check(inbound) { "the manual peer accepted the connection" }
            check(init.getFeatures().supportsStaticRemoteKey()) { "peer's init features" }
            check(routeHandler.calls.contains("peerConnected"))

            // A real node opens a channel to us: the Kotlin handler gets the message object...
            real.cm.createChannel(manual.nodeId, 123_456uL, 0uL, ByteArray(16), null, null)
            net.settle()
            checkEq(chanHandler.openChannels.size, 1, "open_channel messages")
            val open = chanHandler.openChannels.peek()
            checkEq(open.getCommonFields().getFundingSatoshis(), 123_456uL, "open_channel funding")
            checkEq(open.getCommonFields().getChainHash(), BlockLocator.fromNetwork(NETWORK).getBlockHash(), "open_channel chain hash (regtest genesis)")
            checkEq(OpenChannel.read(open.write()), open, "message round trip")

            // ... and answers with an error, which the real node acts on.
            chanHandler.outbox.add(MessageSendEvent.HandleError(real.nodeId,
                ErrorAction.SendErrorMessage(ErrorMessage(open.getCommonFields().getTemporaryChannelId(), "no thanks"))))
            net.settle()
            val closed = real.drainEvents().filterIsInstance<Event.ChannelClosed>()
            checkEq(closed.size, 1, "ChannelClosed events")
            val reason = closed[0].reason as? ClosureReason.CounterpartyForceClosed ?: throw CheckFailed("reason ${closed[0].reason}")
            check(reason.peerMsg.getA().contains("no thanks")) { "peer message ${reason.peerMsg.getA()}" }

            pm.disconnectByNodeId(real.nodeId)
            net.settle()
            checkEq(chanHandler.disconnected.size, 1, "peerDisconnected calls")
            checkEq(real.pm.listPeers().size, 0, "peers of the real node")
        }
    }

    // ts/test/tests.mts: sockets delivering synchronously from sendData, and the persistence future.
    Registry.test("synchronous-sockets-and-persistence-future") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val cfg = NodeConfig(p2pGossip = false, customMessages = false, announceChannels = false)
        val a = TestNode(1, cfg, chain)
        val b = TestNode(2, cfg, chain)
        val sockA = SyncSock(1uL)
        val sockB = SyncSock(2uL)
        sockA.peer = sockB; sockA.peerPm = b.pm
        sockB.peer = sockA; sockB.peerPm = a.pm

        // Drain whatever construction left pending, then ask to be told about the next change.
        a.cm.getAndClearNeedsPersistence()
        val future = a.cm.getEventOrPersistenceNeededFuture()
        val fired = AtomicInteger()
        future.registerCallbackFn(AnyFutureCallback(object : FutureCallback { override fun call() { fired.incrementAndGet() } }))
        checkEq(fired.get(), 0, "future callbacks before anything happened")
        check(!future.waitTimeout(java.time.Duration.ofMillis(20))) { "future completed before anything happened" }

        b.pm.newInboundConnection(sockB.handle(), SocketAddress.TcpIpV4(byteArrayOf(42, 0, 42, 1), 9735u))
        val firstAct = a.pm.newOutboundConnection(b.nodeId, sockA.handle(), null)
        b.pm.readEvent(sockB.handle(), firstAct)
        checkEq(a.pm.listPeers().size, 0, "peers before the handshake completed")
        checkEq(b.pm.listPeers().size, 0, "peers before the handshake completed")
        b.pm.processEvents(); a.pm.processEvents(); b.pm.processEvents(); a.pm.processEvents()
        checkEq(a.pm.listPeers().size, 1, "peers of a")
        checkEq(b.pm.listPeers().size, 1, "peers of b")
        val seen = b.pm.listPeers()[0]
        check(seen.getIsInboundConnection())
        val addr = seen.getSocketAddress() as? SocketAddress.TcpIpV4 ?: throw CheckFailed("address ${seen.getSocketAddress()}")
        checkEq(addr.addr, byteArrayOf(42, 0, 42, 1), "peer address")
        checkEq(addr.port, 9735.toUShort(), "peer port")
        checkEq(socketAddressToStr(addr), "42.0.42.1:9735", "peer address as string")

        a.cm.createChannel(b.nodeId, 1_000_000uL, 400uL, ByteArray(16), null, UserConfig.default())
        check(future.waitTimeout(java.time.Duration.ofSeconds(5))) { "future did not complete after create_channel" }
        waitFor("the future's callback") { fired.get() == 1 }
        future.waitNative()  // (completed futures return at once; `wait` is exported as `wait_native`, see "Names" in the bindings' README)

        a.pm.processEvents(); b.pm.processEvents()
        val request = oneEvent(b) as? Event.OpenChannelRequest ?: throw CheckFailed("expected OpenChannelRequest")
        b.cm.acceptInboundChannel(request.temporaryChannelId, request.counterpartyNodeId, request.inboundChannelRequestCounter, ByteArray(16), null)
        b.pm.processEvents(); a.pm.processEvents()
        check(oneEvent(a) is Event.FundingGenerationReady)
        checkEq(sockA.disconnects.get() + sockB.disconnects.get(), 0, "disconnect_socket calls")
        a.pm.disconnectAllPeers(); b.pm.disconnectAllPeers()
    }

    // ts/test/tests.mts: custom onion messages, one side's OnionMessageHandler wrapped in Kotlin.
    Registry.test("custom-onion-messages-through-kotlin-handlers") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val cfg = NodeConfig(p2pGossip = false, customMessages = false)
        val handlerA = ExpectingOnionHandler(4343uL, 44, 67, 9998uL)
        val handlerB = ExpectingOnionHandler(4242uL, 43, 66, 9999uL)
        var wrapper: ForwardingOnionHandler? = null
        val a = TestNode(1, cfg, chain, customize = TestNode.Customize(customOnionHandler = AnyCustomOnionMessageHandler(handlerA),
            onionHandler = { inner -> AnyOnionMessageHandler(ForwardingOnionHandler(inner).also { wrapper = it }) }))
        val b = TestNode(2, cfg, chain, customize = TestNode.Customize(customOnionHandler = AnyCustomOnionMessageHandler(handlerB)))
        MemNet().use { net ->
            net.connect(a, b)
            check(wrapper!!.calls.contains("peerConnected")) { "the Kotlin OnionMessageHandler was not told about the peer" }

            a.p.onionMessenger.sendOnionMessage(AnyOnionMessageContents(CustomOnionContents(4242uL, ByteArray(43) { 66 })),
                MessageSendInstructions.WithoutReplyPath(Destination.Node(b.nodeId)))
            net.settle()
            checkEq(handlerB.handled.get(), 1, "messages handled by b")
            check(wrapper!!.calls.contains("nextOnionMessageForPeer")) { "a's message did not pass through the Kotlin OnionMessageHandler" }

            b.p.onionMessenger.sendOnionMessage(AnyOnionMessageContents(CustomOnionContents(4343uL, ByteArray(44) { 67 })),
                MessageSendInstructions.WithoutReplyPath(Destination.Node(a.nodeId)))
            net.settle()
            checkEq(handlerA.handled.get(), 1, "messages handled by a")
            check(wrapper!!.calls.contains("handleOnionMessage")) { "b's message did not pass through the Kotlin OnionMessageHandler" }
            checkEq(handlerA.problems.toList() + handlerB.problems.toList(), emptyList<String>(), "problems seen by the handlers")
            net.shutdown(a); net.shutdown(b)
        }
    }

    // ts/test/tests.mts: "basic locking of a NetworkGraph" - read, write and read again, from two threads.
    Registry.test("network-graph-read-write-interleaving") {
        val logs = java.util.concurrent.atomic.AtomicLong()
        val graph = NetworkGraph(NETWORK, AnyLogger(TestLogger("graph", logs)))
        checkEq(graph.readOnly().listChannels().size, 0, "channels in an empty graph")
        val n1 = NodeId.fromSlice(ByteArray(33) { if (it == 0) 2 else 1 })
        val n2 = NodeId.fromSlice(ByteArray(33) { if (it == 0) 2 else 3 })
        val errors = ConcurrentLinkedQueue<Throwable>()
        val threads = (0 until 4).map { t ->
            Thread {
                try {
                    for (i in 0 until 200) {
                        val scid = (t * 1000 + i + 1).toULong()
                        graph.addChannelFromPartialAnnouncement(scid, 1000uL, 42uL, ChannelFeatures.empty(), n1, n2)
                        val info = graph.readOnly().channel(scid) ?: throw CheckFailed("channel $scid missing right after adding it")
                        checkEq(info.getNodeOne(), n1, "node one")
                        check(graph.readOnly().listChannels().contains(scid))
                        check(graph.readOnly().listNodes().size == 2)
                    }
                } catch (e: Throwable) { errors.add(e) }
            }.apply { start() }
        }
        threads.forEach { it.join(30_000); check(!it.isAlive) { "deadlock between graph readers and writers" } }
        errors.poll()?.let { throw it }
        checkEq(graph.readOnly().listChannels().size, 800, "channels added")
        checkEq(graph.readOnly().node(n1)!!.getChannels().size, 800, "channels of node one")
        checkEq(NetworkGraph.read(graph.write(), AnyLogger(TestLogger("graph", logs))).readOnly().listChannels().size, 800, "channels after a serialization round trip")
    }
}
