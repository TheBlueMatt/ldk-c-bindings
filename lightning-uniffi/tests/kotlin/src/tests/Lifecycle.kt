// The port of ldk-garbagecollected's HumanObjectPeerTest: two nodes connect, open a channel,
// confirm it, pay an invoice over it, claim, and close - under every combination of its
// configuration flags which still means something with these bindings.
package ldktest

import uniffi.ldk.*
import java.time.Duration

data class LifecycleOpts(
    val cfg: NodeConfig = NodeConfig(),
    /** Cooperative close, or force-close followed by the counterparty sweeping its output on chain. */
    val niceClose: Boolean = true,
    /** Serialize both nodes after sending the payment, throw them away, and continue with restored ones. */
    val reload: Boolean = false,
    /** On reload, re-read the monitors from bytes rather than reusing monitor objects made by the old nodes. */
    val breakCrossRefs: Boolean = true,
    /** Pay with `payForBolt11Invoice` (the old `InvoicePayer`) rather than hand-built route parameters. */
    val payViaInvoiceApi: Boolean = false,
    /** Deliver peer messages from a second thread rather than from the test thread. */
    val threadedNet: Boolean = false,
    /** Connect the nodes over real localhost TCP sockets (the old `nio_peer_handler`) rather than in memory. */
    val tcp: Boolean = false,
) {
    fun label(): String = listOf(
        if (niceClose) "coop-close" else "force-close",
        "keys=" + cfg.keys.name.lowercase(),
        "watch=" + (if (cfg.watch == WatchMode.MANUAL) "kotlin" else if (cfg.asyncPersist) (if (cfg.completeViaPersist) "chainmonitor-async-via-persist" else "chainmonitor-async") else "chainmonitor"),
        if (cfg.kotlinScorer) "scorer=kotlin" else null,
        if (cfg.foreignRouter) "router=kotlin" else "router=native",
        if (cfg.foreignMessageRouter) "msgrouter=kotlin" else null,
        if (cfg.useFilter) "filter" else null,
        if (!cfg.p2pGossip) "gossip=ignoring" else null,
        if (cfg.chainSync == ChainSyncMode.CONFIRM) "sync=confirm" else null,
        if (reload) (if (breakCrossRefs) "reload" else "reload-sharing-monitors") else null,
        if (payViaInvoiceApi) "pay=invoice-api" else "pay=route-params",
        if (threadedNet) "threaded" else null,
        if (tcp) "tcp" else null,
        if (cfg.dropRefs) "droprefs" else null,
    ).filterNotNull().joinToString(",")
}

const val CHANNEL_VALUE_SAT = 100_000L
const val PUSH_MSAT = 1_000L
const val PAYMENT_MSAT = 10_000_000L

fun txOutBytes(valueSat: Long, script: ByteArray): ByteArray = ByteWriter().u64(valueSat).varbytes(script).done()

/** The steps of the lifecycle, usable piecemeal by other tests. */
class Scenario(val opts: LifecycleOpts, seedA: Int = 1, seedB: Int = 2,
               /** Use these (specially built) nodes instead of making two from `opts.cfg`; they must share `chain`. */
               nodes: Pair<TestNode, TestNode>? = null, chain: FakeChain? = null) {
    val tracker = nodes?.first?.tracker ?: Tracker()
    val chain = chain ?: FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
    val utxos = UtxoState()
    val net: TestNet = if (opts.tcp) TcpNet() else MemNet(opts.threadedNet)
    var a = nodes?.first ?: TestNode(seedA, opts.cfg, this.chain, tracker = tracker, utxos = utxos)
    var b = nodes?.second ?: TestNode(seedB, opts.cfg, this.chain, tracker = tracker, utxos = utxos)
    lateinit var channelId: ChannelId
    lateinit var fundingTx: Tx
    /** What `a` has paid `b` beyond the lifecycle's one payment (for the balance checks at close). */
    var extraPaidSat = 0L

    fun connect() = net.connect(a, b)

    fun expectEvents(node: TestNode, n: Int, what: String): List<Event> {
        // Like the old test's get_manager_events: keep handling events until `n` arrived (handling
        // one event can be what lets LDK make the progress which generates the next).
        val events = ArrayList<Event>()
        var rounds = 0
        // (With a BackgroundProcessor the events arrive from its thread, whenever it gets to them.)
        val deadline = System.currentTimeMillis() + (if (node.backgroundEvents != null) 10_000 else 0)
        while (events.size < n && (rounds++ < 20 || System.currentTimeMillis() < deadline)) {
            net.settle()
            events.addAll(node.drainEvents())
            if (node.backgroundEvents != null && events.size < n) Thread.sleep(5)
        }
        if (events.size != n) throw CheckFailed("${node.name}: expected $n event(s) ($what) but got ${events.map { it::class.simpleName }}")
        return events
    }
    inline fun <reified T : Event> expectEvent(node: TestNode, what: String = T::class.simpleName ?: ""): T {
        val ev = expectEvents(node, 1, what)[0]
        return ev as? T ?: throw CheckFailed("${node.name}: expected $what but got ${ev::class.simpleName}: $ev")
    }

    fun syncBoth(): Pair<List<List<TupleTxidVecTupleU32TxOut>>, List<List<TupleTxidVecTupleU32TxOut>>> = Pair(a.syncChain(), b.syncChain())

    fun openChannel(announce: Boolean = opts.cfg.announceChannels) {
        val userId = ByteArray(16) { (it + 1).toByte() }
        val tempId = a.cm.createChannel(b.nodeId, CHANNEL_VALUE_SAT.toULong(), PUSH_MSAT.toULong(), userId, null, null)

        // A channel which has no funding outpoint yet: None, where the old bindings once segfaulted.
        val preFunding = a.cm.listChannels()
        checkEq(preFunding.size, 1, "channels before funding")
        check(preFunding[0].getFundingTxo() == null) { "funding outpoint before funding" }
        check(!preFunding[0].getIsUsable())

        // As of LDK 0.3 every inbound channel is accepted explicitly.
        val request = expectEvent<Event.OpenChannelRequest>(b)
        checkEq(request.counterpartyNodeId, a.nodeId, "OpenChannelRequest counterparty")
        checkEq(request.fundingSatoshis, CHANNEL_VALUE_SAT.toULong(), "OpenChannelRequest funding")
        checkEq(request.isAnnounced, announce, "OpenChannelRequest announced")
        b.cm.acceptInboundChannel(request.temporaryChannelId, request.counterpartyNodeId, request.inboundChannelRequestCounter, ByteArray(16) { 0x42 }, null)

        val ready = expectEvent<Event.FundingGenerationReady>(a)
        checkEq(ready.channelValueSatoshis, CHANNEL_VALUE_SAT.toULong(), "funding value")
        checkEq(ready.userChannelId, userId, "user channel id (u128)")
        checkEq(ready.counterpartyNodeId, b.nodeId, "funding counterparty")
        checkEq(ready.temporaryChannelId, tempId, "temporary channel id")
        val script = ready.outputScript
        check(script.size == 34 && script[0] == 0.toByte() && script[1] == 32.toByte()) { "funding script is not P2WSH: ${script.hex()}" }

        fundingTx = Tx.funding(script, CHANNEL_VALUE_SAT)
        for (n in listOf(a, b)) n.utxos.txOut = txOutBytes(CHANNEL_VALUE_SAT, script)
        a.cm.fundingTransactionGenerated(ready.temporaryChannelId, b.nodeId, fundingTx.serialize())
        net.settle()
        checkEq(a.broadcasts.all().map { it.hex() }, listOf(fundingTx.serialize().hex()), "broadcast funding transaction")
        a.broadcasts.clear()

        val pendingA = expectEvent<Event.ChannelPending>(a)
        val pendingB = expectEvent<Event.ChannelPending>(b)
        checkEq(pendingA.channelId, pendingB.channelId, "channel id on both sides")
        checkEq(pendingA.fundingTxo, fundingTx.txid() + byteArrayOf(0, 0, 0, 0), "funding outpoint (bitcoin encoding)")
        channelId = pendingA.channelId

        chain.mine(listOf(fundingTx.serialize()))
        repeat(8) { chain.mine() }
        syncBoth()
        net.settle()
        checkEq(a.cm.listUsableChannels().size, 1, "usable channels on ${a.name}")
        checkEq(b.cm.listUsableChannels().size, 1, "usable channels on ${b.name}")

        val readyA = expectEvent<Event.ChannelReady>(a)
        val readyB = expectEvent<Event.ChannelReady>(b)
        checkEq(readyA.userChannelId, userId, "ChannelReady user channel id")
        checkEq(readyB.userChannelId, ByteArray(16) { 0x42 }, "ChannelReady user channel id (acceptor)")

        val chanA = a.cm.listUsableChannels()[0]
        val chanB = b.cm.listUsableChannels()[0]
        checkEq(chanA.getChannelValueSatoshis(), CHANNEL_VALUE_SAT.toULong(), "channel value")
        check(chanA.getIsUsable() && chanA.getIsOutbound() && !chanB.getIsOutbound())
        // The 0th output of the 0th transaction of the block at height 1.
        checkEq(chanA.getShortChannelId(), 1uL shl 40, "short channel id")
        checkEq(chanA.getChannelId().getA(), fundingTx.txid(), "channel id is the funding txid (output 0)")
        checkEq(chanB.getChannelId(), chanA.getChannelId(), "channel ids")
        checkEq(chanA.getFundingTxo()!!.getTxid(), fundingTx.txid(), "funding txid")
        checkEq(chanA.getFundingTxo()!!.getIndex(), 0.toUShort(), "funding index")
        checkEq(chanA.getCounterparty().getNodeId(), b.nodeId, "counterparty")
        if (opts.cfg.useFilter && opts.cfg.watch == WatchMode.CHAIN_MONITOR) {
            check(a.filterAdditions.contains(fundingTx.txid().hex() + ":0")) { "filter was not told about the funding output: ${a.filterAdditions}" }
        }
    }

    /** Creates an invoice on `b`; exercises string conversion with a random description. */
    fun createInvoice(description: String, amountMsat: Long = PAYMENT_MSAT): Bolt11Invoice {
        val invoice = b.cm.createBolt11Invoice(Bolt11InvoiceParameters(amountMsat.toULong(),
            Bolt11InvoiceDescription.Direct(Description(description)), 7200u, null, null, null))
        val str = invoice.toString()
        Log.v { "invoice: $str" }
        val parsed = Bolt11Invoice.fromStr(str)
        // (Route hints lose their HTLC limits in the BOLT 11 encoding, so only hint-less invoices compare equal.)
        if (invoice.routeHints().isEmpty()) checkEq(parsed, invoice, "re-parsed invoice")
        checkEq(parsed.routeHints().size, invoice.routeHints().size, "route hints")
        checkEq(parsed.toString(), str, "invoice string round trip")
        checkEq(parsed.fallbackAddresses().size, 0, "fallback addresses")
        checkEq(parsed.paymentHash(), invoice.paymentHash(), "payment hash")
        checkEq(parsed.amountMilliSatoshis(), amountMsat.toULong(), "invoice amount")
        checkEq(parsed.recoverPayeePubKey(), b.nodeId, "recovered payee key")
        // Result of a method on a temporary of a temporary (the old bindings freed these early).
        checkEq(parsed.intoSignedRaw().rawInvoice().description()!!.intoInner().getA(), description, "invoice description")
        check(parsed.intoSignedRaw().checkSignature())
        return parsed
    }

    fun phantomInvoiceCheck() {
        // Do a trivial test of constructing a phantom invoice.
        val km = KeysManager(b.keySeed, 42uL, 42u, true)
        val phantomKeys = PhantomKeysManager(b.keySeed, 42uL, 42u, ByteArray(32), true)
        val invoice = createPhantomInvoice(42_000uL, null, "Phantom Invoice", 7200u, listOf(b.cm.getPhantomRouteHints()),
            km.asEntropySource(), phantomKeys.asNodeSigner(), AnyLogger(TestLogger("phantom", b.logCount)), Currency.REGTEST, null,
            Duration.ofMillis(System.currentTimeMillis()))
        val hints = invoice.routeHints()
        checkEq(hints.size, 1, "phantom route hints")
        // Our one channel is public so we should just have a single-hop hint.
        checkEq(hints[0].getA().size, if (opts.cfg.announceChannels) 1 else 2, "phantom route hint hops")
        checkEq(invoice.currency(), Currency.REGTEST, "phantom invoice currency")
    }

    fun sendPayment(invoice: Bolt11Invoice): ByteArray {
        val paymentId = ByteArray(32) { it.toByte() }
        if (!opts.payViaInvoiceApi) {
            checkEq(invoice.recoverPayeePubKey(), b.nodeId, "invoice payee")
            val payee = Payee.Clear(b.nodeId, invoice.routeHints(), invoice.features(), 42u)
            val payParams = PaymentParameters(payee, null, (6 * 24 * 14).toUInt(), 5u, 10u, 2u, emptyList(), emptyList())
            val routeParams = RouteParameters.fromPaymentParamsAndValue(payParams, PAYMENT_MSAT.toULong())
            a.cm.sendPayment(invoice.paymentHash(), RecipientOnionFields.secretOnly(invoice.paymentSecret(), PAYMENT_MSAT.toULong()), paymentId, routeParams, Retry.Attempts(0u))

            // The same payment id again must be refused (and here an unroutable amount, too).
            routeParams.setFinalValueMsat(1_000_000_000uL)
            checkEq(routeParams.getFinalValueMsat(), 1_000_000_000uL, "setter took effect")
            expectThrows<RetryableSendFailure>("duplicate payment") {
                a.cm.sendPayment(invoice.paymentHash(), RecipientOnionFields.secretOnly(invoice.paymentSecret(), 1_000_000_000uL), paymentId, routeParams, Retry.Attempts(0u))
            }
        } else {
            a.cm.payForBolt11Invoice(invoice, paymentId, null, OptionalBolt11PaymentParams.default())
            expectThrows<Bolt11PaymentException>("duplicate invoice payment") {
                a.cm.payForBolt11Invoice(invoice, paymentId, null, OptionalBolt11PaymentParams.default())
            }
        }
        checkEq(a.cm.listRecentPayments().size, 1, "recent payments")
        return paymentId
    }

    /** Replaces both nodes with ones restored from their serialized state. Returns the old nodes' tracker. */
    fun reload(): Tracker {
        val oldTracker = Tracker()
        oldTracker.entries.addAll(tracker.entries)
        tracker.entries.clear()
        // A node is restarted from what it had persisted when it stopped, so stop it first: off the
        // network, nothing touches it any more. Serializing a node which is still being served is a
        // race between the two things written - with TCP (or a delivery thread) the peer's messages
        // keep arriving, and each one the old node handles after its manager was serialized advances
        // its monitors (the very objects, when they are shared with the restored node) past that
        // manager, which LDK rightly answers by closing the channel as `OutdatedChannelManager`.
        net.shutdown(a); net.shutdown(b)
        val snapA = a.snapshot(viaObjects = !opts.breakCrossRefs)
        val snapB = b.snapshot(viaObjects = !opts.breakCrossRefs)
        // (What a restore must reject is tested in background/restoring-from-bad-data-fails-with-decode-errors.)
        val (seedA, seedB) = Pair(a.seed, b.seed)
        a = TestNode(seedA, opts.cfg, chain, snapA, tracker, utxos)
        b = TestNode(seedB, opts.cfg, chain, snapB, tracker, utxos)
        checkEq(a.cm.listChannels().size, 1, "channels after reload")
        checkEq(a.restoredTip!!.getBlockHash(), chain.tipHash, "restored best block")
        return oldTracker
    }

    fun claimPayment(invoice: Bolt11Invoice) {
        val claimable = expectEvent<Event.PaymentClaimable>(b)
        checkEq(claimable.paymentHash, invoice.paymentHash(), "claimable payment hash")
        checkEq(claimable.amountMsat, PAYMENT_MSAT.toULong(), "claimable amount")
        val purpose = claimable.purpose as? PaymentPurpose.Bolt11InvoicePayment ?: throw CheckFailed("unexpected purpose ${claimable.purpose}")
        val preimage = purpose.paymentPreimage ?: throw CheckFailed("no preimage in PaymentClaimable")
        check(!preimage.contentEquals(ByteArray(32))) { "all-zero preimage" }
        checkEq(sha256(preimage), invoice.paymentHash(), "preimage hashes to the payment hash")
        checkEq(paymentPurposePreimage(claimable.purpose), preimage, "payment_purpose_preimage()")
        checkEq(purpose.paymentSecret, invoice.paymentSecret(), "payment secret")
        b.cm.claimFunds(preimage)

        val claimed = expectEvent<Event.PaymentClaimed>(b)
        checkEq(claimed.paymentHash, invoice.paymentHash(), "claimed payment hash")
        checkEq((claimed.purpose as PaymentPurpose.Bolt11InvoicePayment).paymentPreimage, preimage, "claimed preimage")
        checkEq(claimed.amountMsat, PAYMENT_MSAT.toULong(), "claimed amount")

        val sent = expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
        val paymentSent = sent[0] as? Event.PaymentSent ?: throw CheckFailed("expected PaymentSent, got ${sent[0]}")
        checkEq(paymentSent.paymentPreimage, preimage, "sent preimage")
        checkEq(paymentSent.paymentHash, invoice.paymentHash(), "sent payment hash")
        val pathOk = sent[1] as? Event.PaymentPathSuccessful ?: throw CheckFailed("expected PaymentPathSuccessful, got ${sent[1]}")
        checkEq(pathOk.paymentHash, paymentSent.paymentHash, "path payment hash")
        checkEq(pathOk.path.getHops().size, 1, "hops in the successful path")
        checkEq(pathOk.path.getHops()[0].getPubkey(), b.nodeId, "hop")
    }

    fun balances(node: TestNode): List<Balance>? {
        val cmon = node.chainMonitor ?: return null
        return cmon.getClaimableBalances(node.cm.listChannels())
    }

    fun closeChannel() {
        // Nothing is claimable on chain while the channels are open (and ignored).
        balances(a)?.let { checkEq(it.size, 0, "balances while open") }
        balances(b)?.let { checkEq(it.size, 0, "balances while open") }

        if (opts.niceClose) {
            a.cm.closeChannel(channelId, b.nodeId)
        } else {
            a.cm.forceCloseAllChannelsBroadcastingLatestTxn("Force closing")
        }
        net.settle()
        checkEq(a.broadcasts.size(), 1, "close transactions broadcast by ${a.name}")
        checkEq(b.broadcasts.size(), 1, "close transactions broadcast by ${b.name}")
        val closeTx = Tx.parse(a.broadcasts.all()[0])
        checkEq(closeTx.inputs[0].prevTxid, fundingTx.txid(), "close spends the funding output")
        if (opts.niceClose) checkEq(a.broadcasts.all()[0], b.broadcasts.all()[0], "cooperative close transaction on both sides")

        val closedB = expectEvent<Event.ChannelClosed>(b)
        val closedA = expectEvent<Event.ChannelClosed>(a)
        checkEq(closedA.channelId, channelId, "closed channel id")
        if (opts.niceClose) {
            check(closedA.reason is ClosureReason.LocallyInitiatedCooperativeClosure) { "reason ${closedA.reason}" }
            check(closedB.reason is ClosureReason.CounterpartyInitiatedCooperativeClosure) { "reason ${closedB.reason}" }
        } else {
            val reason = closedA.reason as? ClosureReason.HolderForceClosed ?: throw CheckFailed("reason ${closedA.reason}")
            checkEq(reason.message, "Force closing", "force close message")
            val theirs = closedB.reason as? ClosureReason.CounterpartyForceClosed ?: throw CheckFailed("reason ${closedB.reason}")
            check(theirs.peerMsg.getA().contains("Force closing")) { "peer message: ${theirs.peerMsg.getA()}" }
        }
        checkEq(closedA.channelCapacitySats, CHANNEL_VALUE_SAT.toULong(), "closed channel capacity")
        checkEq(a.cm.listChannels().size, 0, "channels after close")

        balances(a)?.let { bal ->
            checkEq(bal.size, 1, "balances of ${a.name} after close")
            check(bal[0] is Balance.ClaimableOnChannelClose) { "balance ${bal[0]}" }
            // Channel value less the push, the payment, and the commitment transaction fee (and anchors).
            val ours = balanceClaimableAmountSatoshis(bal[0]).toLong()
            val fee = CHANNEL_VALUE_SAT - 1 - 10_000 - extraPaidSat - ours
            // (183 sat is also what the old Java test expected of a non-anchor channel at 253 sat/kW.)
            if (opts.cfg.anchors) check(fee in 1..2_000) { "implausible commitment fee $fee (balance $ours)" }
            else checkEq(fee, 183L, "commitment transaction fee")
            Log.v { "${a.name} balance $ours sat, commitment fee+anchors $fee sat" }
        }
        balances(b)?.let { bal ->
            checkEq(bal.size, 1, "balances of ${b.name} after close")
            check(bal[0] is Balance.ClaimableOnChannelClose) { "balance ${bal[0]}" }
            checkEq(balanceClaimableAmountSatoshis(bal[0]), (10_001 + extraPaidSat).toULong(), "counterparty balance")
        }

        if (!opts.niceClose) {
            // The counterparty sees our commitment transaction confirm and sweeps its output.
            val block = chain.mine(listOf(a.broadcasts.all()[0]))
            val watched = b.syncChain()
            if (opts.cfg.watch == WatchMode.MANUAL) {
                // A Kotlin Watch sees which outputs its monitor now watches.
                checkEq(watched.size, 1, "monitors connected")
                checkEq(watched[0].size, 1, "transactions with newly watched outputs")
                checkEq(watched[0][0].a, closeTx.txid(), "watched txid")
                checkEq(watched[0][0].b.map { it.a.toInt() }, closeTx.outputs.indices.toList(), "watched output indices")
                checkEq(watched[0][0].b[0].b, txOutBytes(closeTx.outputs[0].valueSat, closeTx.outputs[0].scriptPubkey), "watched TxOut encoding")
            }
            check(block.height == 10)
            repeat(10) { chain.mine() }
            b.syncChain()
            a.syncChain()
            net.settle()

            val spendable = b.drainMonitorEvents()
            checkEq(spendable.size, 1, "monitor events on ${b.name}")
            val outputs = (spendable[0] as? Event.SpendableOutputs ?: throw CheckFailed("expected SpendableOutputs, got ${spendable[0]}")).outputs
            checkEq(outputs.size, 1, "spendable outputs")
            // Spend them with a fresh KeysManager of the same seed, plus an extra output of our own.
            val km = KeysManager(b.keySeed, 42uL, 42u, true)
            val spend = Tx.parse(km.asOutputSpender().spendSpendableOutputs(outputs, listOf(txOutBytes(420, byteArrayOf(0x42))), byteArrayOf(0x00), 253u, null))
            checkEq(spend.outputs.size, 2, "sweep outputs")
            checkEq(spend.outputs[0].scriptPubkey, byteArrayOf(0x42), "sweep output 0 script")
            checkEq(spend.outputs[0].valueSat, 420L, "sweep output 0 value")
            checkEq(spend.outputs[1].scriptPubkey, byteArrayOf(0x00), "sweep change script")
            checkEq(spend.inputs[0].prevTxid, closeTx.txid(), "sweep spends the commitment transaction")
            // And serialization of the descriptor (free functions for mirrored enums) round-trips.
            checkEq(spendableOutputDescriptorWrite(spendableOutputDescriptorRead(spendableOutputDescriptorWrite(outputs[0]))), spendableOutputDescriptorWrite(outputs[0]), "descriptor round trip")

            // LDK disconnects a peer it sent an error to; reconnect for what follows.
            a.pm.disconnectAllPeers()
            net.settle()
            checkEq(a.pm.listPeers().size, 0, "peers after disconnect")
            checkEq(b.pm.listPeers().size, 0, "peers after disconnect")
            connect()
        }
    }

    fun customMessage() {
        val payload = byteArrayOf(0x42, 0x44, 0x43, 0x00)
        a.custom.toSend.add(Pair(b.nodeId, payload))
        a.pm.processEvents()
        net.settle()
        if (opts.cfg.customMessages) {
            checkEq(b.custom.received.size, 1, "custom messages received")
            val got = b.custom.received.poll()
            checkEq(got.payload, payload, "custom message payload")
            checkEq(got.type, CustomMessages.TYPE.toUShort(), "custom message type")
            checkEq(got.from, a.nodeId, "custom message sender")
        } else {
            checkEq(b.custom.received.size, 0, "custom messages received by an ignoring handler")
        }
    }

    fun wrapUp() {
        checkEq(a.drainMonitorEvents().size, 0, "leftover monitor events on ${a.name}")
        checkEq(b.drainMonitorEvents().size, 0, "leftover monitor events on ${b.name}")
        a.parts?.let { p ->
            check(p.graph.write().size > 1)
            p.scorer.debugLogLiquidityStats()
            check(p.scorer.write().isNotEmpty())
        }
        if (opts.cfg.keys != KeysMode.NATIVE) {
            check(a.nodeSignerCalls.get() > 0 && a.signerProviderCalls.get() > 0 && a.entropyCalls.get() > 0) { "Kotlin key wrappers were not used" }
        }
        if (opts.cfg.keys == KeysMode.FULL_WRAPPED) check(a.channelSignerCalls.get() > 10) { "Kotlin channel signer was hardly used: ${a.channelSignerCalls.get()}" }
        // (After a reload `a` is a new node which has not had to route anything.)
        if (opts.cfg.foreignRouter && !opts.reload) check(a.routerCalls.get() > 0) { "Kotlin router was not used" }
        if (opts.cfg.watch == WatchMode.CHAIN_MONITOR) check(a.monitorStore.newCalls.get() + a.monitorStore.updateCalls.get() > 0) { "Kotlin persister was not used" }
        if (opts.cfg.watch == WatchMode.CHAIN_MONITOR && opts.cfg.asyncPersist && opts.cfg.completeViaPersist)
            check(a.monitorStore.completedPolls.get() > 0) { "the Kotlin Persist's getAndClearCompletedUpdates was never called" }
        if (opts.cfg.kotlinScorer) {
            // (After a reload `a` is a new node which has not had to route anything.)
            if (!opts.reload) check(a.kotlinScore.lookups.get() > 0) { "the Kotlin scorer was not consulted" }
            checkEq(a.kotlinScore.problems.toList() + b.kotlinScore.problems.toList(), emptyList<String>(), "problems seen by the Kotlin scorers")
        }
        check(a.logCount.get() > 0) { "Kotlin logger was not used" }
    }

    /** Disconnects and forgets both nodes, so that nothing but garbage keeps their objects alive. */
    fun teardown(): Tracker {
        net.shutdown(a); net.shutdown(b)
        net.close()
        return tracker
    }
}

/**
 * The whole flow. In a function of its own because the JVM (at least its interpreter) keeps
 * whatever a frame's local variable slots reference alive until the function returns.
 */
private fun lifecycleBody(opts: LifecycleOpts): List<Tracker> {
    val s = Scenario(opts)
    s.connect()
    s.openChannel()
    val description = randomDescription()
    val invoice = s.createInvoice(description)
    s.phantomInvoiceCheck()
    s.sendPayment(invoice)
    var oldTracker: Tracker? = null
    if (opts.reload) {
        oldTracker = s.reload()
        if (opts.breakCrossRefs) {
            // Nothing references the old nodes any more: everything they were made of must go.
            val alive = oldTracker.awaitAllCleared()
            check(alive.isEmpty()) { "objects of the pre-reload nodes are still alive: $alive" }
        }
        s.connect()
    }
    s.claimPayment(invoice)
    s.closeChannel()
    s.customMessage()
    s.wrapUp()
    return listOfNotNull(s.teardown(), oldTracker)
}

/** Runs the whole flow and then checks that nothing the two nodes consisted of stays alive. */
fun runLifecycle(opts: LifecycleOpts) {
    val trackers = lifecycleBody(opts)
    val alive = trackers.flatMap { it.awaitAllCleared() }
    check(alive.isEmpty()) { "objects are still alive after the nodes were dropped: $alive" }
}

private val rng = java.util.Random(0x1d5eed)
/** 16 random code points across the planes (4-byte UTF-8 included), as an invoice description. */
fun randomDescription(): String {
    val sb = StringBuilder()
    synchronized(rng) {
        repeat(16) {
            while (true) {
                val cp = when (rng.nextInt(4)) {
                    0 -> 0x20 + rng.nextInt(0x5f)
                    1 -> 0xa0 + rng.nextInt(0x700)
                    2 -> 0x800 + rng.nextInt(0xf000)
                    else -> 0x10000 + rng.nextInt(0x20000)
                }
                if (cp in 0xd800..0xdfff || !Character.isDefined(cp)) continue
                sb.appendCodePoint(cp); break
            }
        }
    }
    return sb.toString()
}

fun registerLifecycleTests() = Registry.group("lifecycle") {
    // Each configuration dimension on its own, against the all-native default...
    val d = NodeConfig()
    Registry.test("default") { runLifecycle(LifecycleOpts()) }
    Registry.test("force-close") { runLifecycle(LifecycleOpts(niceClose = false)) }
    Registry.test("kotlin-key-wrappers") { runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.WRAPPED))) }
    Registry.test("kotlin-channel-signer") { runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.FULL_WRAPPED))) }
    Registry.test("kotlin-channel-signer-force-close") { runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.FULL_WRAPPED), niceClose = false)) }
    Registry.test("kotlin-watch") { runLifecycle(LifecycleOpts(d.copy(watch = WatchMode.MANUAL))) }
    Registry.test("kotlin-watch-force-close") { runLifecycle(LifecycleOpts(d.copy(watch = WatchMode.MANUAL), niceClose = false)) }
    Registry.test("async-persist") { runLifecycle(LifecycleOpts(d.copy(asyncPersist = true))) }
    Registry.test("async-persist-force-close") { runLifecycle(LifecycleOpts(d.copy(asyncPersist = true), niceClose = false)) }
    Registry.test("async-persist-completing-through-the-kotlin-persist") { runLifecycle(LifecycleOpts(d.copy(asyncPersist = true, completeViaPersist = true))) }
    Registry.test("async-persist-completing-through-the-kotlin-persist-force-close") { runLifecycle(LifecycleOpts(d.copy(asyncPersist = true, completeViaPersist = true), niceClose = false, reload = true)) }
    Registry.test("kotlin-router") { runLifecycle(LifecycleOpts(d.copy(foreignRouter = true))) }
    Registry.test("kotlin-scorer-in-the-default-router") { runLifecycle(LifecycleOpts(d.copy(kotlinScorer = true))) }
    // The old test's router to the letter: a router in Kotlin calling find_route with a scorer in Kotlin.
    Registry.test("kotlin-router-calling-find-route-with-a-kotlin-scorer") { runLifecycle(LifecycleOpts(d.copy(foreignRouter = true, kotlinScorer = true))) }
    Registry.test("kotlin-router-calling-find-route-with-a-kotlin-scorer-force-close-reload") { runLifecycle(LifecycleOpts(d.copy(foreignRouter = true, kotlinScorer = true, dropRefs = true), niceClose = false, reload = true, payViaInvoiceApi = true)) }
    Registry.test("kotlin-message-router") { runLifecycle(LifecycleOpts(d.copy(foreignMessageRouter = true))) }
    Registry.test("kotlin-filter") { runLifecycle(LifecycleOpts(d.copy(useFilter = true), niceClose = false)) }
    Registry.test("ignoring-routing-handler") { runLifecycle(LifecycleOpts(d.copy(p2pGossip = false))) }
    Registry.test("ignoring-custom-message-handler") { runLifecycle(LifecycleOpts(d.copy(customMessages = false))) }
    Registry.test("unannounced-channel") { runLifecycle(LifecycleOpts(d.copy(announceChannels = false))) }
    Registry.test("confirm-interface") { runLifecycle(LifecycleOpts(d.copy(chainSync = ChainSyncMode.CONFIRM), niceClose = false)) }
    Registry.test("pay-via-invoice-api") { runLifecycle(LifecycleOpts(payViaInvoiceApi = true)) }
    Registry.test("reload") { runLifecycle(LifecycleOpts(reload = true)) }
    Registry.test("reload-sharing-monitor-objects") { runLifecycle(LifecycleOpts(reload = true, breakCrossRefs = false)) }
    Registry.test("reload-kotlin-watch") { runLifecycle(LifecycleOpts(d.copy(watch = WatchMode.MANUAL), reload = true)) }
    Registry.test("reload-kotlin-channel-signer") { runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.FULL_WRAPPED), reload = true, niceClose = false)) }
    Registry.test("threaded-delivery") { runLifecycle(LifecycleOpts(threadedNet = true)) }
    Registry.test("drop-all-references") { runLifecycle(LifecycleOpts(d.copy(dropRefs = true))) }

    // ... and then the matrix, as the old test ran it: with a thread doing nothing but forcing
    // garbage collections, so that anything only native code still needs gets every chance to be
    // collected under it. The primary dimensions (close type, key management, watch/persist
    // flavour, reload flavour, payment API) are enumerated in full; the secondary ones rotate
    // through the combinations so that each meets every primary value.
    Registry.group("matrix") {
        var i = 0
        for (niceClose in listOf(true, false)) for (keys in KeysMode.values()) for (watch in 0..2) for (reload in 0..2) for (payApi in listOf(false, true)) {
            val h = (i * 0x9E3779B1L.toInt()) ushr 8
            i++
            val cfg = NodeConfig(
                keys = keys,
                watch = if (watch == 2) WatchMode.MANUAL else WatchMode.CHAIN_MONITOR,
                asyncPersist = watch == 1,
                completeViaPersist = watch == 1 && h and 512 != 0,
                kotlinScorer = h and 256 != 0,
                foreignRouter = h and 1 != 0,
                foreignMessageRouter = h and 2 != 0,
                useFilter = h and 4 != 0,
                p2pGossip = h and 24 != 0,
                chainSync = if (h and 32 != 0) ChainSyncMode.CONFIRM else ChainSyncMode.LISTEN,
                dropRefs = h and 64 != 0,
            )
            val opts = LifecycleOpts(cfg, niceClose = niceClose, reload = reload != 0, breakCrossRefs = reload != 2,
                payViaInvoiceApi = payApi, threadedNet = h and 128 != 0)
            Registry.test(opts.label()) { Gc.Hammer().use { runLifecycle(opts) } }
        }
    }
}
