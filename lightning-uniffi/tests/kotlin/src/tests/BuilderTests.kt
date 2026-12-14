// The BOLT 12 builders. They are rust-lightning's own generic builders, one Kotlin type per
// instantiation in use, and behave alike whoever made them - a stand-alone constructor, a
// ChannelManager or an OffersMessageFlow:
//   * a setter changes the builder and returns it (as another Kotlin object for the same builder);
//   * a finisher runs on a copy: the builder can be finished again, or changed and finished again,
//     and every result is derived from what the builder holds at that moment;
//   * `clone()` gives an independent builder;
//   * what a builder borrows (the ChannelManager or flow which made it, the offer it requests an
//     invoice for) it keeps alive until it is `free()`d or collected, finished or not.
// Every test here runs over builders from all three producers.
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** One side of a BOLT 12 exchange: keys, and what is derived from them. */
class Party(val seed: Int) {
    val keys = KeysManager(ByteArray(32) { seed.toByte() }, 1uL, 1u, true)
    val signer: AnyNodeSigner = keys.asNodeSigner()
    val id: ByteArray = signer.getNodeId(Recipient.NODE)
    val key: ExpandedKey = signer.getExpandedKey()
    fun nonce(): Nonce = Nonce.fromEntropySource(keys.asEntropySource())
    /** A one-hop blinded message path to this node, carrying `nonce` for requests which arrive over it. */
    fun messagePath(nonce: Nonce): BlindedMessagePath = BlindedMessagePath.oneHop(id, signer.getReceiveAuthKey(),
        MessageContext.Offers(OffersContext.InvoiceRequest(nonce, null)), false, keys.asEntropySource())
    fun paymentPath(): BlindedPaymentPath = BlindedPaymentPath.oneHop(id, signer.getReceiveAuthKey(), dummyReceiveTlvs(), 40u, keys.asEntropySource())
    /** Signs invoices with the node key, counting how often it is asked. */
    val signCalls = AtomicInteger()
    fun invoiceSigner() = AnySignBolt12InvoiceFn(object : SignBolt12InvoiceFn {
        override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature { signCalls.incrementAndGet(); return signer.signBolt12Invoice(message) }
    })
    /** A ChannelManager with this party's keys (and nothing else of a node). */
    fun manager(logs: AtomicLong, fee: FeeEstimator = TestFeeEstimator()): ChannelManager = bareManager(seed, AnyFeeEstimator(fee), logs).first
    /** An OffersMessageFlow with this party's keys. */
    fun flow(logs: AtomicLong, router: MessageRouter = NoPathsRouter()): OffersMessageFlow =
        OffersMessageFlow(BlockLocator.fromNetwork(NETWORK).getBlockHash(), BlockLocator.fromNetwork(NETWORK), id, (System.currentTimeMillis() / 1000).toUInt(),
            key, signer.getReceiveAuthKey(), AnyMessageRouter(router), AnyLogger(TestLogger("flow$seed", logs)))
}

val BOLT12_PAYMENT_HASH = ByteArray(32) { 0x44 }
private val nextPaymentId = AtomicInteger(1000)
/** A payment id nobody used yet (a ChannelManager remembers the ones it made refunds for). */
fun newPaymentId(): ByteArray = nextPaymentId.incrementAndGet().let { n -> ByteArray(32) { (n ushr (8 * (it % 4))).toByte() } }
private fun inAnHour(): Duration = Duration.ofSeconds(System.currentTimeMillis() / 1000 + 3600)
/** (A node without peers has no blinded path to offer: its builders are asked for with a router which makes none.) */
private fun noPaths() = AnyMessageRouter(NoPathsRouter())

/**
 * Where builders come from. The issuer makes offers, the payer refunds and invoice requests; all
 * three producers return the same types, and everything below is to hold for each of them.
 */
private class Producer(val name: String, val issuer: Party, val payer: Party,
    val offerBuilder: () -> OfferBuilderDerivedMetadata,
    val refundBuilder: (ByteArray) -> RefundBuilderAll,
    val requestBuilder: (Offer, ByteArray) -> InvoiceRequestBuilder)

private fun producers(logs: AtomicLong): List<Producer> {
    val issuer = Party(61); val payer = Party(62)
    val issuerManager = issuer.manager(logs); val payerManager = payer.manager(logs)
    val issuerFlow = issuer.flow(logs); val payerFlow = payer.flow(logs)
    return listOf(
        Producer("stand-alone", issuer, payer,
            { OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, issuer.nonce()).chain(NETWORK) },
            { id -> RefundBuilderAll.derivingSigningPubkey(payer.id, payer.key, payer.nonce(), 5_000uL, id).chain(NETWORK) },
            { offer, id -> offer.requestInvoice(payer.key, payer.nonce(), id).chain(NETWORK) }),
        Producer("ChannelManager", issuer, payer,
            { issuerManager.createOfferBuilderUsingRouter(noPaths()) },
            { id -> payerManager.createRefundBuilderUsingRouter(noPaths(), 5_000uL, inAnHour(), id, Retry.Attempts(0u), RouteParametersConfig.default()) },
            // (a ChannelManager makes no invoice request builders: it has the offer's)
            { offer, id -> offer.requestInvoice(payer.key, payer.nonce(), id).chain(NETWORK) }),
        Producer("OffersMessageFlow", issuer, payer,
            { issuerFlow.createOfferBuilderUsingRouter(noPaths(), issuer.keys.asEntropySource(), emptyList()) },
            { id -> payerFlow.createRefundBuilderUsingRouter(noPaths(), payer.keys.asEntropySource(), 5_000uL, inAnHour(), id, emptyList()) },
            { offer, id -> payerFlow.createInvoiceRequestBuilder(offer, payer.nonce(), id).chain(NETWORK) }),
    )
}

/** An invoice request for the offer, as the issuer receives it: from the offer's string, over the wire. */
fun requestFor(offer: Offer, payer: Party, id: ByteArray): InvoiceRequest =
    InvoiceRequest.tryFromBytes(Offer.fromStr(offer.toString()).requestInvoice(payer.key, payer.nonce(), id).chain(NETWORK).buildAndSign().write())

/** An invoice answering the refund, as the refund's payer receives it. */
private fun invoiceForRefund(refund: Refund, issuer: Party): Bolt12Invoice =
    Bolt12Invoice.tryFromBytes(Refund.fromStr(refund.toString()).respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH, issuer.id).build().sign(issuer.invoiceSigner()).write())

/** The issuer's view of a request for one of its path-less offers: explicit keys, or the test fails. */
fun verifiedByMetadata(request: InvoiceRequest, issuer: Party, what: String): VerifiedInvoiceRequest =
    (InvoiceRequest.tryFromBytes(request.write()).verifyUsingMetadata(issuer.key) as? InvoiceRequestVerifiedFromOffer.ExplicitKeys
        ?: throw CheckFailed("$what: verified with derived keys")).v1

// Builders whose maker no Kotlin code references any more. A Kotlin object the maker holds - the
// manager's FeeEstimator, the flow's MessageRouter - shows whether the maker is still there.
private class OrphanBuilders(val offer: OfferBuilderDerivedMetadata, val refund: RefundBuilderAll, val maker: WeakReference<*>)
private fun buildersOfTemporaryManager(logs: AtomicLong): OrphanBuilders {
    val fee = CountingFeeEstimator(AtomicLong())
    val cm = Party(71).manager(logs, fee)
    val refund = cm.createRefundBuilderUsingRouter(noPaths(), 5_000uL, inAnHour(), newPaymentId(), Retry.Attempts(0u), RouteParametersConfig.default())
    return OrphanBuilders(cm.createOfferBuilderUsingRouter(noPaths()), refund, WeakReference(fee))
}
private fun buildersOfTemporaryFlow(logs: AtomicLong): OrphanBuilders {
    val router = NoPathsRouter()
    val party = Party(72)
    val flow = party.flow(logs, router)
    val offer = flow.createOfferBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), emptyList())
    val refund = flow.createRefundBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), 5_000uL, inAnHour(), newPaymentId(), emptyList())
    return OrphanBuilders(offer, refund, WeakReference(router))
}
private fun finishTwice(b: OrphanBuilders) {
    b.offer.amountMsats(1_000uL)
    val first = b.offer.build()
    b.offer.description("again")
    check(first.description() == "" && b.offer.build().description() == "again") { "offers of an orphaned builder" }
    val refund = b.refund.build()
    b.refund.payerNote("again")
    check(refund.payerNote() == null && b.refund.build().payerNote() == "again") { "refunds of an orphaned builder" }
}
/** Finishes the builders of a temporary maker and drops them, unfreed. */
private fun finishedAndDropped(make: () -> OrphanBuilders): WeakReference<*> {
    val b = make()
    finishTwice(b)
    return b.maker
}
private fun cloneOfTemporaryBuilder(make: () -> InvoiceRequestBuilder): InvoiceRequestBuilder {
    val builder = make()
    val copy = builder.clone()
    builder.free()
    return copy
}
private fun borrowFinishAndDrop(flow: OffersMessageFlow, party: Party) {
    val builder = flow.createOfferBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), emptyList())
    checkEq(builder.build().chains().size, 1, "chains of a flow's offer")
}
private fun changeFlow(flow: OffersMessageFlow) = flow.withAsyncPaymentsOffersCache(AsyncReceiveOfferCache())

/** A MessageRouter which makes a one-hop blinded path to the recipient. */
private class OnePathRouter(val party: Party) : MessageRouter {
    override fun findPath(sender: PublicKey, peers: List<PublicKey>, destination: Destination): OnionMessagePath = throw UnitException.Unit()
    override fun createBlindedPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, context: MessageContext, peers: List<MessageForwardNode>): List<BlindedMessagePath> =
        listOf(BlindedMessagePath.oneHop(recipient, localNodeReceiveKey, context, false, party.keys.asEntropySource()))
}
/** A Router which only makes blinded payment paths (one hop, to the recipient). */
private class PaymentPathRouter(val party: Party) : Router {
    override fun findRoute(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs): Route = throw StrException.Str("no routes here")
    override fun findRouteWithId(payer: PublicKey, routeParams: RouteParameters, firstHops: List<ChannelDetails>?, inflightHtlcs: InFlightHtlcs, paymentHash: PaymentHash, paymentId: PaymentId): Route =
        throw StrException.Str("no routes here")
    override fun createBlindedPaymentPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, firstHops: List<ChannelDetails>, tlvs: ReceiveTlvs, amountMsats: ULong?): List<BlindedPaymentPath> =
        listOf(BlindedPaymentPath.oneHop(recipient, localNodeReceiveKey, tlvs, 40u, party.keys.asEntropySource()))
}

/** One line, on a maker nothing references: the maker has to live until the offer is built. */
private fun offerInOneLineFromATemporaryMaker(make: () -> OrphanBuilders, n: Int): Offer =
    make().offer.amountMsats(n.toULong()).description("offer $n").issuer("a temporary").supportedQuantity(Quantity.Unbounded).build()
/** Calls setters `n` times, keeping none of the objects they return - only weak references to some. */
private fun manySetterCalls(b: OrphanBuilders, n: Int): List<WeakReference<*>> {
    val seen = ArrayList<WeakReference<*>>()
    for (i in 0 until n) {
        val returned = b.offer.description("call $i")
        if (i % 100 == 0) seen.add(WeakReference(returned))
        val chained = b.refund.payerNote("call $i").description("call $i")
        if (i % 100 == 0) seen.add(WeakReference(chained))
    }
    return seen
}
private fun manySetterCallsThenDropped(make: () -> OrphanBuilders, n: Int): WeakReference<*> {
    val b = make()
    manySetterCalls(b, n)
    checkEq(b.offer.build().description(), "call ${n - 1}", "the offer after $n setter calls")
    return b.maker
}


fun registerBuilderTests() = Registry.group("builders") {
    val logs = AtomicLong()

    Registry.test("finishers-leave-the-builder-usable-and-every-result-verifies") {
        for (p in producers(logs)) {
            val (issuer, payer) = Pair(p.issuer, p.payer)
            // An offer without a path: signed by the node key, recognised by its metadata.
            val b = p.offerBuilder()
            b.amountMsats(3_000uL); b.description("first")
            val first = b.build()
            checkEq(b.build().toString(), first.toString(), "${p.name}: the same offer from the finisher called twice")
            b.amountMsats(9_000uL); b.description("second")
            val second = b.build()
            check(first.description() == "first" && second.description() == "second" && second.amount() == Amount.Bitcoin(9_000uL)) { "${p.name}: offers built before and after a change" }
            check(!first.metadata().contentEquals(second.metadata())) { "${p.name}: both offers carry the same derived metadata" }
            for (offer in listOf(first, second))
                verifiedByMetadata(requestFor(offer, payer, newPaymentId()), issuer, "${p.name}: request for the offer \"${offer.description()}\"")

            // A refund: the invoice answering either is recognised by the refund's payer.
            val refundId = newPaymentId()
            val refundBuilder = p.refundBuilder(refundId)
            refundBuilder.description("first")
            val firstRefund = refundBuilder.build()
            checkEq(refundBuilder.build().toString(), firstRefund.toString(), "${p.name}: the same refund from the finisher called twice")
            refundBuilder.description("second"); refundBuilder.payerNote("changed")
            val secondRefund = refundBuilder.build()
            check(firstRefund.payerNote() == null && secondRefund.payerNote() == "changed" && secondRefund.description() == "second") { "${p.name}: refunds built before and after a change" }
            check(!firstRefund.payerMetadata().contentEquals(secondRefund.payerMetadata())) { "${p.name}: both refunds carry the same derived metadata" }
            for (refund in listOf(firstRefund, secondRefund))
                checkEq(invoiceForRefund(refund, issuer).verifyUsingMetadata(payer.key), refundId, "${p.name}: payment id from the invoice for the refund \"${refund.description()}\"")

            // An invoice request: the issuer accepts both, and the payer recognises the invoice for either.
            val requestId = newPaymentId()
            val requestBuilder = p.requestBuilder(first, requestId)
            val firstRequest = requestBuilder.buildAndSign()
            checkEq(requestBuilder.buildAndSign().write(), firstRequest.write(), "${p.name}: the same request from the finisher called twice")
            requestBuilder.payerNote("changed")
            val secondRequest = requestBuilder.buildAndSign()
            check(firstRequest.payerNote() == null && secondRequest.payerNote() == "changed") { "${p.name}: requests built before and after a change" }
            check(!firstRequest.payerSigningPubkey().contentEquals(secondRequest.payerSigningPubkey())) { "${p.name}: both requests are signed by the same derived key" }
            for (request in listOf(firstRequest, secondRequest)) {
                val unsigned = verifiedByMetadata(request, issuer, "${p.name}: the request with note ${request.payerNote()}").respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH).build()
                checkEq(Bolt12Invoice.tryFromBytes(unsigned.sign(issuer.invoiceSigner()).write()).verifyUsingMetadata(payer.key), requestId, "${p.name}: payment id from the invoice for the request with note ${request.payerNote()}")
            }

        }

        // An offer with a path (which only a stand-alone builder can be given by hand): signed by a
        // key derived over its contents, recognised by the path's nonce.
        val issuer = Party(61); val payer = Party(62)
        val pathNonce = issuer.nonce()
        val b = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, pathNonce)
        b.chain(NETWORK); b.amountMsats(3_000uL); b.description("with a path"); b.path(issuer.messagePath(pathNonce))
        val firstWithPath = b.build()
        b.amountMsats(9_000uL)
        val secondWithPath = b.build()
        val signingKeys = listOf(firstWithPath, secondWithPath).map { it.issuerSigningPubkey()!!.hex() }
        check(signingKeys.toSet().size == 2 && issuer.id.hex() !in signingKeys) { "signing keys of two offers with a path: $signingKeys" }
        for (offer in listOf(firstWithPath, secondWithPath))
            check(requestFor(offer, payer, newPaymentId()).verifyUsingRecipientData(pathNonce, issuer.key) is InvoiceRequestVerifiedFromOffer.DerivedKeys) { "request for the offer of ${offer.amount()}" }

        // The two invoice builders: finished twice, changed, finished again.
        val plainOffer = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, issuer.nonce()).chain(NETWORK).amountMsats(3_000uL).build()
        val explicitId = newPaymentId()
        val explicit = verifiedByMetadata(requestFor(plainOffer, payer, explicitId), issuer, "request").respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH)
        val (one, two) = Pair(explicit.build(), explicit.build())
        check(one.createdAt() == two.createdAt() && one.amountMsats() == two.amountMsats() && one.paymentHash().contentEquals(two.paymentHash())) { "two unsigned invoices of one builder" }
        checkEq(two.sign(issuer.invoiceSigner()).verifyUsingMetadata(payer.key), explicitId, "payment id from the second invoice")
        // A finisher which fails leaves the builder as usable as one which succeeds.
        val wrongChain = plainOffer.requestInvoice(payer.key, payer.nonce(), newPaymentId())
        expectThrows<Bolt12SemanticException.UnsupportedChain>("a request for a regtest offer on the default chain") { wrongChain.buildAndSign() }
        wrongChain.chain(NETWORK)
        verifiedByMetadata(wrongChain.buildAndSign(), issuer, "request from a builder whose finisher failed first")
        explicit.relativeExpiry(77u)
        checkEq(explicit.build().relativeExpiry(), Duration.ofSeconds(77), "expiry set after two builds")
        val derivedId = newPaymentId()
        val derived = (requestFor(firstWithPath, payer, derivedId).verifyUsingRecipientData(pathNonce, issuer.key) as InvoiceRequestVerifiedFromOffer.DerivedKeys)
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH)
        val signed = derived.buildAndSign()
        checkEq(derived.buildAndSign().write(), signed.write(), "the same invoice from the finisher called twice")
        checkEq(Bolt12Invoice.tryFromBytes(signed.write()).verifyUsingMetadata(payer.key), derivedId, "payment id from the derived-key invoice")
        derived.relativeExpiry(78u)
        checkEq(derived.buildAndSign().relativeExpiry(), Duration.ofSeconds(78), "expiry set after two finishers")
    }

    Registry.test("clones-are-independent-builders") {
        for (p in producers(logs)) {
            val (issuer, payer) = Pair(p.issuer, p.payer)
            // Offers
            val offerBuilder = p.offerBuilder().amountMsats(2_000uL)
            val offerCopy = offerBuilder.clone()
            offerCopy.description("the copy"); offerBuilder.description("the original"); offerBuilder.amountMsats(2_100uL)
            val offer = offerBuilder.build()
            check(offerCopy.build().let { it.description() == "the copy" && it.amount() == Amount.Bitcoin(2_000uL) } && offer.description() == "the original" && offer.amount() == Amount.Bitcoin(2_100uL)) { "${p.name}: offers of a builder and its clone" }
            verifiedByMetadata(requestFor(offerCopy.build(), payer, newPaymentId()), issuer, "${p.name}: request for the clone's offer")
            // Refunds
            val refundId = newPaymentId()
            val refundBuilder = p.refundBuilder(refundId)
            val refundCopy = refundBuilder.clone()
            refundCopy.payerNote("the copy"); refundBuilder.payerNote("the original")
            for ((refund, note) in listOf(refundCopy.build() to "the copy", refundBuilder.build() to "the original")) {
                checkEq(refund.payerNote(), note, "${p.name}: payer note of a refund")
                checkEq(invoiceForRefund(refund, issuer).verifyUsingMetadata(payer.key), refundId, "${p.name}: payment id from the invoice for the refund of $note")
            }
            // Invoice requests
            val b = p.requestBuilder(offer, newPaymentId())
            val copy = b.clone()
            copy.payerNote("the copy"); b.payerNote("the original"); b.amountMsats(2_500uL)
            val fromCopy = copy.buildAndSign(); val fromOriginal = b.buildAndSign()
            check(fromCopy.payerNote() == "the copy" && fromCopy.amountMsats() == 2_100uL && fromOriginal.payerNote() == "the original" && fromOriginal.amountMsats() == 2_500uL) { "${p.name}: requests of a builder and its clone" }
            for (request in listOf(fromCopy, fromOriginal)) verifiedByMetadata(request, issuer, "${p.name}: the request of ${request.payerNote()}")
            // (the clone holds its own share of what the builder borrows)
            b.free()
            check(expectThrows<InternalException>("${p.name}: a freed builder") { b.buildAndSign() }.message!!.contains("freed"))
            checkEq(copy.buildAndSign().write(), fromCopy.write(), "${p.name}: the clone after its original was freed")
            Gc.Hammer().use {
                val orphan = cloneOfTemporaryBuilder { p.requestBuilder(offer, newPaymentId()) }
                repeat(3) { Gc.collect() }
                verifiedByMetadata(orphan.buildAndSign(), issuer, "${p.name}: the request from a clone of a freed temporary builder")
            }
        }

        // The invoice builder which leaves the signing to a function
        val issuer = Party(63); val payer = Party(64)
        val offer = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, issuer.nonce()).chain(NETWORK).amountMsats(2_000uL).build()
        val pathNonce = issuer.nonce()
        val offerWithPath = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, pathNonce).chain(NETWORK).amountMsats(2_000uL).path(issuer.messagePath(pathNonce)).build()
        val explicitId = newPaymentId()
        val explicit = verifiedByMetadata(requestFor(offer, payer, explicitId), issuer, "request").respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH)
        val explicitCopy = explicit.clone()
        explicitCopy.relativeExpiry(100u); explicit.relativeExpiry(200u); explicit.fallbackV0P2wpkh(ByteArray(20) { 7 })
        val unsignedCopy = explicitCopy.build(); val unsignedOriginal = explicit.build()
        check(unsignedCopy.relativeExpiry() == Duration.ofSeconds(100) && unsignedCopy.fallbacks().isEmpty()) { "the clone's invoice: ${unsignedCopy.relativeExpiry()}, ${unsignedCopy.fallbacks()}" }
        check(unsignedOriginal.relativeExpiry() == Duration.ofSeconds(200) && unsignedOriginal.fallbacks().size == 1) { "the original's invoice" }
        for (unsigned in listOf(unsignedCopy, unsignedOriginal))
            checkEq(unsigned.sign(issuer.invoiceSigner()).verifyUsingMetadata(payer.key), explicitId, "payment id from the invoice expiring in ${unsigned.relativeExpiry()}")

        // The invoice builder which signs with the offer's derived key
        val derivedId = newPaymentId()
        val derived = (requestFor(offerWithPath, payer, derivedId).verifyUsingRecipientData(pathNonce, issuer.key) as InvoiceRequestVerifiedFromOffer.DerivedKeys)
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH)
        val derivedCopy = derived.clone()
        derivedCopy.relativeExpiry(300u); derived.relativeExpiry(400u)
        derived.free()
        val invoice = derivedCopy.buildAndSign()
        checkEq(invoice.relativeExpiry(), Duration.ofSeconds(300), "expiry of the clone's invoice")
        checkEq(Bolt12Invoice.tryFromBytes(invoice.write()).verifyUsingMetadata(payer.key), derivedId, "payment id from the clone's invoice")
        checkEq(invoice.signingPubkey(), offerWithPath.issuerSigningPubkey()!!, "the key the clone's invoice is signed with")
    }

    Registry.test("an-unsigned-invoice-can-be-signed-more-than-once") {
        val issuer = Party(65); val payer = Party(66)
        val offer = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, issuer.nonce()).chain(NETWORK).amountMsats(2_000uL).build()
        val id = newPaymentId()
        val unsigned = verifiedByMetadata(requestFor(offer, payer, id), issuer, "request").respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH).build()
        val sign = issuer.invoiceSigner()
        val invoices = listOf(unsigned.sign(sign), unsigned.sign(sign), unsigned.clone().sign(sign))
        checkEq(issuer.signCalls.get(), 3, "calls of the Kotlin signing function")
        for ((i, invoice) in invoices.withIndex()) {
            // (Signed a second time in place, an invoice used to carry two signatures and not parse.)
            val parsed = Bolt12Invoice.tryFromBytes(invoice.write())
            checkEq(invoice.write().size, invoices[0].write().size, "size of invoice $i")
            checkEq(parsed.signableHash(), invoices[0].signableHash(), "what invoice $i signs")
            checkEq(parsed.verifyUsingMetadata(payer.key), id, "payment id from invoice $i")
        }
        // A refused signature leaves it signable, too.
        expectThrows<SignException>("a signature by nobody") {
            unsigned.sign(AnySignBolt12InvoiceFn(object : SignBolt12InvoiceFn { override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature = ByteArray(64) { 1 } }))
        }
        checkEq(Bolt12Invoice.tryFromBytes(unsigned.sign(sign).write()).verifyUsingMetadata(payer.key), id, "payment id from the invoice signed after a refused signature")
    }

    // What a builder borrows stays borrowed by it, whatever its finishers did on their copies -
    // and is given back by free(), or when the builder is collected. The same for the builders of
    // a ChannelManager and of an OffersMessageFlow (whose finisher used to consume them).
    Registry.test("finished-builders-keep-their-maker-until-freed-or-collected") {
        for ((what, make) in listOf<Pair<String, () -> OrphanBuilders>>("ChannelManager" to { buildersOfTemporaryManager(logs) }, "OffersMessageFlow" to { buildersOfTemporaryFlow(logs) })) {
            val b = make()
            check(Gc.staysAlive(b.maker, 300)) { "the $what was freed while its builders borrow from it" }
            finishTwice(b)
            check(Gc.staysAlive(b.maker, 300)) { "the $what was freed by its builders' finishers" }
            val copy = b.offer.clone()
            b.offer.free(); b.refund.free()
            check(expectThrows<InternalException>("a freed builder") { b.offer.build() }.message!!.contains("freed"))
            b.offer.free()   // (twice is fine)
            check(Gc.staysAlive(b.maker, 300)) { "the $what was freed although a clone of its builder is left" }
            checkEq(copy.build().description(), "again", "an offer from the clone of a freed builder of a $what")
            copy.free()
            check(Gc.awaitCleared(b.maker)) { "finished and freed builders still hold their $what" }
            // The same without free(): the collector's turn.
            check(Gc.awaitCleared(finishedAndDropped(make))) { "finished and dropped builders still hold their $what" }
        }
    }

    // An OffersMessageFlow cannot be copied, so while a builder borrows from it it refuses to be
    // changed - which now lasts until the builder is freed or collected, not until it is built.
    Registry.test("flow-refuses-changes-while-a-builder-borrows-it-built-or-not") {
        val party = Party(73)
        val flow = party.flow(logs)
        val builder = flow.createOfferBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), emptyList())
        val refused = expectThrows<InternalException>("changing a flow which a builder borrows from") { changeFlow(flow) }
        check(refused.message!!.contains("cannot be changed while")) { "message: ${refused.message}" }
        checkEq(builder.amountMsats(9uL).build().amount(), Amount.Bitcoin(9uL), "an offer from the flow's builder")
        expectThrows<InternalException>("changing a flow whose builder was finished") { changeFlow(flow) }
        val copy = builder.clone()
        builder.free()
        expectThrows<InternalException>("changing a flow which a clone of a freed builder borrows from") { changeFlow(flow) }
        copy.free()
        changeFlow(flow)
        check(expectThrows<InternalException>("a freed builder") { builder.description("x") }.message!!.contains("freed"))
        // A builder which is dropped instead gives the flow back when it is collected.
        borrowFinishAndDrop(flow, party)
        waitFor("the flow to be changeable once its dropped builder was collected") {
            try { changeFlow(flow); true } catch (e: InternalException) { Gc.collect(); false }
        }
        checkEq(flow.createOfferBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), emptyList()).amountMsats(9uL).build().amount(), Amount.Bitcoin(9uL), "an offer from the changed flow")
    }

    Registry.test("freed-and-destroyed-builders-say-so") {
        for (p in producers(logs)) {
            val offer = p.offerBuilder().amountMsats(1_000uL).build()
            val all: List<Pair<String, Pair<() -> Unit, () -> Any>>> = listOf(
                p.offerBuilder().let { b -> "offer builder" to Pair({ b.free() }, { b.build() }) },
                p.refundBuilder(newPaymentId()).let { b -> "refund builder" to Pair({ b.free() }, { b.payerNote("x") }) },
                p.requestBuilder(offer, newPaymentId()).let { b -> "request builder" to Pair({ b.free() }, { b.buildAndSign() }) },
            )
            for ((what, ops) in all) {
                val (free, use) = ops
                use()
                free(); free()
                val e = expectThrows<InternalException>("${p.name}: a freed $what") { use() }
                check(e.message!!.contains("was freed and can no longer be used")) { "${p.name}: message of a freed $what: ${e.message}" }
            }
            val destroyed = p.requestBuilder(offer, newPaymentId())
            destroyed.destroy()
            expectThrows<IllegalStateException>("${p.name}: a destroyed request builder") { destroyed.payerNote("x") }
        }
    }

    Registry.test("setters-change-the-builder-and-return-it") {
        for (p in producers(logs)) {
            // As statements, chained, or both: one builder.
            val b = p.offerBuilder()
            val r1 = b.amountMsats(1_000uL)
            val r2 = r1.description("chained").issuer("somebody")
            b.supportedQuantity(Quantity.Unbounded)
            // (What a setter returns is another Kotlin object for the same builder, not the receiver.)
            check(r1 !== b && r2 !== r1) { "${p.name}: a setter returned its receiver (fine: then this test can say so)" }
            val offers = listOf(b, r1, r2).map { it.build() }
            checkEq(offers.map { it.toString() }.toSet().size, 1, "${p.name}: different offers through the objects of one builder")
            check(offers[0].let { it.amount() == Amount.Bitcoin(1_000uL) && it.description() == "chained" && it.issuer() == "somebody" && it.supportedQuantity() == Quantity.Unbounded }) { "${p.name}: the offer set up by statements and a chain" }
            r2.amountMsats(2_000uL)
            checkEq(b.build().amount(), Amount.Bitcoin(2_000uL), "${p.name}: a change made through what a setter returned, seen through the builder")
            val offer = b.build()

            // The other builders, in one expression each.
            val refund = p.refundBuilder(newPaymentId()).description("in one line").payerNote("a note").quantity(3uL).issuer("somebody").build()
            check(refund.description() == "in one line" && refund.payerNote() == "a note" && refund.quantity() == 3uL && refund.issuer() == "somebody" && refund.amountMsats() == 5_000uL) { "${p.name}: the refund of a chain" }
            val request = p.requestBuilder(offer, newPaymentId()).quantity(2uL).amountMsats(4_500uL).payerNote("two, please").buildAndSign()
            check(request.quantity() == 2uL && request.amountMsats() == 4_500uL && request.payerNote() == "two, please") { "${p.name}: the request of a chain" }
            verifiedByMetadata(request, p.issuer, "${p.name}: the request of a chain")

            // destroy() ends one Kotlin object; the builder lives on in the others ...
            r1.destroy()
            expectThrows<IllegalStateException>("${p.name}: a destroyed object of a builder") { r1.build() }
            checkEq(r2.description("still there").build().description(), "still there", "${p.name}: the builder after one of its objects was destroyed")
            // ... while free() ends the builder itself, whichever of its objects is asked.
            r2.free()
            check(expectThrows<InternalException>("${p.name}: a builder freed through what a setter returned") { b.build() }.message!!.contains("freed"))
        }
    }

    // Each setter call returns a Kotlin object which shares the builder. None of them may be
    // needed to keep the builder's maker alive, and none may keep it alive once the builder is
    // freed or everything is dropped.
    Registry.test("chained-setters-under-gc-keep-the-maker-and-leave-nothing-behind") {
        for ((what, make) in listOf<Pair<String, () -> OrphanBuilders>>("ChannelManager" to { buildersOfTemporaryManager(logs) }, "OffersMessageFlow" to { buildersOfTemporaryFlow(logs) })) {
            Gc.Hammer().use {
                for (n in 1..40) {
                    val offer = offerInOneLineFromATemporaryMaker(make, n)
                    check(offer.amount() == Amount.Bitcoin(n.toULong()) && offer.description() == "offer $n" && offer.issuer() == "a temporary" && offer.supportedQuantity() == Quantity.Unbounded) { "offer $n in one line from a temporary $what" }
                }
            }
            val b = make()
            val returned = manySetterCalls(b, 2_000)
            check(Gc.awaitCleared(returned)) { "objects returned by the setters of a $what's builder are still referenced" }
            check(Gc.staysAlive(b.maker, 300)) { "the $what was freed although its builders are still there" }
            check(b.offer.build().description() == "call 1999" && b.refund.build().let { it.payerNote() == "call 1999" && it.description() == "call 1999" }) { "the builders of a $what after 2000 setter calls each" }
            // An object a setter returned, held on to: free() through the builder gives the maker
            // back all the same - and that object is as freed as the builder.
            val kept = b.offer.amountMsats(7uL)
            val keptRefund = b.refund.quantity(2uL)
            b.offer.free(); b.refund.free()
            check(Gc.awaitCleared(b.maker)) { "freed builders of a $what hold it through objects their setters returned" }
            expectThrows<InternalException>("an object of a freed builder") { kept.build() }
            expectThrows<InternalException>("an object of a freed builder") { keptRefund.build() }
            // And without free(): 2000 setter calls on builders which are then dropped.
            check(Gc.awaitCleared(manySetterCallsThenDropped(make, 2_000))) { "dropped builders of a $what, or what their setters returned, still hold it" }
        }

        // destroy()/close()/use { } end one Kotlin object, not the builder: with an object some
        // setter returned still around, the flow stays borrowed. free() is what gives it back.
        val party = Party(74)
        val flow = party.flow(logs)
        val builder = flow.createOfferBuilderUsingRouter(noPaths(), party.keys.asEntropySource(), emptyList())
        val returned = builder.amountMsats(1_000uL)
        builder.use { checkEq(it.build().amount(), Amount.Bitcoin(1_000uL), "the offer built inside use { }") }
        expectThrows<IllegalStateException>("a builder after use { }") { builder.build() }
        expectThrows<InternalException>("changing a flow whose builder was closed, but not freed") { changeFlow(flow) }
        returned.free()
        changeFlow(flow)
    }

    Registry.test("a-failed-setter-leaves-the-builder-as-it-was") {
        for (p in producers(logs)) {
            val offer = p.offerBuilder().amountMsats(5_000uL).description("one item").build()
            val b = p.requestBuilder(offer, newPaymentId()).payerNote("kept")
            expectThrows<Bolt12SemanticException.UnsupportedChain>("${p.name}: a chain the offer is not for") { b.chain("bitcoin") }
            expectThrows<Bolt12SemanticException.InsufficientAmount>("${p.name}: an amount below the offer's") { b.amountMsats(4_999uL) }
            expectThrows<Bolt12SemanticException.UnexpectedQuantity>("${p.name}: a quantity for an offer of one item") { b.quantity(2uL) }
            // In a chain, what came before the failing call has happened.
            expectThrows<Bolt12SemanticException.UnexpectedQuantity>("${p.name}: a failing setter in a chain") { b.amountMsats(6_000uL).quantity(2uL).payerNote("never set") }
            val request = b.buildAndSign()
            check(request.payerNote() == "kept" && request.amountMsats() == 6_000uL && request.quantity() == null && request.chain().contentEquals(offer.chains().single())) {
                "${p.name}: the request after failed setters: note ${request.payerNote()}, ${request.amountMsats()} msat, quantity ${request.quantity()}" }
            verifiedByMetadata(request, p.issuer, "${p.name}: the request after failed setters")
            checkEq(b.payerNote("and still usable").buildAndSign().payerNote(), "and still usable", "${p.name}: a setter after failed ones")
        }
    }

    // The two builders which only their constructors make borrow nothing: ordinary objects, without free().
    Registry.test("builders-with-explicit-metadata-round-trip") {
        val issuer = Party(67); val payer = Party(68)
        check(listOf(OfferBuilderExplicitMetadata::class.java, RefundBuilderSignOnly::class.java).none { c -> c.methods.any { it.name == "free" } }) { "a builder which borrows nothing has free() now: say so in the README" }

        val offerBuilder = OfferBuilderExplicitMetadata(issuer.id).metadata(byteArrayOf(1, 2, 3)).chain(NETWORK).amountMsats(4_000uL).description("explicit").supportedQuantity(Quantity.Bounded(3uL))
        val offer = offerBuilder.build()
        check(offer.metadata().contentEquals(byteArrayOf(1, 2, 3)) && offer.issuerSigningPubkey().contentEquals(issuer.id) && offer.amount() == Amount.Bitcoin(4_000uL) && offer.supportedQuantity() == Quantity.Bounded(3uL)) { "the offer with explicit metadata" }
        checkEq(Offer.fromStr(offer.toString()), offer, "offer string round trip")
        checkEq(offerBuilder.build().toString(), offer.toString(), "the same offer from the finisher called twice")
        val offerCopy = offerBuilder.clone().description("the copy")
        check(offerCopy.build().description() == "the copy" && offerBuilder.description("the original").build().description() == "the original") { "offers of a builder and its clone" }
        // Its metadata means nothing to the issuer's keys; the request is answered as it is, and the payer recognises the invoice.
        val requestId = newPaymentId()
        val request = InvoiceRequest.tryFromBytes(Offer.fromStr(offer.toString()).requestInvoice(payer.key, payer.nonce(), requestId).chain(NETWORK).quantity(2uL).buildAndSign().write())
        expectThrows<UnitException.Unit>("a request for an offer with metadata of its own, verified with the issuer's keys") { request.verifyUsingMetadata(issuer.key) }
        val invoice = Bolt12Invoice.tryFromBytes(request.respondWith(listOf(issuer.paymentPath()), BOLT12_PAYMENT_HASH).relativeExpiry(600u).build().sign(issuer.invoiceSigner()).write())
        check(invoice.amountMsats() == 8_000uL && invoice.relativeExpiry() == Duration.ofSeconds(600) && invoice.signingPubkey().contentEquals(issuer.id)) { "the invoice for two items" }
        checkEq(invoice.verifyUsingMetadata(payer.key), requestId, "payment id from the invoice")

        val metadata = ByteArray(16) { (it + 1).toByte() }
        val refundBuilder = RefundBuilderSignOnly(metadata, payer.id, 5_000uL).chain(NETWORK).description("explicit").payerNote("by hand").quantity(2uL)
        val refund = refundBuilder.build()
        check(refund.payerMetadata().contentEquals(metadata) && refund.payerSigningPubkey().contentEquals(payer.id) && refund.amountMsats() == 5_000uL && refund.description() == "explicit" && refund.payerNote() == "by hand" && refund.quantity() == 2uL) { "the refund with explicit metadata" }
        checkEq(Refund.fromStr(refund.toString()).toString(), refund.toString(), "refund string round trip")
        checkEq(refundBuilder.build().toString(), refund.toString(), "the same refund from the finisher called twice")
        val refundCopy = refundBuilder.clone().payerNote("the copy")
        check(refundCopy.build().payerNote() == "the copy" && refundBuilder.build().payerNote() == "by hand") { "refunds of a builder and its clone" }
        val refundInvoice = invoiceForRefund(refund, issuer)
        check(refundInvoice.amountMsats() == 5_000uL && refundInvoice.payerMetadata().contentEquals(metadata) && refundInvoice.payerSigningPubkey().contentEquals(payer.id) && refundInvoice.signingPubkey().contentEquals(issuer.id)) { "the invoice for the refund" }
        // (Nothing was derived from the payer's keys: it is for the payer to recognise its own metadata.)
        expectThrows<UnitException.Unit>("an invoice for a refund with metadata of its own, verified with the payer's keys") { refundInvoice.verifyUsingMetadata(payer.key) }
    }

    // The flow's static invoice builder borrows the flow and the offer it is given.
    Registry.test("static-invoice-builder-from-the-flow") {
        val party = Party(69)
        val flow = party.flow(logs, OnePathRouter(party))
        val entropy = party.keys.asEntropySource()
        val made = flow.createAsyncReceiveOfferBuilder(entropy, listOf(party.messagePath(party.nonce())))
        val offer = made.a.description("async").build()
        check(offer.paths().size == 1 && offer.issuerSigningPubkey() != null && !offer.issuerSigningPubkey().contentEquals(party.id)) { "the async-receive offer" }
        val builder = flow.createStaticInvoiceBuilder(AnyRouter(PaymentPathRouter(party)), offer, made.b, ByteArray(32) { 23 }, 3600u, emptyList(), emptyList(), null)
        val invoice = builder.relativeExpiry(7200u).buildAndSign()
        check(invoice.relativeExpiry() == Duration.ofSeconds(7200) && invoice.description() == "async" && invoice.paymentPaths().size == 1 && invoice.heldHtlcAvailablePaths().size == 1) { "the static invoice" }
        checkEq(builder.buildAndSign().relativeExpiry(), Duration.ofSeconds(7200), "expiry of a second static invoice from the same builder")
        val copy = builder.clone().relativeExpiry(100u)
        check(copy.buildAndSign().relativeExpiry() == Duration.ofSeconds(100) && builder.buildAndSign().relativeExpiry() == Duration.ofSeconds(7200)) { "static invoices of a builder and its clone" }
        // Three builders borrow the flow: the offer's, the invoice's, and the clone.
        made.a.free(); builder.free()
        expectThrows<InternalException>("changing a flow which the clone of a static invoice builder borrows from") { changeFlow(flow) }
        check(expectThrows<InternalException>("a freed static invoice builder") { builder.buildAndSign() }.message!!.contains("was freed and can no longer be used"))
        checkEq(copy.buildAndSign().relativeExpiry(), Duration.ofSeconds(100), "the clone after its original was freed")
        copy.free()
        changeFlow(flow)
    }
}
