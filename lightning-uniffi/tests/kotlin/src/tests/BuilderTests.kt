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
private class Party(val seed: Int) {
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

private val PAYMENT_HASH = ByteArray(32) { 0x44 }
private val nextPaymentId = AtomicInteger(1000)
/** A payment id nobody used yet (a ChannelManager remembers the ones it made refunds for). */
private fun newPaymentId(): ByteArray = nextPaymentId.incrementAndGet().let { n -> ByteArray(32) { (n ushr (8 * (it % 4))).toByte() } }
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
private fun requestFor(offer: Offer, payer: Party, id: ByteArray): InvoiceRequest =
    InvoiceRequest.tryFromBytes(Offer.fromStr(offer.toString()).requestInvoice(payer.key, payer.nonce(), id).chain(NETWORK).buildAndSign().write())

/** An invoice answering the refund, as the refund's payer receives it. */
private fun invoiceForRefund(refund: Refund, issuer: Party): Bolt12Invoice =
    Bolt12Invoice.tryFromBytes(Refund.fromStr(refund.toString()).respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH, issuer.id).build().sign(issuer.invoiceSigner()).write())

/** The issuer's view of a request for one of its path-less offers: explicit keys, or the test fails. */
private fun verifiedByMetadata(request: InvoiceRequest, issuer: Party, what: String): VerifiedInvoiceRequest =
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
                val unsigned = verifiedByMetadata(request, issuer, "${p.name}: the request with note ${request.payerNote()}").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH).build()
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
        val explicit = verifiedByMetadata(requestFor(plainOffer, payer, explicitId), issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH)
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
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), PAYMENT_HASH)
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
        val explicit = verifiedByMetadata(requestFor(offer, payer, explicitId), issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH)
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
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), PAYMENT_HASH)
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
        val unsigned = verifiedByMetadata(requestFor(offer, payer, id), issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH).build()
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
}
