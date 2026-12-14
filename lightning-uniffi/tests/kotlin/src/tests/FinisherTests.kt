// The BOLT 12 builders' finishers. Natively `build()`/`build_and_sign()` consume the builder;
// the stand-alone builders being `Clone`, the bindings run the finisher on a copy and leave the
// Kotlin object as it was. So a builder can be finished again, changed and finished again - and
// since every result is then derived from the builder's contents at that moment, each of them
// has to be accepted by the other side - `clone()` gives an independent builder, and what a
// builder borrows it keeps borrowing until it is freed or collected, finished or not.
// (The builders an OffersMessageFlow hands out are not `Clone` and are consumed by their
// finisher: see builders/flow-* in HandleTests.kt.)
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** One side of a BOLT 12 exchange: keys, and what is derived from them. */
private class Party(seed: Int) {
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
}

private val PAYMENT_HASH = ByteArray(32) { 0x44 }
private fun paymentId(n: Int) = ByteArray(32) { n.toByte() }

/** An invoice request for the offer, as the issuer receives it: from the offer's string, over the wire. */
private fun requestFor(offer: Offer, payer: Party, id: ByteArray, note: String? = null): InvoiceRequest {
    val builder = Offer.fromStr(offer.toString()).requestInvoice(payer.key, payer.nonce(), id)
    builder.chain(NETWORK)
    if (note != null) builder.payerNote(note)
    return InvoiceRequest.tryFromBytes(builder.buildAndSign().write())
}

/** An invoice answering the refund, as the refund's payer receives it. */
private fun invoiceForRefund(refund: Refund, issuer: Party): Bolt12Invoice =
    Bolt12Invoice.tryFromBytes(Refund.fromStr(refund.toString()).respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH, issuer.id).build().sign(issuer.invoiceSigner()).write())

private fun derivedOfferBuilder(issuer: Party, nonce: Nonce = issuer.nonce()): OfferWithDerivedMetadataBuilder {
    val builder = OfferWithDerivedMetadataBuilder.derivingSigningPubkey(issuer.id, issuer.key, nonce)
    builder.chain(NETWORK)
    return builder
}

/** The issuer's view of a request for one of its path-less offers: explicit keys, or the test fails. */
private fun verifiedByMetadata(request: InvoiceRequest, issuer: Party, what: String): VerifiedInvoiceRequest =
    (InvoiceRequest.tryFromBytes(request.write()).verifyUsingMetadata(issuer.key) as? InvoiceRequestVerifiedFromOffer.ExplicitKeys
        ?: throw CheckFailed("$what: verified with derived keys")).v1

// Builders whose ChannelManager no Kotlin code references any more. The manager's Kotlin
// FeeEstimator shows whether the manager is still there.
private class ManagerBuilders(val offer: OfferWithDerivedMetadataBuilder, val refund: RefundMaybeWithDerivedMetadataBuilder, val manager: WeakReference<CountingFeeEstimator>)
private fun buildersOfTemporaryManager(seed: Int, logs: AtomicLong): ManagerBuilders {
    val fee = CountingFeeEstimator(AtomicLong())
    val (cm, _) = bareManager(seed, AnyFeeEstimator(fee), logs)
    val noPaths = AnyMessageRouter(NoPathsRouter())   // (a node without peers has no blinded path to offer)
    val refund = cm.createRefundBuilderUsingRouter(noPaths, 5_000uL, Duration.ofSeconds(System.currentTimeMillis() / 1000 + 3600), paymentId(50), Retry.Attempts(0u), RouteParametersConfig.default())
    return ManagerBuilders(cm.createOfferBuilderUsingRouter(noPaths), refund, WeakReference(fee))
}
private fun finishTwice(b: ManagerBuilders) {
    b.offer.amountMsats(1_000uL)
    val first = b.offer.build()
    b.offer.description("again")
    check(first.description() == "" && b.offer.build().description() == "again") { "offers of a manager's builder" }
    val refund = b.refund.build()
    b.refund.payerNote("again")
    check(refund.payerNote() == null && b.refund.build().payerNote() == "again") { "refunds of a manager's builder" }
}
/** Finishes the builders of a temporary manager and drops them, unfreed. */
private fun finishedAndDropped(seed: Int, logs: AtomicLong): WeakReference<CountingFeeEstimator> {
    val b = buildersOfTemporaryManager(seed, logs)
    finishTwice(b)
    return b.manager
}
private fun cloneOfTemporaryBuilder(offer: Offer, payer: Party, id: ByteArray): InvoiceRequestWithDerivedPayerSigningPubkeyBuilder {
    val builder = offer.requestInvoice(payer.key, payer.nonce(), id)
    builder.chain(NETWORK)
    val copy = builder.clone()
    builder.free()
    return copy
}

fun registerFinisherTests() = Registry.group("builders") {
    val logs = AtomicLong()

    Registry.test("finishers-leave-the-builder-usable-and-every-result-verifies") {
        val issuer = Party(61); val payer = Party(62)

        // An offer without a path: signed by the node key, recognised by its metadata.
        var b = derivedOfferBuilder(issuer)
        b.amountMsats(3_000uL); b.description("first")
        val first = b.build()
        checkEq(b.build().toString(), first.toString(), "the same offer from the finisher called twice")
        b.amountMsats(9_000uL); b.description("second")
        val second = b.build()
        check(first.description() == "first" && second.description() == "second" && second.amount() == Amount.Bitcoin(9_000uL)) { "offers built before and after a change" }
        check(!first.metadata().contentEquals(second.metadata())) { "both offers carry the same derived metadata" }
        for (offer in listOf(first, second))
            verifiedByMetadata(requestFor(offer, payer, paymentId(33)), issuer, "request for the offer \"${offer.description()}\"")

        // An offer with a path: signed by a key derived over its contents, recognised by the path's nonce.
        val pathNonce = issuer.nonce()
        b = derivedOfferBuilder(issuer, pathNonce)
        b.amountMsats(3_000uL); b.description("with a path"); b.path(issuer.messagePath(pathNonce))
        val firstWithPath = b.build()
        b.amountMsats(9_000uL)
        val secondWithPath = b.build()
        val signingKeys = listOf(firstWithPath, secondWithPath).map { it.issuerSigningPubkey()!!.hex() }
        check(signingKeys.toSet().size == 2 && issuer.id.hex() !in signingKeys) { "signing keys of two offers with a path: $signingKeys" }
        for (offer in listOf(firstWithPath, secondWithPath))
            check(requestFor(offer, payer, paymentId(34)).verifyUsingRecipientData(pathNonce, issuer.key) is InvoiceRequestVerifiedFromOffer.DerivedKeys) { "request for the offer of ${offer.amount()}" }

        // A refund: the invoice answering either is recognised by the refund's payer.
        val refundBuilder = RefundMaybeWithDerivedMetadataBuilder.derivingSigningPubkey(payer.id, payer.key, payer.nonce(), 5_000uL, paymentId(35))
        refundBuilder.chain(NETWORK); refundBuilder.description("first")
        val firstRefund = refundBuilder.build()
        checkEq(refundBuilder.build().toString(), firstRefund.toString(), "the same refund from the finisher called twice")
        refundBuilder.description("second"); refundBuilder.payerNote("changed")
        val secondRefund = refundBuilder.build()
        check(firstRefund.payerNote() == null && secondRefund.payerNote() == "changed" && secondRefund.description() == "second") { "refunds built before and after a change" }
        check(!firstRefund.payerMetadata().contentEquals(secondRefund.payerMetadata())) { "both refunds carry the same derived metadata" }
        for (refund in listOf(firstRefund, secondRefund))
            checkEq(invoiceForRefund(refund, issuer).verifyUsingMetadata(payer.key), paymentId(35), "payment id from the invoice for the refund \"${refund.description()}\"")

        // An invoice request: the issuer accepts both, and the payer recognises the invoice for either.
        val requestBuilder = first.requestInvoice(payer.key, payer.nonce(), paymentId(37))
        requestBuilder.chain(NETWORK)
        val firstRequest = requestBuilder.buildAndSign()
        checkEq(requestBuilder.buildAndSign().write(), firstRequest.write(), "the same request from the finisher called twice")
        requestBuilder.payerNote("changed")
        val secondRequest = requestBuilder.buildAndSign()
        check(firstRequest.payerNote() == null && secondRequest.payerNote() == "changed") { "requests built before and after a change" }
        check(!firstRequest.payerSigningPubkey().contentEquals(secondRequest.payerSigningPubkey())) { "both requests are signed by the same derived key" }
        for (request in listOf(firstRequest, secondRequest)) {
            val unsigned = verifiedByMetadata(request, issuer, "the request with note ${request.payerNote()}").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH).build()
            checkEq(Bolt12Invoice.tryFromBytes(unsigned.sign(issuer.invoiceSigner()).write()).verifyUsingMetadata(payer.key), paymentId(37), "payment id from the invoice for the request with note ${request.payerNote()}")
        }

        // The two invoice builders: finished twice, changed, finished again.
        val explicit = verifiedByMetadata(firstRequest, issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH)
        val (one, two) = Pair(explicit.build(), explicit.build())
        check(one.createdAt() == two.createdAt() && one.amountMsats() == two.amountMsats() && one.paymentHash().contentEquals(two.paymentHash())) { "two unsigned invoices of one builder" }
        checkEq(two.sign(issuer.invoiceSigner()).verifyUsingMetadata(payer.key), paymentId(37), "payment id from the second invoice")
        explicit.relativeExpiry(77u)
        checkEq(explicit.build().relativeExpiry(), Duration.ofSeconds(77), "expiry set after two builds")
        val derived = (requestFor(firstWithPath, payer, paymentId(38)).verifyUsingRecipientData(pathNonce, issuer.key) as InvoiceRequestVerifiedFromOffer.DerivedKeys)
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), PAYMENT_HASH)
        val signed = derived.buildAndSign()
        checkEq(derived.buildAndSign().write(), signed.write(), "the same invoice from the finisher called twice")
        checkEq(Bolt12Invoice.tryFromBytes(signed.write()).verifyUsingMetadata(payer.key), paymentId(38), "payment id from the derived-key invoice")
        derived.relativeExpiry(78u)
        checkEq(derived.buildAndSign().relativeExpiry(), Duration.ofSeconds(78), "expiry set after two finishers")

        // A finisher which fails leaves the builder as usable as one which succeeds.
        val wrongChain = first.requestInvoice(payer.key, payer.nonce(), paymentId(39))
        expectThrows<Bolt12SemanticException.UnsupportedChain>("a request for a regtest offer on the default chain") { wrongChain.buildAndSign() }
        wrongChain.chain(NETWORK)
        verifiedByMetadata(wrongChain.buildAndSign(), issuer, "request from a builder whose finisher failed first")
    }

    Registry.test("clones-of-request-and-invoice-builders-are-independent") {
        val issuer = Party(63); val payer = Party(64)
        val offer = derivedOfferBuilder(issuer).also { it.amountMsats(2_000uL) }.build()
        val pathNonce = issuer.nonce()
        val offerWithPath = derivedOfferBuilder(issuer, pathNonce).also { it.amountMsats(2_000uL); it.path(issuer.messagePath(pathNonce)) }.build()

        // The invoice request builder
        val b = offer.requestInvoice(payer.key, payer.nonce(), paymentId(40))
        b.chain(NETWORK)
        val copy = b.clone()
        copy.payerNote("the copy"); b.payerNote("the original"); b.amountMsats(2_500uL)
        val fromCopy = copy.buildAndSign(); val fromOriginal = b.buildAndSign()
        check(fromCopy.payerNote() == "the copy" && fromCopy.amountMsats() == 2_000uL && fromOriginal.payerNote() == "the original" && fromOriginal.amountMsats() == 2_500uL) { "requests of a builder and its clone" }
        for (request in listOf(fromCopy, fromOriginal)) verifiedByMetadata(request, issuer, "the request of ${request.payerNote()}")
        // (the clone holds its own share of what the builder borrows: the offer)
        b.free()
        check(expectThrows<InternalException>("a freed builder") { b.buildAndSign() }.message!!.contains("freed"))
        checkEq(copy.buildAndSign().write(), fromCopy.write(), "the clone after its original was freed")
        Gc.Hammer().use {
            val orphan = cloneOfTemporaryBuilder(offer, payer, paymentId(41))
            repeat(3) { Gc.collect() }
            verifiedByMetadata(orphan.buildAndSign(), issuer, "the request from a clone of a freed temporary builder")
        }

        // The invoice builder which leaves the signing to a function
        val explicit = verifiedByMetadata(fromCopy, issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH)
        val explicitCopy = explicit.clone()
        explicitCopy.relativeExpiry(100u); explicit.relativeExpiry(200u); explicit.fallbackV0P2wpkh(ByteArray(20) { 7 })
        val unsignedCopy = explicitCopy.build(); val unsignedOriginal = explicit.build()
        check(unsignedCopy.relativeExpiry() == Duration.ofSeconds(100) && unsignedCopy.fallbacks().isEmpty()) { "the clone's invoice: ${unsignedCopy.relativeExpiry()}, ${unsignedCopy.fallbacks()}" }
        check(unsignedOriginal.relativeExpiry() == Duration.ofSeconds(200) && unsignedOriginal.fallbacks().size == 1) { "the original's invoice" }
        for (unsigned in listOf(unsignedCopy, unsignedOriginal))
            checkEq(unsigned.sign(issuer.invoiceSigner()).verifyUsingMetadata(payer.key), paymentId(40), "payment id from the invoice expiring in ${unsigned.relativeExpiry()}")

        // The invoice builder which signs with the offer's derived key
        val derived = (requestFor(offerWithPath, payer, paymentId(42)).verifyUsingRecipientData(pathNonce, issuer.key) as InvoiceRequestVerifiedFromOffer.DerivedKeys)
            .v1.respondUsingDerivedKeys(listOf(issuer.paymentPath()), PAYMENT_HASH)
        val derivedCopy = derived.clone()
        derivedCopy.relativeExpiry(300u); derived.relativeExpiry(400u)
        derived.free()
        val invoice = derivedCopy.buildAndSign()
        checkEq(invoice.relativeExpiry(), Duration.ofSeconds(300), "expiry of the clone's invoice")
        checkEq(Bolt12Invoice.tryFromBytes(invoice.write()).verifyUsingMetadata(payer.key), paymentId(42), "payment id from the clone's invoice")
        checkEq(invoice.signingPubkey(), offerWithPath.issuerSigningPubkey()!!, "the key the clone's invoice is signed with")
    }

    Registry.test("an-unsigned-invoice-can-be-signed-more-than-once") {
        val issuer = Party(65); val payer = Party(66)
        val offer = derivedOfferBuilder(issuer).also { it.amountMsats(2_000uL) }.build()
        val unsigned = verifiedByMetadata(requestFor(offer, payer, paymentId(43)), issuer, "request").respondWith(listOf(issuer.paymentPath()), PAYMENT_HASH).build()
        val sign = issuer.invoiceSigner()
        val invoices = listOf(unsigned.sign(sign), unsigned.sign(sign), unsigned.clone().sign(sign))
        checkEq(issuer.signCalls.get(), 3, "calls of the Kotlin signing function")
        for ((i, invoice) in invoices.withIndex()) {
            // (Signed a second time in place, an invoice used to carry two signatures and not parse.)
            val parsed = Bolt12Invoice.tryFromBytes(invoice.write())
            checkEq(invoice.write().size, invoices[0].write().size, "size of invoice $i")
            checkEq(parsed.signableHash(), invoices[0].signableHash(), "what invoice $i signs")
            checkEq(parsed.verifyUsingMetadata(payer.key), paymentId(43), "payment id from invoice $i")
        }
        // A refused signature leaves it signable, too.
        expectThrows<SignException>("a signature by nobody") {
            unsigned.sign(AnySignBolt12InvoiceFn(object : SignBolt12InvoiceFn { override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature = ByteArray(64) { 1 } }))
        }
        checkEq(Bolt12Invoice.tryFromBytes(unsigned.sign(sign).write()).verifyUsingMetadata(payer.key), paymentId(43), "payment id from the invoice signed after a refused signature")
    }

    // What a builder borrows stays borrowed by the Kotlin object, whatever its finishers did on
    // their copies - and is given back by free(), or when the builder is collected.
    Registry.test("finished-builders-keep-their-manager-until-freed-or-collected") {
        val b = buildersOfTemporaryManager(71, logs)
        check(Gc.staysAlive(b.manager, 300)) { "the ChannelManager was freed while its builders borrow from it" }
        finishTwice(b)
        check(Gc.staysAlive(b.manager, 300)) { "the ChannelManager was freed by its builders' finishers" }
        val copy = b.offer.clone()
        b.offer.free(); b.refund.free()
        check(expectThrows<InternalException>("a freed builder") { b.offer.build() }.message!!.contains("freed"))
        check(Gc.staysAlive(b.manager, 300)) { "the ChannelManager was freed although a clone of its builder is left" }
        checkEq(copy.build().description(), "again", "an offer from the clone of a freed builder")
        copy.free()
        check(Gc.awaitCleared(b.manager)) { "finished and freed builders still hold their ChannelManager" }
        // The same without free(): the collector's turn.
        check(Gc.awaitCleared(finishedAndDropped(72, logs))) { "finished and dropped builders still hold their ChannelManager" }
    }
}
