// Builder-style setters outside the BOLT 12 offer builders: `RecipientOnionFields.withCustomTlvs`,
// the payer proof builders and the splice funding builders. They follow the one rule for such
// methods - change the object, return it (as another Kotlin object for the same one), and leave
// it as it was when they fail - which these tests check from Kotlin: as statements, chained,
// through what a setter returned, after a failure, and for what a call leaves behind.
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Bytes native code has allocated and not freed (glibc's malloc: in use, and in mapped chunks), or null where that cannot be asked. */
fun nativeBytesInUse(): Long? = runCatching { Mallinfo2().also { MallocInfo.INSTANCE.mallinfo2(it) }.let { it.uordblks + it.hblkhd } }.getOrNull()

/**
 * Runs `calls` setter calls (each of which makes native code hold about `bytesEach` more, were
 * anything left behind) and checks that native memory did not grow by anything like their sum.
 * `hold` first shows that the measure sees such allocations at all: it makes and returns objects
 * holding `heldBytes` between them. Other threads allocate and free natively as well (the JIT,
 * uniffi's cleaner working off earlier garbage), so a measurement which does not add up is taken
 * again; what fails the test is memory which grows each time, or a measure which never sees `hold`.
 */
private fun checkNothingLeftBehind(what: String, heldBytes: Long, hold: () -> Any, calls: Int, bytesEach: Int, call: (Int) -> Any) {
    if (nativeBytesInUse() == null) { Log.v { "$what: native memory cannot be measured here (no glibc mallinfo2)" }; repeat(calls, { call(it) }); return }
    val wouldBe = calls.toLong() * bytesEach
    val seen = ArrayList<String>()
    for (attempt in 1..4) {
        val before = settledNativeBytes()
        var held: Any? = hold()
        val withHeld = nativeBytesInUse()!!
        java.lang.ref.Reference.reachabilityFence(held)
        held = null
        val sighted = withHeld - before > heldBytes / 2
        val returned = ArrayList<WeakReference<Any>>()
        Gc.Hammer().use { for (i in 0 until calls) { val r = call(i); if (i % 97 == 0) returned.add(WeakReference(r)) } }
        check(Gc.awaitCleared(returned)) { "$what: objects the setters returned are still referenced" }
        val after = settledNativeBytes()
        seen.add("${before shr 10} KB before, ${withHeld shr 10} KB holding $heldBytes bytes, ${after shr 10} KB after $calls calls")
        Log.v { "$what: native memory ${seen.last()} (which would be ${wouldBe shr 10} KB more if each left its $bytesEach bytes behind)" }
        if (sighted && after - before < wouldBe / 4) return
    }
    throw CheckFailed("$what: native memory grew over $calls setter calls, or could not be measured, four times running: $seen")
}
/** Native memory in use once the collector and uniffi's cleaner have nothing left to free: the same, give or take, four times in a row. */
private fun settledNativeBytes(): Long {
    var last = nativeBytesInUse()!!
    var steady = 0
    repeat(150) {
        Gc.collect(); Thread.sleep(15)
        val now = nativeBytesInUse()!!
        steady = if (kotlin.math.abs(now - last) < 256 * 1024) steady + 1 else 0
        last = now
        if (steady >= 4) return now
    }
    return last
}

private fun tlvs(vararg entries: Pair<Long, ByteArray>) = RecipientCustomTlvs(entries.map { TupleU64Bytes(it.first.toULong(), it.second) })
private fun tlvTypes(fields: RecipientOnionFields) = fields.customTlvs().map { it.a.toLong() }
private fun p2wpkh(n: Int): ByteArray = byteArrayOf(0, 20) + ByteArray(20) { n.toByte() }
/** A confirmed P2WPKH coin of `sats`, made up. */
private fun coin(sats: Long, salt: Int): ConfirmedUtxo = ConfirmedUtxo.newP2wpkh(Tx.funding(p2wpkh(salt), sats, salt).serialize(), 0u)

/** A wallet in Kotlin which always offers the same coin and change, and notes what it was asked to fund. */
private class OneCoinWallet : CoinSelectionSourceSync {
    val requests = AtomicInteger()
    /** The value of the last output of each request: the new funding output, the channel's value plus what is to be added. */
    val fundingSats = java.util.concurrent.ConcurrentLinkedQueue<Long>()
    override fun selectConfirmedUtxos(claimId: ClaimId?, mustSpend: List<Input>, mustPayTo: List<TxOut>, targetFeerateSatPer1000Weight: UInt, maxTxWeight: ULong): CoinSelection {
        requests.incrementAndGet()
        fundingSats.add(ByteReader(mustPayTo.last()).u64())
        return CoinSelection(listOf(coin(500_000, 8)), txOutBytes(300_000, p2wpkh(3)))
    }
    override fun signPsbt(psbt: Psbt): Transaction = throw UnitException.Unit()
}
/** Many setter calls on a builder which holds a Kotlin wallet, keeping nothing: the wallet shows whether the builder is freed. */
private fun syncBuilderUsedAndDropped(template: FundingTemplate, calls: Int): WeakReference<OneCoinWallet> {
    val wallet = OneCoinWallet()
    val builder = template.withoutPriorContribution(1000uL, 5000uL).withCoinSelectionSourceSync(AnyCoinSelectionSourceSync(wallet))
    for (i in 0 until calls) builder.addOutput(txOutBytes(20_000, p2wpkh(1))).removeOutputs(p2wpkh(1)).addValue(1_000uL).removeValue(1_000uL)
    checkEq(builder.addValue(40_000uL).build().outputs().size, 0, "outputs after as many removals as additions")
    return WeakReference(wallet)
}

fun registerSetterTests() = Registry.group("setters") {

    Registry.test("recipient-onion-fields-custom-tlvs-as-statement-chained-and-paid") {
        val onion = RecipientOnionFields.secretOnly(ByteArray(32) { 1 }, 1000uL)
        checkEq(onion.customTlvs().size, 0, "custom TLVs to begin with")
        // As a statement, what is returned ignored ...
        onion.withCustomTlvs(tlvs(65537L to byteArrayOf(1, 2), 65539L to byteArrayOf(3)))
        checkEq(tlvTypes(onion), listOf(65537L, 65539L), "custom TLVs after the call as a statement")
        checkEq(RecipientOnionFields.read(onion.write(), 1000uL).customTlvs().size, 2, "... and after serialization")
        // ... or used: another Kotlin object for the same fields. A call replaces the TLVs, through either.
        val returned = onion.withCustomTlvs(tlvs(65541L to byteArrayOf(9)))
        check(returned !== onion) { "the setter returned its receiver (fine: then this test can say so)" }
        check(tlvTypes(onion) == listOf(65541L) && tlvTypes(returned) == listOf(65541L)) { "custom TLVs through the object and through what its setter returned" }
        returned.withCustomTlvs(tlvs(65543L to byteArrayOf(7)))
        checkEq(tlvTypes(onion), listOf(65543L), "a change made through what the setter returned, seen through the object")
        val chained = onion.withCustomTlvs(tlvs(65545L to byteArrayOf(5))).withCustomTlvs(tlvs(65547L to byteArrayOf(6), 65549L to byteArrayOf(7)))
        check(tlvTypes(onion) == listOf(65547L, 65549L) && tlvTypes(chained) == listOf(65547L, 65549L)) { "custom TLVs after a chain" }
        checkEq(onion.getPaymentSecret(), ByteArray(32) { 1 }, "the rest of the object")
        // A copy is a second object.
        val copy = onion.clone().withCustomTlvs(tlvs())
        check(copy.customTlvs().isEmpty() && tlvTypes(onion) == listOf(65547L, 65549L)) { "the object after its clone was changed" }
        // Invalid TLVs (a type below 2^16) are refused, wherever the check is made, and leave the object as it was.
        expectThrows<UnitException.Unit>("custom TLV of a reserved type") { onion.withCustomTlvs(tlvs(4L to byteArrayOf(9))) }
        checkEq(tlvTypes(onion), listOf(65547L, 65549L), "custom TLVs after a refused call")
        // destroy() ends one Kotlin object, not the fields the others refer to.
        returned.destroy()
        expectThrows<IllegalStateException>("a destroyed object") { returned.customTlvs() }
        checkEq(tlvTypes(chained), listOf(65547L, 65549L), "the fields through another object, after one was destroyed")

        // A payment whose fields are set up in the argument, by a chain; the recipient sees the TLVs.
        val s = Scenario(LifecycleOpts())
        s.connect(); s.openChannel()
        val (a, b) = Pair(s.a, s.b)
        Gc.Hammer().use {
            for (i in 0 until 3) {
                val inbound = b.cm.createInboundPayment(null, 3600u, null, null)
                val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(b.nodeId, 42u), 5_000uL)
                a.cm.sendPayment(inbound.a, RecipientOnionFields.secretOnly(inbound.b, 5_000uL).withCustomTlvs(tlvs(65601L to byteArrayOf(0))).withCustomTlvs(tlvs(65537L to byteArrayOf(i.toByte(), 2, 3), 65539L to byteArrayOf(4))),
                    ByteArray(32) { (i + 60).toByte() }, params, Retry.Attempts(0u))
                val claimable = s.expectEvent<Event.PaymentClaimable>(b)
                val got = claimable.onionFields!!.customTlvs()
                check(got.map { it.a } == listOf(65537uL, 65539uL) && got[0].b.contentEquals(byteArrayOf(i.toByte(), 2, 3)) && got[1].b.contentEquals(byteArrayOf(4))) { "custom TLVs received: ${got.map { "${it.a}=${it.b.hex()}" }}" }
                b.cm.claimFundsWithKnownCustomTlvs(paymentPurposePreimage(claimable.purpose)!!)
                s.expectEvent<Event.PaymentClaimed>(b)
                s.expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
            }
        }
        s.teardown()

        // 3000 calls, each replacing 16KB of TLVs: nothing of them stays.
        val fields = RecipientOnionFields.spontaneousEmpty(1000uL)
        checkNothingLeftBehind("withCustomTlvs", 16_000L * 400, { (0 until 400).map { RecipientOnionFields.spontaneousEmpty(1uL).withCustomTlvs(tlvs(65537L to ByteArray(16_000))) } },
            3_000, 16_000) { i -> fields.withCustomTlvs(tlvs(65537L to ByteArray(16_000) { i.toByte() })) }
        checkEq(fields.customTlvs().single().b.size, 16_000, "the TLV after 3000 calls")
    }

    Registry.test("payer-proof-builder-setters-as-statements-and-chained") {
        // A paid invoice, by hand: the payer knows the preimage of the invoice it asked for.
        val issuer = Party(81); val payer = Party(82)
        val offer = OfferBuilderDerivedMetadata.derivingSigningPubkey(issuer.id, issuer.key, issuer.nonce()).chain(NETWORK).amountMsats(42_000uL).description("coffee").issuer("the issuer").build()
        val paymentId = newPaymentId()
        val preimage = ByteArray(32) { 9 }
        val unsigned = verifiedByMetadata(requestFor(offer, payer, paymentId), issuer, "request").respondWith(listOf(issuer.paymentPath()), sha256(preimage)).build()
        val invoice = Bolt12Invoice.tryFromBytes(unsigned.sign(issuer.invoiceSigner()).write())
        val paid = PaidBolt12Invoice.Bolt12InvoiceVariant(invoice)
        fun builder() = paidBolt12InvoiceProvePayerDerived(paid, preimage, payer.key, paymentId)
        expectThrows<PayerProofException>("a proof with the wrong preimage") { paidBolt12InvoiceProvePayer(paid, ByteArray(32) { 1 }) }

        // Statements
        val b = builder()
        val bare = b.buildAndSign()
        check(bare.invoiceAmountMsats() == null && bare.proofNote() == null && bare.offerDescription() == null && bare.offerIssuer() == null && bare.invoiceCreatedAt() == null) { "a proof which discloses nothing optional" }
        check(bare.paymentPreimage().contentEquals(preimage) && bare.paymentHash().contentEquals(sha256(preimage)) && bare.issuerSigningPubkey().contentEquals(issuer.id)) { "what every proof says" }
        b.includeInvoiceAmount()
        b.withProofNote("as statements")
        b.buildAndSign().let { check(it.invoiceAmountMsats() == 42_000uL && it.proofNote() == "as statements" && it.offerDescription() == null) { "the proof after two statements" } }
        // Chained, through what a setter returned
        val returned = b.includeOfferDescription()
        check(returned !== b) { "the setter returned its receiver (fine: then this test can say so)" }
        val chained = returned.includeOfferIssuer().withProofNote("chained")
        for ((who, proof) in listOf("the builder" to b.buildAndSign(), "what a setter returned" to returned.buildAndSign(), "the end of a chain" to chained.buildAndSign()))
            check(proof.invoiceAmountMsats() == 42_000uL && proof.offerDescription() == "coffee" && proof.offerIssuer() == "the issuer" && proof.proofNote() == "chained" && proof.invoiceCreatedAt() == null) { "the proof through $who" }
        // In one expression
        val oneLine = builder().includeInvoiceCreatedAt().includeInvoiceAmount().withProofNote("one line").buildAndSign()
        check(oneLine.invoiceCreatedAt() == invoice.createdAt() && oneLine.invoiceAmountMsats() == 42_000uL && oneLine.proofNote() == "one line" && oneLine.offerDescription() == null) { "the proof of one expression" }
        checkEq(PayerProof.fromStr(oneLine.toString()).merkleRoot(), oneLine.merkleRoot(), "proof string round trip")

        // A failing setter leaves the builder as it was; in a chain, what came before it has happened.
        expectThrows<PayerProofException>("including a TLV type which may not be disclosed") { b.includeType(0uL) }
        expectThrows<PayerProofException>("the same at the end of a chain") { b.withProofNote("before the failure").includeType(0uL).includeInvoiceCreatedAt() }
        b.buildAndSign().let { check(it.proofNote() == "before the failure" && it.invoiceCreatedAt() == null && it.offerDescription() == "coffee" && it.invoiceAmountMsats() == 42_000uL) { "the proof after refused calls: note ${it.proofNote()}" } }
        // A clone is another builder.
        val copy = b.clone().withProofNote("the copy").includeInvoiceCreatedAt()
        check(copy.buildAndSign().let { it.proofNote() == "the copy" && it.invoiceCreatedAt() != null } && b.buildAndSign().let { it.proofNote() == "before the failure" && it.invoiceCreatedAt() == null }) { "proofs of a builder and its clone" }
        // destroy() ends one Kotlin object, not the builder.
        returned.destroy()
        expectThrows<IllegalStateException>("a destroyed object of the builder") { returned.buildAndSign() }
        checkEq(b.withProofNote("still there").buildAndSign().proofNote(), "still there", "the builder after one of its objects was destroyed")

        // The builder which leaves the signing to a function has the same setters.
        val explicit = paidBolt12InvoiceProvePayer(paid, preimage)
        val plainRoot = explicit.build().asTaggedHash().merkleRoot()
        explicit.includeInvoiceAmount()
        val explicitReturned = explicit.withProofNote("explicit").includeOfferDescription()
        val root = explicit.build().asTaggedHash().merkleRoot()
        check(explicitReturned !== explicit && !root.contentEquals(plainRoot)) { "the explicit builder's proof did not change with its setters" }
        checkEq(explicitReturned.build().asTaggedHash().merkleRoot(), root, "the proof through what a setter returned")
        checkEq(paidBolt12InvoiceProvePayer(paid, preimage).includeInvoiceAmount().withProofNote("explicit").includeOfferDescription().build().asTaggedHash().merkleRoot(), root, "the same proof from one expression")
        expectThrows<PayerProofException>("including a TLV type which may not be disclosed") { explicit.includeType(0uL) }
        checkEq(explicit.build().asTaggedHash().merkleRoot(), root, "the proof after a refused call")

        // 3000 calls, each replacing a note of 16KB: nothing of them stays.
        val note = { i: Int -> "x".repeat(15_990) + i }
        val noted = builder()
        checkNothingLeftBehind("withProofNote", 16_000L * 400, { (0 until 400).map { builder().withProofNote(note(it)) } }, 3_000, 16_000) { i -> noted.withProofNote(note(i)).includeInvoiceAmount() }
        checkEq(noted.buildAndSign().proofNote(), note(2_999), "the note after 3000 calls")
    }

    // The splice funding builders, as far as they go without negotiating a splice: a builder comes from an open channel.
    Registry.test("funding-builder-setters-as-statements-and-chained") {
        val s = Scenario(LifecycleOpts())
        s.connect(); s.openChannel()
        fun template() = s.a.cm.spliceChannel(s.channelId, s.b.nodeId)
        val out1 = txOutBytes(20_000, p2wpkh(1)); val out2 = txOutBytes(30_000, p2wpkh(2))
        fun outpoints(c: FundingContribution) = c.inputs().map { it.outpoint().hex() }
        val coinOutpoint = coin(200_000, 7).outpoint().hex()

        // FundingBuilder: statements, and what a (fallible) setter returned
        val fb = template().withoutPriorContribution(1000uL, 5000uL)
        fb.addOutput(out1)
        val returned = fb.addInput(coin(200_000, 7))
        check(returned !== fb) { "the setter returned its receiver (fine: then this test can say so)" }
        for ((who, c) in listOf("the builder" to fb.build(), "what a setter returned" to returned.build()))
            check(c.outputs().map { it.hex() } == listOf(out1.hex()) && outpoints(c) == listOf(coinOutpoint)) { "the contribution through $who: ${c.outputs().size} outputs, ${c.inputs().size} inputs" }
        returned.addOutputs(listOf(out2))
        checkEq(fb.build().outputs().map { it.hex() }, listOf(out1.hex(), out2.hex()), "outputs added through what a setter returned, seen through the builder")
        fb.removeOutputs(p2wpkh(1))
        checkEq(returned.build().outputs().map { it.hex() }, listOf(out2.hex()), "outputs after a removal through the builder, seen through what a setter returned")
        // In one expression, fallible setters included
        val chained = template().withoutPriorContribution(1000uL, 5000uL).addOutput(out1).addInput(coin(200_000, 7)).addOutputs(listOf(out2)).removeOutputs(p2wpkh(2)).build()
        check(chained.outputs().map { it.hex() } == listOf(out1.hex()) && outpoints(chained) == listOf(coinOutpoint)) { "the contribution of one expression" }
        // A clone is another builder.
        val copy = fb.clone().addOutput(out1)
        check(copy.build().outputs().size == 2 && fb.build().outputs().size == 1) { "contributions of a builder and its clone" }

        // SyncFundingBuilder, which asks a wallet (here one in Kotlin) for the coins
        val wallet = OneCoinWallet()
        val sfb = template().withoutPriorContribution(1000uL, 5000uL).withCoinSelectionSourceSync(AnyCoinSelectionSourceSync(wallet))
        sfb.addValue(50_000uL)
        val syncReturned = sfb.addValue(25_000uL).addOutput(out1)
        val contribution = sfb.build()
        check(contribution.outputs().map { it.hex() } == listOf(out1.hex()) && contribution.changeOutput()?.hex() == txOutBytes(300_000, p2wpkh(3)).hex()) { "the wallet-funded contribution: ${contribution.outputs().size} outputs" }
        // (The wallet was asked to fund a new funding output of the channel's value and the 75000 sat added.)
        val channelSats = s.a.cm.listChannels().single().getChannelValueSatoshis().toLong()
        checkEq(wallet.fundingSats.toList(), listOf(channelSats + 75_000), "funding output asked of the Kotlin wallet")
        syncReturned.removeValue(5_000uL).addValue(1_000uL).build()
        sfb.build()
        checkEq(wallet.fundingSats.toList().drop(1), listOf(channelSats + 71_000, channelSats + 71_000), "funding outputs asked for after changes through what a setter returned, through that object and through the builder")

        // A failing setter leaves the builder as it was: no value can be asked of a builder with hand-picked inputs.
        val manual = template().withoutPriorContribution(1000uL, 5000uL).addInput(coin(200_000, 7)).addOutput(out1).withCoinSelectionSourceSync(AnyCoinSelectionSourceSync(wallet))
        val requests = wallet.requests.get()
        expectThrows<FundingContributionException.InvalidSpliceValue>("addValue on a builder with hand-picked inputs") { manual.addValue(10_000uL) }
        expectThrows<FundingContributionException.InvalidSpliceValue>("removeValue at the end of a chain") { manual.addOutput(out2).removeValue(10_000uL).addOutput(out1) }
        val afterFailures = manual.build()
        check(afterFailures.outputs().map { it.hex() } == listOf(out1.hex(), out2.hex()) && outpoints(afterFailures) == listOf(coinOutpoint)) { "the contribution after refused calls: ${afterFailures.outputs().size} outputs" }
        checkEq(wallet.requests.get(), requests, "coin selections for a builder with hand-picked inputs")

        // Under collection: 500 chains of four setters on a builder which is then dropped, with
        // what the setters returned. Its wallet - held by the builder natively - goes with it.
        val t = template()
        val droppedWallet = Gc.Hammer().use { syncBuilderUsedAndDropped(t, 500) }
        check(Gc.awaitCleared(droppedWallet)) { "a dropped SyncFundingBuilder, or what its setters returned, still holds its wallet" }
        // ... and 1000 calls each adding and removing an output of 32KB leave nothing of them.
        val bigScript = ByteArray(32_000) { 0x51 }
        val churned = template().withoutPriorContribution(1000uL, 5000uL)
        checkNothingLeftBehind("addOutput/removeOutputs", 32_000L * 200, { (0 until 200).map { template().withoutPriorContribution(1000uL, 5000uL).addOutput(txOutBytes(1_000, bigScript)) } },
            1_000, 32_000) { churned.addOutput(txOutBytes(1_000, bigScript)).removeOutputs(bigScript) }
        checkEq(churned.addOutput(out1).addInput(coin(200_000, 7)).build().outputs().size, 1, "outputs after 1000 additions and removals")
        s.teardown()
    }
}
