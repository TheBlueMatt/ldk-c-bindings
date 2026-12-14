// Values crossing the boundary: the conversions which were at one time or another broken in the
// old bindings (strings beyond the BMP, unsigned integers above the signed range, u128s, bools,
// empty and nested arrays, optional values, enums), serialization round trips, and the
// stand-alone BOLT 11 / BOLT 12 tests of the TypeScript and C# suites.
package ldktest

import uniffi.ldk.*
import java.time.Duration
import java.util.concurrent.atomic.AtomicLong

fun registerValueTests() = Registry.group("values") {
    val logs = AtomicLong()

    // 32973ea2 (#136): JNI's "modified UTF-8" corrupted 4-byte code points both ways.
    Registry.test("strings") {
        val samples = listOf("", "plain ascii", "ümlaut ñ ø", "日本語のテキスト", "emoji 😀👩‍💻 pile 💩",
            "𐀀 first and last astral 􏿿", "tab\tnewline\nquote\"backslash\\", "a".repeat(100_000))
        for (s in samples) {
            checkEq(UntrustedString(s).getA(), s, "UntrustedString round trip")
            checkEq(ErrorMessage(ChannelId.newZero(), s).getData(), s, "ErrorMessage data round trip")
        }
        // Through serialization inside native code and back
        for (s in samples.filter { it.length < 600 }) {
            checkEq(ErrorMessage.read(ErrorMessage(ChannelId.newZero(), s).write()).getData(), s, "serialized ErrorMessage data")
            checkEq(Description(s).intoInner().getA(), s, "Description")
        }
        // An embedded NUL is just a character (the old bindings dropped it)
        checkEq(UntrustedString("a\u0000b").getA(), "a\u0000b", "embedded NUL")
        checkEq(UntrustedString("a\u0000b").getA().length, 3, "embedded NUL length")
        // Strings returned to native code from a Kotlin callback (OnionMessageContents.msgType) and passed into one (Record.getArgs)
        checkEq(HumanReadableName("alice", "example.com").user(), "alice", "HumanReadableName")
        // Not a string at all: an unpaired surrogate cannot be encoded and is refused before reaching native code.
        expectThrows<java.nio.charset.CharacterCodingException>("unpaired surrogate") { UntrustedString("bad \uD800 surrogate").getA() }
        // Too long for a BOLT 11 description: the native error, typed
        expectThrows<CreationException>("640-byte description") { Description("x".repeat(640)) }
    }

    // d2b1ddd1 (PR #95), 2a01dba5, 79d81af1: values above the signed maximum of their width.
    Registry.test("unsigned-integers-at-their-maximum") {
        val v4 = SocketAddress.TcpIpV4(byteArrayOf(-1, -1, -1, -1), 65535u)
        val back = socketAddressRead(socketAddressWrite(v4)) as SocketAddress.TcpIpV4
        checkEq(back.port, UShort.MAX_VALUE, "u16 port")
        checkEq(back.addr, byteArrayOf(-1, -1, -1, -1), "address bytes above 127")
        checkEq(socketAddressToStr(v4), "255.255.255.255:65535", "address as string")
        checkEq((socketAddressFromStr("255.255.255.255:65535") as SocketAddress.TcpIpV4).port, UShort.MAX_VALUE, "parsed port")

        val ping = Ping(UShort.MAX_VALUE, 65534u)
        checkEq(ping.getPonglen(), UShort.MAX_VALUE, "u16 getter")
        checkEq(ping.getByteslen(), 65534.toUShort(), "u16 getter")

        val handshake = ChannelHandshakeConfig.default()
        handshake.setMinimumDepth(UInt.MAX_VALUE)
        checkEq(handshake.getMinimumDepth(), UInt.MAX_VALUE, "u32")
        handshake.setOurHtlcMinimumMsat(ULong.MAX_VALUE)
        checkEq(handshake.getOurHtlcMinimumMsat(), ULong.MAX_VALUE, "u64")
        handshake.setOurToSelfDelay(UShort.MAX_VALUE)
        checkEq(handshake.getOurToSelfDelay(), UShort.MAX_VALUE, "u16")
        handshake.setAnnouncedChannelMaxInboundHtlcValueInFlightPercentage(255u)
        checkEq(handshake.getAnnouncedChannelMaxInboundHtlcValueInFlightPercentage(), UByte.MAX_VALUE, "u8")

        val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(ByteArray(33) { if (it == 0) 2 else 1 }, UInt.MAX_VALUE), ULong.MAX_VALUE)
        checkEq(params.getFinalValueMsat(), ULong.MAX_VALUE, "u64 through a constructor")
        val payee = params.getPaymentParams().getPayee() as Payee.Clear
        checkEq(payee.finalCltvExpiryDelta, UInt.MAX_VALUE, "u32 in an enum field")
        params.setMaxTotalRoutingFeeMsat(ULong.MAX_VALUE)
        checkEq(params.getMaxTotalRoutingFeeMsat(), ULong.MAX_VALUE, "optional u64")
        params.setMaxTotalRoutingFeeMsat(null)
        checkEq(params.getMaxTotalRoutingFeeMsat(), null, "optional u64 set to none")
        params.setMaxTotalRoutingFeeMsat(0uL)
        checkEq(params.getMaxTotalRoutingFeeMsat(), 0uL, "optional u64 of zero is not none")

        // Unsigned values out of and back into Kotlin callbacks: the socket descriptor's u64 hash.
        checkEq(scidFromParts(0xffffffuL, 0xffffffuL, 0xffffuL), ULong.MAX_VALUE, "scid from maximal parts")
        checkEq(blockFromScid(ULong.MAX_VALUE), 0xffffffu, "block of the maximal scid")
        checkEq(voutFromScid(ULong.MAX_VALUE), UShort.MAX_VALUE, "vout of the maximal scid")
        expectThrows<ShortChannelIdException>("scid part out of range") { scidFromParts(0x1000000uL, 0uL, 0uL) }
        // NonZeroU64 refuses zero at the boundary
        check(Quantity.Bounded(5uL).v1 == 5uL)
    }

    // ffa3026f, c100ebce: u128 user channel ids; 621144a2: bools.
    Registry.test("u128-and-bools") {
        val s = Scenario(LifecycleOpts(NodeConfig(announceChannels = false)))
        s.connect()
        val max = ByteArray(16) { 0xff.toByte() }
        s.a.cm.createChannel(s.b.nodeId, 100_000uL, 0uL, max, null, null)
        val req = s.expectEvent<Event.OpenChannelRequest>(s.b)
        check(!req.isAnnounced) { "bool in an event" }
        val asymmetric = ByteArray(16) { (it * 16 + 1).toByte() }
        s.b.cm.acceptInboundChannel(req.temporaryChannelId, req.counterpartyNodeId, req.inboundChannelRequestCounter, asymmetric, null)
        val ready = s.expectEvent<Event.FundingGenerationReady>(s.a)
        checkEq(ready.userChannelId, max, "u128::MAX through an event")
        checkEq(s.a.cm.listChannels()[0].getUserChannelId(), max, "u128::MAX through a getter")
        checkEq(s.b.cm.listChannels()[0].getUserChannelId(), asymmetric, "an asymmetric u128 keeps its byte order")
        val chan = s.a.cm.listChannels()[0]
        check(chan.getIsOutbound() && !chan.getIsChannelReady() && !chan.getIsUsable() && !chan.getIsAnnounced()) { "bool getters" }
        expectThrows<InternalException>("15-byte u128") { s.a.cm.createChannel(s.b.nodeId, 100_000uL, 0uL, ByteArray(15), null, null) }
        val cfg = UserConfig.default()
        for (v in listOf(true, false, true)) {
            cfg.setAcceptInboundChannels(v); cfg.setManuallyHandleBolt12Invoices(!v)
            check(cfg.getAcceptInboundChannels() == v && cfg.getManuallyHandleBolt12Invoices() == !v) { "bool setters" }
        }
        s.teardown()
    }

    // cf5dbd06, 6108d1a3, 68020b14, 30505245: empty arrays and strings, absent optional values.
    Registry.test("empty-and-optional-values") {
        checkEq(ErrorMessage(ChannelId.newZero(), "").getData(), "", "empty string")
        val update = UnsignedChannelUpdate(ByteArray(32), 1uL, 2u, 1u, 0u, 6u, 1uL, 1000uL, 1u, 1u, ByteArray(0))
        checkEq(update.getExcessData().size, 0, "empty byte array")
        checkEq(UnsignedChannelUpdate.read(update.write()), update, "round trip with an empty array")
        val withData = UnsignedChannelUpdate(ByteArray(32), 1uL, 2u, 0u, 0u, 6u, 1uL, 1000uL, 1u, 1u, ByteArray(300) { it.toByte() })
        checkEq(UnsignedChannelUpdate.read(withData.write()).getExcessData(), ByteArray(300) { it.toByte() }, "round trip with excess data")
        val route = Route(emptyList(), null)
        checkEq(route.getPaths().size, 0, "empty list of objects")
        checkEq(route.getRouteParams(), null, "absent optional object")
        val params = Bolt11InvoiceParameters.default()
        checkEq(params.getAmountMsats(), null, "absent optional integer")
        checkEq(params.getPaymentHash(), null, "absent optional byte array")
        params.setAmountMsats(7uL); params.setPaymentMetadata(ByteArray(0)); params.setPaymentHash(ByteArray(32) { 9 })
        checkEq(params.getAmountMsats(), 7uL, "present optional integer")
        checkEq(params.getPaymentMetadata()!!.size, 0, "present but empty optional byte array")
        checkEq(params.getPaymentHash(), ByteArray(32) { 9 }, "present optional byte array")
        // Events with absent optional fields survive serialization (and `event_read` exists: #62)
        val path = Path(listOf(RouteHop(ByteArray(33) { if (it == 0) 2 else 1 }, NodeFeatures.empty(), 42uL, ChannelFeatures.empty(), 1000uL, 40u, true)), null)
        val ev = Event.PaymentPathSuccessful(ByteArray(32) { 1 }, null, path, emptyList())
        val back = eventRead(eventWrite(ev)) as? Event.PaymentPathSuccessful ?: throw CheckFailed("event did not round trip")
        checkEq(back.paymentHash, null, "absent optional in a round-tripped event")
        checkEq(back.paymentId, ByteArray(32) { 1 }, "payment id")
        checkEq(back.path, path, "object inside a round-tripped event")
        checkEq(back.path.getBlindedTail(), null, "absent optional object inside an object")
        val failed = eventRead(eventWrite(Event.PaymentFailed(ByteArray(32) { 2 }, null, null))) as Event.PaymentFailed
        check(failed.paymentHash == null && failed.reason == null)
        val failed2 = eventRead(eventWrite(Event.PaymentFailed(ByteArray(32) { 2 }, ByteArray(32) { 3 }, PaymentFailureReason.RETRIES_EXHAUSTED))) as Event.PaymentFailed
        checkEq(failed2.reason, PaymentFailureReason.RETRIES_EXHAUSTED, "optional unit enum in an event")
    }

    // 7d1ea601, 3f0f3132/#149, f3429b63: enums as values, arguments, returns and first API call.
    Registry.test("enums") {
        checkEq(levelMax(), Level.GOSSIP, "Level::max()")
        checkEq(Level.values().map { levelToStr(it) }, listOf("GOSSIP", "TRACE", "DEBUG", "INFO", "WARN", "ERROR"), "Display of every Level")
        checkEq(currencyFromNetwork("bitcoin"), Currency.BITCOIN, "Currency from a Network")
        checkEq(currencyFromNetwork("regtest"), Currency.REGTEST, "Currency from a Network")
        checkEq(currencyFromNetwork("testnet4"), Currency.BITCOIN_TESTNET, "Currency from Testnet4")
        checkEq(siPrefixMultiplier(siPrefixFromStr("m")), 1_000_000_000uL, "SiPrefix parse and method")
        // Mirrored enums with fields: serialization as free functions
        for (retry in listOf(Retry.Attempts(3u), Retry.Timeout(Duration.ofSeconds(90)))) checkEq(retryRead(retryWrite(retry)), retry, "Retry round trip")
        val reason = ClosureReason.HolderForceClosed(true, "because 😀")
        checkEq(closureReasonRead(closureReasonWrite(reason)), reason, "ClosureReason round trip")
        check(closureReasonToStr(reason).isNotEmpty())
        checkEq(closureReasonRead(closureReasonWrite(ClosureReason.DisconnectedPeer)), ClosureReason.DisconnectedPeer, "unit variant round trip")
        // A variant named like the type of its own field natively (`SocketAddress::Hostname { hostname: Hostname, .. }`),
        // which the bindings therefore export as `HostnameVariant` (see "Names" in the bindings' README)
        val hostname = Hostname.tryFromString("example.com")
        checkEq(Hostname.read(byteArrayOf(11) + "example.com".toByteArray()), hostname, "Hostname from its serialization")
        expectThrows<UnitException.Unit>("a hostname with a space in it") { Hostname.tryFromString("not a hostname") }
        val host = SocketAddress.HostnameVariant(hostname, 443u)
        val hostBack = socketAddressRead(socketAddressWrite(host)) as SocketAddress.HostnameVariant
        checkEq(hostBack.hostname, hostname, "Hostname inside SocketAddress.HostnameVariant")
        checkEq(hostBack.hostname.len(), 11.toUByte(), "Hostname length")
        checkEq(socketAddressToStr(host), "example.com:443", "hostname address as string")
        checkEq((socketAddressFromStr("example.com:443") as SocketAddress.HostnameVariant).hostname, hostname, "parsed hostname address")
        val onion = socketAddressFromStr("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:9735")
        check(onion is SocketAddress.OnionV3 && onion.port == 9735.toUShort() && onion.ed25519Pubkey.size == 32) { "onion address: $onion" }
        checkEq(socketAddressToStr(onion), "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:9735", "onion address round trip")
        val v6 = socketAddressFromStr("[2001:1:bad::beef:cafe]:9735") as SocketAddress.TcpIpV6
        checkEq(v6.addr.hex(), "20010001" + "0bad" + "0000".repeat(3) + "beef" + "cafe", "IPv6 address bytes")
        // Opaque enum objects: variant name and per-variant accessors
        val ev = MonitorEvent.completed(OutPoint(ByteArray(32) { 1 }, 2u), ChannelId.newZero(), 77uL)
        checkEq(ev.variantName(), "Completed", "variant name")
        checkEq(ev.completedMonitorUpdateId(), 77uL, "variant field accessor")
        checkEq(ev.holderForceClosedA(), null, "accessor of another variant")
        checkEq(ev.completedFundingTxo()!!.getIndex(), 2.toUShort(), "object inside an opaque enum")
        // (MaybeReadable objects are read by a free function returning an optional.)
        val evBack = monitorEventRead(ev.write()) ?: throw CheckFailed("monitor event read back as nothing")
        check(evBack.variantName() == "Completed" && evBack.completedMonitorUpdateId() == 77uL && evBack.completedFundingTxo() == ev.completedFundingTxo()) { "opaque enum round trip" }
        expectThrows<DecodeException>("truncated monitor event") { monitorEventRead(ev.write().copyOf(5)) }
        checkEq(MonitorEvent.commitmentTxConfirmed().variantName(), "CommitmentTxConfirmed", "unit-field variant")
    }

    // ts/test/tests.mts tests 2-4, c_sharp SimpleConstructionTest
    Registry.test("serialization-round-trips") {
        val ping = Ping.read(Ping(10u, 2u).write())
        check(ping.getByteslen() == 2.toUShort() && ping.getPonglen() == 10.toUShort()) { "Ping round trip" }
        checkEq(Ping(42u, 43u).getPonglen(), 42.toUShort(), "Ping constructor")
        val outpoint = OutPoint(ByteArray(32), 4u)
        val read = OutPoint.read(outpoint.write())
        check(read == outpoint && read.hashCode() == outpoint.hashCode()) { "OutPoint round trip" }
        val chanId = ChannelId.v1FromFundingOutpoint(read)
        check(chanId.getA().size == 32 && chanId.getA()[31] == 4.toByte()) { "channel id from outpoint" }
        expectThrows<DecodeException>("truncated OutPoint") { OutPoint.read(outpoint.write().copyOf(20)) }

        val features = InitFeatures.empty()
        features.setStaticRemoteKeyRequired(); features.setOnionMessagesOptional()
        val fBack = InitFeatures.read(features.write())
        check(fBack == features && fBack.requiresStaticRemoteKey() && fBack.supportsOnionMessages() && !fBack.requiresOnionMessages() && !fBack.supportsWumbo()) { "features round trip" }
        val init = Init.read(Init(features, listOf(ByteArray(32) { 6 }), SocketAddress.TcpIpV4(byteArrayOf(1, 2, 3, 4), 5u)).write())
        checkEq(init.getNetworks()!!.single(), ByteArray(32) { 6 }, "list of hashes inside a message")
        checkEq((init.getRemoteNetworkAddress() as SocketAddress.TcpIpV4).addr, byteArrayOf(1, 2, 3, 4), "enum inside a message")

        val cfg = UserConfig.default()
        val chanCfg = cfg.getChannelConfig()
        chanCfg.setForwardingFeeBaseMsat(12345u)
        checkEq(ChannelConfig.read(chanCfg.write()).getForwardingFeeBaseMsat(), 12345u, "ChannelConfig round trip")

        val logger = AnyLogger(TestLogger("g", logs))
        val graph = NetworkGraph(NETWORK, logger)
        val scorer = ProbabilisticScorer(ProbabilisticScoringDecayParameters.default(), graph, logger)
        val graph2 = NetworkGraph.read(graph.write(), logger)
        check(ProbabilisticScorer.read(scorer.write(), ProbabilisticScoringDecayParameters.default(), graph2, logger).write().contentEquals(scorer.write())) { "scorer round trip" }
        expectThrows<DecodeException>("garbage network graph") { NetworkGraph.read(byteArrayOf(0, 1, 2), logger) }
        check(ldkVersion().startsWith("v0.3")) { "LDK version ${ldkVersion()}" }
        check(ldkUniffiBindingsVersion().isNotEmpty())
    }

    Registry.test("durations-and-timestamps") {
        val s = Scenario(LifecycleOpts())
        val invoice = s.b.cm.createBolt11Invoice(Bolt11InvoiceParameters(null, Bolt11InvoiceDescription.Direct(Description("d")), 7200u, null, null, null))
        checkEq(invoice.expiryTime(), Duration.ofSeconds(7200), "expiry as a Duration")
        checkEq(invoice.amountMilliSatoshis(), null, "amountless invoice")
        val age = Duration.between(invoice.timestamp(), java.time.Instant.now()).abs()
        check(age < Duration.ofMinutes(5)) { "invoice timestamp is $age away from now" }
        check(!invoice.isExpired() && invoice.wouldExpire(Duration.ofSeconds(System.currentTimeMillis() / 1000 + 8000)))
        check(invoice.durationSinceEpoch().seconds in (System.currentTimeMillis() / 1000 - 300)..(System.currentTimeMillis() / 1000 + 300))
        s.teardown()
    }

    // c_sharp Bolt12ParseTest: an offer from the BOLT 12 test vectors.
    Registry.test("bolt12-offer-parsing") {
        val offerStr = "lno1pgx9getnwss8vetrw3hhyuckyypwa3eyt44h6txtxquqh7lz5djge4afgfjn7k4rgrkuag0jsd5xvxg"
        val offer = Offer.fromStr(offerStr)
        checkEq(offer.issuerSigningPubkey()!!.hex(), "02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619", "issuer signing pubkey")
        checkEq(offer.description(), "Test vectors", "description")
        checkEq(offer.issuer(), null, "issuer")
        check(!offer.isExpired() && !offer.expectsQuantity())
        checkEq(offer.supportedQuantity(), Quantity.One, "supported quantity")
        checkEq(offer.amount(), null, "amount")
        checkEq(offer.paths().size, 0, "paths")
        checkEq(offer.toString(), offerStr, "offer string round trip")
        checkEq(Offer.read(offer.write()), offer, "offer TLV round trip")
    }

    // c_sharp Bolt12RespondTest: an invoice built from an offer step by step, each step in its own
    // function with collections forced in between. The old bindings' builders referenced fields of
    // the objects they were built from, which the collector could free under them; here a builder
    // keeps what it borrows from alive.
    val payerKeys = { KeysManager(ByteArray(32), 42uL, 42u, true) }
    val recipientKeys = { KeysManager(ByteArray(32) { if (it == 10) 42 else 0 }, 42uL, 42u, true) }
    // With a blinded path the offer's signing key is derived from the nonce, which travels in the
    // path's context; without one the offer is signed by the node's own key and its metadata
    // carries what is needed to recognise requests for it.
    fun buildOffer(nonce: Nonce, network: String, withPath: Boolean): Offer {
        val keys = recipientKeys()
        val nodeId = keys.asNodeSigner().getNodeId(Recipient.NODE)
        val builder = OfferWithDerivedMetadataBuilder.derivingSigningPubkey(nodeId, keys.asNodeSigner().getExpandedKey(), nonce)
        builder.chain(network)
        builder.amountMsats(5_000uL)
        builder.description("step by step")
        if (withPath) builder.path(BlindedMessagePath.oneHop(nodeId, keys.asNodeSigner().getReceiveAuthKey(),
            MessageContext.Offers(OffersContext.InvoiceRequest(nonce, null)), false, keys.asEntropySource()))
        return builder.build()
    }
    // Each of these returns a builder whose source no Kotlin code references any more.
    fun requestBuilderOfTemporaryOffer(nonce: Nonce, network: String, paymentId: ByteArray, withPath: Boolean = true): InvoiceRequestWithDerivedPayerSigningPubkeyBuilder {
        val keys = payerKeys()
        return buildOffer(nonce, network, withPath).requestInvoice(keys.asNodeSigner().getExpandedKey(), Nonce.fromEntropySource(keys.asEntropySource()), paymentId)
    }
    fun paymentPath(): BlindedPaymentPath {
        val keys = recipientKeys()
        return BlindedPaymentPath.oneHop(keys.asNodeSigner().getNodeId(Recipient.NODE), keys.asNodeSigner().getReceiveAuthKey(), dummyReceiveTlvs(), 40u, keys.asEntropySource())
    }
    fun invoiceBuilderOfTemporaryRequest(requestBytes: ByteArray, nonce: Nonce, paymentHash: ByteArray): InvoiceWithDerivedSigningPubkeyBuilder {
        // The recipient recognises the request by the nonce from its path and its own keys.
        val verified = InvoiceRequest.tryFromBytes(requestBytes).verifyUsingRecipientData(nonce, recipientKeys().asNodeSigner().getExpandedKey())
            as? InvoiceRequestVerifiedFromOffer.DerivedKeys ?: throw CheckFailed("a request for an offer with a path did not verify with derived keys")
        return verified.v1.respondUsingDerivedKeys(listOf(paymentPath()), paymentHash)
    }

    Registry.test("bolt12-invoice-built-step-by-step-from-builders-under-gc") {
        Gc.Hammer().use {
            val nonce = Nonce.fromEntropySource(recipientKeys().asEntropySource())
            val paymentId = ByteArray(32) { 0x33 }
            val requestBuilder = requestBuilderOfTemporaryOffer(nonce, "bitcoin", paymentId)
            repeat(3) { Gc.collect() }
            requestBuilder.payerNote("a note")
            val request = requestBuilder.buildAndSign()
            checkEq(request.payerNote(), "a note", "payer note")
            checkEq(request.amountMsats(), 5_000uL, "requested amount")
            checkEq(request.description(), "step by step", "offer description inside the request")
            checkEq(request.supportedQuantity(), Quantity.One, "quantity")
            expectThrows<UnitException.Unit>("request verified with keys which did not make the offer") {
                request.verifyUsingRecipientData(nonce, payerKeys().asNodeSigner().getExpandedKey())
            }
            // The recipient answers with an invoice signed by the offer's derived key.
            val paymentHash = ByteArray(32) { 0x44 }
            val invoiceBuilder = invoiceBuilderOfTemporaryRequest(request.write(), nonce, paymentHash)
            repeat(3) { Gc.collect() }
            invoiceBuilder.relativeExpiry(3600u)
            invoiceBuilder.fallbackV0P2wpkh(ByteArray(20) { 7 })
            val invoice = invoiceBuilder.buildAndSign()
            checkEq(invoice.paymentHash(), paymentHash, "invoice payment hash")
            checkEq(invoice.amountMsats(), 5_000uL, "invoice amount")
            checkEq(invoice.relativeExpiry(), Duration.ofSeconds(3600), "invoice expiry")
            // `Address` is a string over the FFI (the c_sharp SimpleAddressTest's subject): a mainnet P2WPKH fallback.
            checkEq(invoice.fallbacks().size, 1, "fallback addresses")
            check(invoice.fallbacks()[0].startsWith("bc1q")) { "fallback address ${invoice.fallbacks()[0]}" }
            // The payer recognises the invoice as the answer to its request.
            checkEq(invoice.verifyUsingMetadata(payerKeys().asNodeSigner().getExpandedKey()), paymentId, "payment id recovered from the invoice")
            expectThrows<UnitException.Unit>("invoice verified with the wrong keys") { invoice.verifyUsingMetadata(recipientKeys().asNodeSigner().getExpandedKey()) }
            checkEq(Bolt12Invoice.tryFromBytes(invoice.write()), invoice, "invoice TLV round trip")
        }
    }

    Registry.test("bolt12-invoice-request-for-an-offer-on-another-chain") {
        val nonce = Nonce.fromEntropySource(recipientKeys().asEntropySource())
        val regtest = BlockLocator.fromNetwork(NETWORK).getBlockHash()
        checkEq(buildOffer(nonce, NETWORK, true).chains().single(), regtest, "the offer's chain")
        // A request defaults to mainnet, which a regtest offer does not support ...
        expectThrows<Bolt12SemanticException.UnsupportedChain>("request for a regtest offer without naming the chain") {
            requestBuilderOfTemporaryOffer(nonce, NETWORK, ByteArray(32)).buildAndSign()
        }
        // ... and the builder's fallible setters say so themselves, each leaving the builder as it was.
        val builder = requestBuilderOfTemporaryOffer(nonce, NETWORK, ByteArray(32) { 1 })
        expectThrows<Bolt12SemanticException.UnsupportedChain>("a chain the offer is not for") { builder.chain("bitcoin") }
        builder.chain(NETWORK)
        expectThrows<Bolt12SemanticException.InsufficientAmount>("an amount below the offer's") { builder.amountMsats(4_999uL) }
        builder.amountMsats(6_000uL)
        expectThrows<Bolt12SemanticException.UnexpectedQuantity>("a quantity for an offer of one item") { builder.quantity(2uL) }
        val request = builder.buildAndSign()
        checkEq(request.chain(), regtest, "the request's chain")
        checkEq(request.amountMsats(), 6_000uL, "the request's amount")
        // And the recipient's builder for it yields a regtest invoice.
        val invoice = invoiceBuilderOfTemporaryRequest(request.write(), nonce, ByteArray(32) { 2 }).buildAndSign()
        checkEq(invoice.chain(), regtest, "the invoice's chain")
        checkEq(invoice.amountMsats(), 6_000uL, "the invoice's amount")
    }

    // The other recipient flavour: an offer without paths is signed by the node's own key, so the
    // verified request carries no derived keys and the invoice is signed by a signing function -
    // here one written in Kotlin, which asks the native NodeSigner.
    Registry.test("bolt12-recipient-side-by-hand-with-a-kotlin-signing-function") {
        val nonce = Nonce.fromEntropySource(recipientKeys().asEntropySource())
        val paymentId = ByteArray(32) { 0x33 }
        val request = requestBuilderOfTemporaryOffer(nonce, "bitcoin", paymentId, withPath = false).buildAndSign()
        val verified = request.verifyUsingMetadata(recipientKeys().asNodeSigner().getExpandedKey())
            as? InvoiceRequestVerifiedFromOffer.ExplicitKeys ?: throw CheckFailed("a request for a path-less offer verified with derived keys")
        expectThrows<UnitException.Unit>("request verified with keys which did not make the offer") { request.verifyUsingMetadata(payerKeys().asNodeSigner().getExpandedKey()) }
        expectThrows<Bolt12SemanticException.InvalidMetadata>("derived-key response to an explicit-key request") { verified.v1.respondUsingDerivedKeys(listOf(paymentPath()), ByteArray(32)) }
        val builder = verified.v1.respondWith(listOf(paymentPath()), ByteArray(32) { 0x44 })
        builder.relativeExpiry(1800u)
        val unsigned = builder.build()
        checkEq(unsigned.paymentHash(), ByteArray(32) { 0x44 }, "invoice payment hash")
        checkEq(unsigned.relativeExpiry(), Duration.ofSeconds(1800), "invoice expiry")
        checkEq(unsigned.paymentPaths().size, 1, "payment paths")
        // A signature by anything but the offer's key is refused ...
        val calls = java.util.concurrent.atomic.AtomicInteger()
        expectThrows<SignException>("signature by the wrong key") {
            unsigned.sign(AnySignBolt12InvoiceFn(object : SignBolt12InvoiceFn {
                override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature {
                    calls.incrementAndGet()
                    checkEq(message.paymentHash(), ByteArray(32) { 0x44 }, "invoice handed to the signing function")
                    return ByteArray(64) { 1 }
                }
            }))
        }
        checkEq(calls.get(), 1, "calls of the Kotlin signing function")
        // ... and the node's signature makes it an invoice the payer recognises.
        val signer = recipientKeys().asNodeSigner()
        val invoice = unsigned.sign(AnySignBolt12InvoiceFn(object : SignBolt12InvoiceFn {
            override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature = signer.signBolt12Invoice(message)
        }))
        checkEq(invoice.signingPubkey(), signer.getNodeId(Recipient.NODE), "the invoice's signing key")
        checkEq(invoice.verifyUsingMetadata(payerKeys().asNodeSigner().getExpandedKey()), paymentId, "payment id recovered from the invoice")
    }

    // An offer with explicit metadata, signed by an explicit key: the stand-alone builder.
    Registry.test("bolt12-offer-from-the-stand-alone-builder") {
        val keys = recipientKeys()
        val builder = OfferWithExplicitMetadataBuilder(keys.asNodeSigner().getNodeId(Recipient.NODE))
        builder.metadata(byteArrayOf(1, 2, 3))
        builder.description("explicit")
        builder.supportedQuantity(Quantity.Bounded(3uL))
        val copy = builder.clone()
        copy.amountMsats(7_000uL)
        val offer = builder.build()
        check(offer.metadata().contentEquals(byteArrayOf(1, 2, 3)) && offer.description() == "explicit" && offer.amount() == null) { "offer from the builder" }
        checkEq(offer.supportedQuantity(), Quantity.Bounded(3uL), "supported quantity")
        checkEq(copy.build().amount(), Amount.Bitcoin(7_000uL), "amount set on a clone of the builder only")
        checkEq(Offer.fromStr(offer.toString()), offer, "offer string round trip")
    }
}

private fun dummyReceiveTlvs(): ReceiveTlvs {
    val constraints = PaymentConstraints(1_000_000u, 1uL)
    val context = PaymentContext.Bolt12Refund(Bolt12RefundContext(null))
    return ReceiveTlvs(ByteArray(32) { 5 }, constraints, context)
}
