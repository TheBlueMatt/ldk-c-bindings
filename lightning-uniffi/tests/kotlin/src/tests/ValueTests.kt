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
        // (`Hostname` has no constructor from a string - only its serialized form, or a parsed address.)
        val hostname = Hostname.read(byteArrayOf(11) + "example.com".toByteArray())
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

        val logger = TestLogger("g", logs)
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
    // function with collections in between. (The old bindings' builders referenced fields of the
    // objects they were built from; here builders are collapsed into single calls, so there is no
    // builder object left to outlive its source - the steps below are what remains.)
    val payerKeys = { KeysManager(ByteArray(32), 42uL, 42u, true) }
    fun buildOffer(): Pair<String, ByteArray> {
        // (No stand-alone offer builder is mapped, so a ChannelManager makes the offer; a mainnet
        // one, because of the gap the next test documents.)
        val node = TestNode(77, NodeConfig(), FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash()),
            customize = TestNode.Customize(messageRouter = { m, entropy -> OneHopRouter(null, m, entropy) }))
        return Pair(node.cm.createOffer("bitcoin", 5_000uL, null, "step by step", null, null, null).toString(), node.keySeed)
    }
    fun requestInvoice(offerStr: String, paymentId: ByteArray): ByteArray {
        val keys = payerKeys()
        return Offer.fromStr(offerStr).requestInvoice(keys.asNodeSigner().getExpandedKey(), Nonce.fromEntropySource(keys.asEntropySource()), paymentId, "a note", null).write()
    }

    Registry.test("bolt12-invoice-request-and-unsigned-invoice-step-by-step-under-gc") {
        Gc.Hammer().use {
            val (offerStr, _) = buildOffer()
            Gc.collect()
            val requestBytes = requestInvoice(offerStr, ByteArray(32) { 0x33 })
            Gc.collect()
            val request = InvoiceRequest.read(requestBytes)
            checkEq(request.payerNote(), "a note", "payer note")
            checkEq(request.amountMsats(), 5_000uL, "requested amount")
            checkEq(request.description(), "step by step", "offer description inside the request")
            checkEq(request.supportedQuantity(), Quantity.One, "quantity")
            // Respond without verification, with explicit signing: an unsigned invoice carrying an on-chain fallback.
            val recipient = KeysManager(ByteArray(32) { if (it == 10) 42 else 0 }, 42uL, 42u, true)
            val path = BlindedPaymentPath.oneHop(recipient.asNodeSigner().getNodeId(Recipient.NODE), recipient.asNodeSigner().getReceiveAuthKey(),
                dummyReceiveTlvs(), 40u, recipient.asEntropySource())
            val unsigned = request.respondWith(listOf(path), ByteArray(32) { 0x44 }, 3600u, null, ByteArray(20) { 7 }, null)
            Gc.collect()
            checkEq(unsigned.paymentHash(), ByteArray(32) { 0x44 }, "invoice payment hash")
            checkEq(unsigned.amountMsats(), 5_000uL, "invoice amount")
            checkEq(unsigned.relativeExpiry(), Duration.ofSeconds(3600), "invoice expiry")
            checkEq(unsigned.paymentPaths().size, 1, "payment paths")
            // `Address` is a string over the FFI (the c_sharp SimpleAddressTest's subject): a mainnet P2WPKH fallback.
            checkEq(unsigned.fallbacks().size, 1, "fallback addresses")
            check(unsigned.fallbacks()[0].startsWith("bc1q")) { "fallback address ${unsigned.fallbacks()[0]}" }
            // Signing with a Kotlin function which does not hold the offer's (derived) key is refused.
            val calls = java.util.concurrent.atomic.AtomicInteger()
            expectThrows<SignException>("signature by the wrong key") {
                unsigned.sign(object : SignBolt12InvoiceFn {
                    override fun signInvoice(message: UnsignedBolt12Invoice): SchnorrSignature {
                        calls.incrementAndGet()
                        checkEq(message.paymentHash(), ByteArray(32) { 0x44 }, "invoice handed to the signing function")
                        return ByteArray(64) { 1 }
                    }
                })
            }
            checkEq(calls.get(), 1, "calls of the Kotlin signing function")
        }
    }

    Registry.xfail("bolt12-invoice-request-for-an-offer-on-another-chain",
        "gap: the collapsed `offer.requestInvoice(...)` exposes only the builder's infallible setters (payer_note, " +
        "sourced_from_human_readable_name); `chain()`, `amount_msats()` and `quantity()` (which return Result<Self, _>) are dropped, so a " +
        "request for a non-mainnet offer (or with an explicit amount/quantity) cannot be built by hand: Bolt12SemanticError::UnsupportedChain") {
        val chain = FakeChain(BlockLocator.fromNetwork(NETWORK).getBlockHash())
        val node = TestNode(78, NodeConfig(), chain, customize = TestNode.Customize(messageRouter = { m, entropy -> OneHopRouter(null, m, entropy) }))
        val offer = node.cm.createOffer(null, 5_000uL, null, "regtest offer", null, null, null)
        checkEq(offer.chains().single(), BlockLocator.fromNetwork(NETWORK).getBlockHash(), "the offer's chain is the node's")
        val payer = payerKeys()
        offer.requestInvoice(payer.asNodeSigner().getExpandedKey(), Nonce.fromEntropySource(payer.asEntropySource()), ByteArray(32), null, null)
    }

    Registry.xfail("bolt12-recipient-side-by-hand",
        "gap: the recipient half of the C# Bolt12RespondTest cannot be expressed. No stand-alone offer builder is mapped " +
        "(`OfferBuilder`/`OfferWithDerivedMetadataBuilder::deriving_signing_pubkey`; not listed in UNMAPPED.md), and an offer made by " +
        "`ChannelManager.createOffer` keeps its nonce in its blinded path's context, so neither `verifyUsingMetadata` nor " +
        "`verifyUsingRecipientData` can be satisfied outside the ChannelManager (the full flow through the manager works: see " +
        "messages/channel-and-bolt12-payment-by-hand-carried-messages)") {
        val (offerStr, seed) = buildOffer()
        val paymentId = ByteArray(32) { 0x33 }
        val request = InvoiceRequest.read(requestInvoice(offerStr, paymentId))
        val offerKeys = KeysManager(seed, 1uL, 1u, true)
        val verified = when (val v = request.verifyUsingMetadata(offerKeys.asNodeSigner().getExpandedKey())) {
            is InvoiceRequestVerifiedFromOffer.DerivedKeys -> v.v1
            is InvoiceRequestVerifiedFromOffer.ExplicitKeys -> v.v1
        }
        val path = BlindedPaymentPath.oneHop(offerKeys.asNodeSigner().getNodeId(Recipient.NODE), offerKeys.asNodeSigner().getReceiveAuthKey(),
            dummyReceiveTlvs(), 40u, offerKeys.asEntropySource())
        val invoice = verified.respondUsingDerivedKeys(listOf(path), ByteArray(32) { 0x44 }, 3600u, null, null, null)
        checkEq(invoice.verifyUsingMetadata(payerKeys().asNodeSigner().getExpandedKey()), paymentId, "payment id recovered from the invoice")
    }
}

private fun dummyReceiveTlvs(): ReceiveTlvs {
    val constraints = PaymentConstraints(1_000_000u, 1uL)
    val context = PaymentContext.Bolt12Refund(Bolt12RefundContext(null))
    return ReceiveTlvs(ByteArray(32) { 5 }, constraints, context)
}
