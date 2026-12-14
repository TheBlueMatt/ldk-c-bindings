// Real sockets (the scenarios the old suite ran through its NioPeerHandler helper, and the
// node-net TypeScript test), and heavy concurrent use of the same objects from many threads.
package ldktest

import uniffi.ldk.*
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private fun openFds(): Int = File("/proc/self/fd").list()?.size ?: -1

/** A PeerManager with no node behind it, as in node-net/test/test.mts. */
private fun barePeer(seed: Int, logs: AtomicLong, custom: CustomMessageHandler? = null): BarePeer {
    val km = KeysManager(ByteArray(32) { seed.toByte() }, 1uL, 2u, true)
    val ignoring = IgnoringMessageHandler()
    val handler = MessageHandler(ErroringMessageHandler().asChannelMessageHandler(), ignoring.asRoutingMessageHandler(), ignoring.asOnionMessageHandler(), custom?.let { AnyCustomMessageHandler(it) }, ignoring.asSendOnlyMessageHandler())
    return BarePeer(PeerManager(handler, 42u, ByteArray(32) { (seed + it).toByte() }, AnyLogger(TestLogger("bare$seed", logs)), km.asNodeSigner()), km.asNodeSigner().getNodeId(Recipient.NODE))
}

fun registerNetTests() {
    Registry.group("tcp") {
        val logs = AtomicLong()

        // node-net/test/test.mts
        Registry.test("bare-peer-managers-connect-and-disconnect") {
            val a = barePeer(1, logs); val b = barePeer(2, logs)
            val ha = TcpPeerHandler(a.pm); val hb = TcpPeerHandler(b.pm)
            try {
                val port = ha.bind()
                expectThrows<IOException>("binding the same port twice") { ha.bind(port) }
                hb.connect(a.nodeId, port)
                waitFor("both sides to list a peer") { a.pm.listPeers().size == 1 && b.pm.listPeers().size == 1 }
                val seenByA = a.pm.listPeers()[0]
                checkEq(seenByA.getCounterpartyNodeId(), b.nodeId, "peer listed by the listener")
                check(seenByA.getIsInboundConnection())
                val addr = seenByA.getSocketAddress() as? SocketAddress.TcpIpV4 ?: throw CheckFailed("address ${seenByA.getSocketAddress()}")
                checkEq(addr.addr, byteArrayOf(127, 0, 0, 1), "peer address")
                check(!b.pm.listPeers()[0].getIsInboundConnection())
                // Connecting again to a peer we already have is refused by LDK, and leaves the connection alone.
                hb.connect(a.nodeId, port)
                Thread.sleep(100)
                checkEq(b.pm.listPeers().size, 1, "peers after a redundant connection attempt")

                b.pm.disconnectByNodeId(a.nodeId)
                // (a learns of it from its socket closing)
                waitFor("both sides to list no peer") { a.pm.listPeers().isEmpty() && b.pm.listPeers().isEmpty() }
                waitFor("sockets to be closed") { ha.openConnections() == 0 && hb.openConnections() == 0 }
            } finally { ha.close(); hb.close() }
            check(ha.errors.isEmpty() && hb.errors.isEmpty()) { "socket thread errors: ${ha.errors + hb.errors}" }
        }

        // f90e8a7a / #37: a connection must survive timer ticks (pings are answered through the sockets).
        Registry.test("connection-survives-timer-ticks") {
            val a = barePeer(3, logs); val b = barePeer(4, logs)
            TcpNet().use { net ->
                net.connect(a, b)
                repeat(4) {
                    a.pm.timerTickOccurred(); b.pm.timerTickOccurred()
                    net.settle()
                    check(a.pm.listPeers().size == 1 && b.pm.listPeers().size == 1) { "peers after timer tick $it: ${a.pm.listPeers().size}/${b.pm.listPeers().size}" }
                }
            }
        }

        // 886f4905, f256fb83: a socket which just dies; then the node reconnects and carries on.
        Registry.test("dropped-sockets-are-noticed-and-reconnecting-works") {
            val s = Scenario(LifecycleOpts(tcp = true))
            s.connect(); s.openChannel()
            val net = s.net as TcpNet
            net.entry(s.a).handler.dropAllSockets()
            waitFor("both nodes to notice the dead connection") { s.a.pm.listPeers().isEmpty() && s.b.pm.listPeers().isEmpty() }
            checkEq(s.a.cm.listUsableChannels().size, 0, "usable channels while disconnected")
            s.connect()
            waitFor("the channel to be re-established") { s.a.cm.listUsableChannels().size == 1 && s.b.cm.listUsableChannels().size == 1 }
            val invoice = s.createInvoice("after reconnect")
            s.sendPayment(invoice); s.claimPayment(invoice)
            s.teardown()
        }

        // b5aff635, d301850c: partial writes. Tiny kernel buffers and a bulk transfer one way, with
        // some traffic the other way. (Bulk both ways at once stalls by design: each PeerManager
        // stops reading while its own outbound buffer for the peer is long.)
        Registry.test("partial-writes-and-write-buffer-space-avail") {
            val stateA = CustomMessages(); val stateB = CustomMessages()
            val a = barePeer(5, logs, TestCustomMessageHandler(stateA)); val b = barePeer(6, logs, TestCustomMessageHandler(stateB))
            TcpNet(sendBufferBytes = 2048).use { net ->
                net.connect(a, b)
                val n = 60; val back = 4
                for (i in 0 until n) stateA.toSend.add(Pair(b.nodeId, ByteArray(40_000) { (it + i).toByte() }))
                for (i in 0 until back) stateB.toSend.add(Pair(a.nodeId, ByteArray(30_000) { (it * 3 + i).toByte() }))
                try {
                    waitFor("all messages to arrive", 20_000) { a.pm.processEvents(); b.pm.processEvents(); stateB.received.size == n && stateA.received.size == back }
                } catch (e: CheckFailed) {
                    val (ha, hb) = Pair(net.entry(a).handler, net.entry(b).handler)
                    throw CheckFailed("only ${stateB.received.size}/$n and ${stateA.received.size}/$back messages arrived; a: wrote ${ha.bytesWritten.get()} read ${ha.bytesRead.get()} partial ${ha.partialWrites.get()} spaceAvail ${ha.spaceAvailCalls.get()} pauses ${ha.readPauses.get()}; " +
                        "b: wrote ${hb.bytesWritten.get()} read ${hb.bytesRead.get()} partial ${hb.partialWrites.get()} spaceAvail ${hb.spaceAvailCalls.get()} pauses ${hb.readPauses.get()}; peers ${a.pm.listPeers().size}/${b.pm.listPeers().size}; errors ${ha.errors + hb.errors}")
                }
                stateB.received.forEachIndexed { i, m -> if (!m.payload.contentEquals(ByteArray(40_000) { (it + i).toByte() })) throw CheckFailed("message $i to b is corrupt or out of order") }
                stateA.received.forEachIndexed { i, m -> if (!m.payload.contentEquals(ByteArray(30_000) { (it * 3 + i).toByte() })) throw CheckFailed("message $i to a is corrupt or out of order") }
                val ha = net.entry(a).handler
                Log.v { "partial writes: ${ha.partialWrites.get()}, write_buffer_space_avail calls: ${ha.spaceAvailCalls.get()}, read pauses: ${ha.readPauses.get()}" }
                check(ha.partialWrites.get() > 0 && ha.spaceAvailCalls.get() > 0) { "the socket buffer never filled up: the test did not test anything" }
                check(a.pm.listPeers().size == 1 && b.pm.listPeers().size == 1)
            }
        }

        // ebef1f83, eab69282, #157, PR #187: descriptors leaked on failed connects and on shutdown.
        Registry.test("failed-connects-and-shutdowns-do-not-leak-descriptors") {
            val a = barePeer(7, logs); val b = barePeer(8, logs)
            val warm = TcpPeerHandler(a.pm); val deadPort = warm.bind(); warm.close()
            System.gc(); Thread.sleep(50)
            val before = openFds()
            repeat(30) {
                val ha = TcpPeerHandler(a.pm); val hb = TcpPeerHandler(b.pm)
                val port = ha.bind()
                expectThrows<IOException>("connecting to a port nobody listens on") { hb.connect(a.nodeId, deadPort, 300) }
                hb.connect(a.nodeId, port)
                waitFor("the handshake") { a.pm.listPeers().size == 1 && b.pm.listPeers().size == 1 }
                ha.close(); hb.close()
                waitFor("the PeerManagers to forget each other") { a.pm.listPeers().isEmpty() && b.pm.listPeers().isEmpty() }
                // The same port can be bound again right away.
                val again = TcpPeerHandler(a.pm); again.bind(port); again.close()
            }
            System.gc(); Thread.sleep(50)
            val after = openFds()
            check(before < 0 || after <= before + 3) { "file descriptors grew from $before to $after over 30 connect/close cycles" }
        }

        // HumanObjectPeerTest's nio_peer_handler flag: the lifecycle over real sockets.
        val d = NodeConfig()
        Registry.test("lifecycle") { runLifecycle(LifecycleOpts(tcp = true)) }
        Registry.test("lifecycle-force-close") { runLifecycle(LifecycleOpts(tcp = true, niceClose = false)) }
        Registry.test("lifecycle-reload") { runLifecycle(LifecycleOpts(tcp = true, reload = true, payViaInvoiceApi = true)) }
        Registry.test("lifecycle-kotlin-everything-under-gc") {
            Gc.Hammer().use {
                runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.FULL_WRAPPED, foreignRouter = true, useFilter = true, asyncPersist = true, dropRefs = true),
                    tcp = true, niceClose = false, reload = true))
            }
        }
        Registry.test("lifecycle-kotlin-watch-under-gc") {
            Gc.Hammer().use { runLifecycle(LifecycleOpts(d.copy(keys = KeysMode.WRAPPED, watch = WatchMode.MANUAL, p2pGossip = false), tcp = true, reload = true, breakCrossRefs = false)) }
        }
    }

    Registry.group("threads") {
        // The same objects used from many threads at once, while payments flow and collections are forced.
        Registry.test("many-threads-reading-while-payments-flow") {
            val s = Scenario(LifecycleOpts(threadedNet = true))
            s.connect(); s.openChannel()
            val (a, b) = Pair(s.a, s.b)
            val invoiceStr = s.createInvoice("threads").toString()
            val stop = AtomicBoolean(false)
            val errors = ConcurrentLinkedQueue<Throwable>()
            val ops = AtomicLong()
            val readers = (0 until 6).map { t ->
                Thread {
                    var i = t
                    try {
                        while (!stop.get()) {
                            when (i++ % 10) {
                                0 -> for (c in a.cm.listChannels()) { checkEq(c.getChannelId(), s.channelId, "channel id"); c.getOutboundCapacityMsat(); checkEq(c.getCounterparty().getNodeId(), b.nodeId, "counterparty") }
                                1 -> checkEq(b.cm.getOurNodeId(), b.nodeId, "node id")
                                2 -> a.chainMonitor!!.getClaimableBalances(emptyList()).forEach { balanceClaimableAmountSatoshis(it) }
                                3 -> checkEq(a.p.graph.readOnly().listChannels().size, 1, "graph channels")
                                4 -> check(b.cm.createInboundPayment(null, 3600u, null, null).a.size == 32)
                                5 -> checkEq(Bolt11Invoice.fromStr(invoiceStr).recoverPayeePubKey(), b.nodeId, "payee")
                                6 -> { a.cm.computeInflightHtlcs(); a.cm.listRecentPayments() }
                                7 -> check(a.cm.write().size > 100)
                                8 -> check(a.chainMonitor!!.getMonitor(s.channelId).write().size > 100)
                                9 -> { a.p.scorer.write(); b.cm.listUsableChannels(); a.cm.getCurrentConfig().getChannelHandshakeConfig().getMinimumDepth() }
                            }
                            ops.incrementAndGet()
                        }
                    } catch (e: Throwable) { errors.add(e) }
                }.apply { start() }
            }
            try {
                Gc.Hammer().use {
                    for (i in 0 until 15) {
                        val inbound = b.cm.createInboundPayment(null, 3600u, null, null)
                        val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(b.nodeId, 42u), 20_000uL)
                        a.cm.sendPayment(inbound.a, RecipientOnionFields.secretOnly(inbound.b, 20_000uL), ByteArray(32) { (i + 1).toByte() }, params, Retry.Attempts(0u))
                        val claimable = s.expectEvent<Event.PaymentClaimable>(b)
                        b.cm.claimFunds(paymentPurposePreimage(claimable.purpose)!!)
                        s.expectEvent<Event.PaymentClaimed>(b)
                        s.expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
                        errors.peek()?.let { throw it }
                    }
                }
            } finally {
                stop.set(true)
                readers.forEach { it.join(20_000) }
            }
            errors.poll()?.let { throw it }
            check(readers.none { it.isAlive }) { "a reader thread is stuck" }
            check(ops.get() > 200) { "the readers only got ${ops.get()} operations in" }
            Log.v { "${ops.get()} concurrent read operations during 15 payments" }
            s.teardown()
        }

        Registry.test("payments-sent-from-many-threads") {
            val s = Scenario(LifecycleOpts(threadedNet = true))
            s.connect(); s.openChannel()
            val (a, b) = Pair(s.a, s.b)
            val threads = 4; val each = 5
            val errors = ConcurrentLinkedQueue<Throwable>()
            val senders = (0 until threads).map { t ->
                Thread {
                    try {
                        for (i in 0 until each) {
                            val inbound = b.cm.createInboundPayment(null, 3600u, null, null)
                            val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(b.nodeId, 42u), 3_000uL)
                            a.cm.sendPayment(inbound.a, RecipientOnionFields.secretOnly(inbound.b, 3_000uL), ByteArray(32) { if (it == 0) t.toByte() else if (it == 1) i.toByte() else 9 }, params, Retry.Attempts(0u))
                        }
                    } catch (e: Throwable) { errors.add(e) }
                }.apply { start() }
            }
            var claimed = 0; var sent = 0
            val deadline = System.currentTimeMillis() + 60_000
            while ((claimed < threads * each || sent < threads * each) && System.currentTimeMillis() < deadline) {
                s.net.settle()
                for (e in b.drainEvents()) if (e is Event.PaymentClaimable) b.cm.claimFunds(paymentPurposePreimage(e.purpose)!!) else if (e is Event.PaymentClaimed) claimed++
                for (e in a.drainEvents()) if (e is Event.PaymentSent) sent++ else if (e is Event.PaymentFailed) throw CheckFailed("payment failed: ${e.reason}")
                errors.peek()?.let { throw it }
            }
            senders.forEach { it.join(10_000) }
            errors.poll()?.let { throw it }
            checkEq(claimed, threads * each, "payments claimed")
            checkEq(sent, threads * each, "payments sent")
            s.teardown()
        }

        Registry.test("one-value-object-shared-by-many-threads") {
            val config = ChannelHandshakeConfig.default()
            val id = ChannelId.fromBytes(ByteArray(32) { 5 })
            val errors = ConcurrentLinkedQueue<Throwable>()
            val destroyedSeen = AtomicInteger()
            val workers = (0 until 8).map { t ->
                Thread {
                    try {
                        for (i in 0 until 3000) {
                            config.setMinimumDepth((t * 10_000 + i).toUInt())
                            val depth = config.getMinimumDepth().toInt()
                            check(depth % 10_000 < 3000 && depth / 10_000 < 8) { "torn or foreign value $depth" }
                            config.setOurToSelfDelay((i % 1000 + 100).toUShort())
                            // An object another thread destroys half-way: every call either works or says so.
                            try { checkEq(id.getA(), ByteArray(32) { 5 }, "shared ChannelId") } catch (e: IllegalStateException) { destroyedSeen.incrementAndGet() }
                            if (t == 0 && i == 1500) id.destroy()
                        }
                    } catch (e: Throwable) { errors.add(e) }
                }.apply { start() }
            }
            workers.forEach { it.join(30_000) }
            errors.poll()?.let { throw it }
            check(workers.none { it.isAlive }) { "a worker is stuck" }
            check(destroyedSeen.get() > 0) { "no thread saw the object as destroyed" }
            check(config.getMinimumDepth().toInt() % 10_000 < 3000)
        }
    }
}
