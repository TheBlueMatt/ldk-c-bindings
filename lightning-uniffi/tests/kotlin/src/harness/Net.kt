// In-memory peer connections between nodes through Kotlin `SocketDescriptor`s - the equivalent of
// ldk-uniffi-tests/p2p.py. Bytes a PeerManager writes are queued and delivered to the other
// side's PeerManager either by `pump()` on the calling thread (deterministic), or, in threaded
// mode, by a delivery thread (as the old Java test did), with the test thread calling into the
// same objects concurrently.
package ldktest

import uniffi.ldk.*
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Anything which can sit on a test network: a full node, or just a PeerManager. */
interface NetPeer {
    val pm: PeerManager
    val nodeId: ByteArray
    /** Housekeeping between message deliveries; returns whether it did something that may cause more messages. */
    fun tick(): Boolean = false
    /** Whether some thread other than the test's and the net's drives this peer (a BackgroundProcessor). */
    val hasBackgroundThread: Boolean get() = false
}

class BarePeer(override val pm: PeerManager, override val nodeId: ByteArray) : NetPeer

class MemNet(private val threaded: Boolean = false) : TestNet {
    private val queue = LinkedBlockingQueue<() -> Unit>()
    private val inFlight = AtomicInteger()
    private val nextId = AtomicLong(1)
    val nodes = ArrayList<NetPeer>()
    val deliveryErrors = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
    @Volatile private var stop = false
    private val thread: Thread? = if (!threaded) null else Thread({
        while (!stop) {
            val job = try { queue.take() } catch (e: InterruptedException) { break }
            try { job() } catch (e: Throwable) { deliveryErrors.add(e) } finally { inFlight.decrementAndGet() }
        }
    }, "MemNet delivery").apply { isDaemon = true; start() }

    @Volatile private var lastActivity = System.nanoTime()
    private fun enqueue(job: () -> Unit) { lastActivity = System.nanoTime(); inFlight.incrementAndGet(); queue.add(job) }

    inner class Sock(private val ownerPm: PeerManager) : SocketDescriptor {
        val id = nextId.getAndIncrement().toULong()
        lateinit var peer: Sock
        @Volatile var closed = false
        val sent = AtomicLong()

        override fun sendData(data: ByteArray, continueRead: Boolean): ULong {
            if (closed) return 0uL
            sent.addAndGet(data.size.toLong())
            val dest = peer
            enqueue { dest.deliver(data) }
            return data.size.toULong()
        }
        override fun disconnectSocket() {
            // The PeerManager has dropped this connection; the other end sees its socket close.
            if (closed) return
            closed = true
            val dest = peer
            enqueue { if (!dest.closed) { dest.closed = true; dest.ownerPm.socketDisconnected(dest.handle()) } }
        }
        override fun eq(other: SocketDescriptor): Boolean = other.hash() == id
        override fun hash(): ULong = id
        /**
         * What the PeerManager is given: a handle wrapping this object. A fresh one each time - they
         * compare by `eq`/`hash`, so any of them names this socket - because a socket which kept
         * its own handle would be a reference cycle through native code (see GcTests).
         */
        fun handle(): AnySocketDescriptor = AnySocketDescriptor(this)

        fun deliver(data: ByteArray) {
            if (closed) return
            try {
                ownerPm.readEvent(handle(), data)
            } catch (e: PeerHandleException) {
                // The PeerManager wants the connection gone (and has forgotten the descriptor).
                closed = true
                val other = peer
                if (!other.closed) { other.closed = true; other.ownerPm.socketDisconnected(other.handle()) }
            }
        }
        /** The application noticed the connection dropped (e.g. a test simulating a network failure). */
        fun dropConnection() {
            if (closed) return
            closed = true; peer.closed = true
            ownerPm.socketDisconnected(handle())
            peer.ownerPm.socketDisconnected(peer.handle())
        }
    }

    /** Connects `a` (outbound) to `b` (inbound) and completes the handshake. */
    override fun connect(a: NetPeer, b: NetPeer) { connectSocks(a, b) }

    fun connectSocks(a: NetPeer, b: NetPeer): Pair<Sock, Sock> {
        if (a !in nodes) nodes.add(a)
        if (b !in nodes) nodes.add(b)
        val sa = Sock(a.pm)
        val sb = Sock(b.pm)
        sa.peer = sb; sb.peer = sa
        val firstAct = a.pm.newOutboundConnection(b.nodeId, sa.handle(), null)
        b.pm.newInboundConnection(sb.handle(), SocketAddress.TcpIpV4(byteArrayOf(127, 0, 0, 1), 9735u))
        enqueue { sb.deliver(firstAct) }
        settle()
        check(a.pm.peerByNodeId(b.nodeId) != null && b.pm.peerByNodeId(a.nodeId) != null) { "handshake did not complete" }
        return Pair(sa, sb)
    }

    /**
     * Runs the network until it is quiet: delivers queued bytes, lets every PeerManager process
     * its handlers' events, and does the nodes' housekeeping (HTLC forwarding, async persistence
     * completion).
     */
    override fun settle() {
        var idleRounds = 0
        var rounds = 0
        while (idleRounds < 2) {
            if (++rounds > 20_000) throw CheckFailed("network did not settle")
            var busy = false
            if (threaded) {
                if (inFlight.get() > 0) { busy = true; Thread.sleep(1) }
            } else {
                while (true) {
                    val job = queue.poll() ?: break
                    busy = true
                    try { job() } finally { inFlight.decrementAndGet() }
                }
            }
            for (n in nodes) { n.pm.processEvents(); if (n.tick()) busy = true }
            if (inFlight.get() > 0) busy = true
            // With background threads sending on their own schedule, "nothing queued right now"
            // says little: wait for the network to have been silent for a while.
            if (!busy && nodes.any { it.hasBackgroundThread } && System.nanoTime() - lastActivity < 40_000_000L) { busy = true; Thread.sleep(2) }
            idleRounds = if (busy) 0 else idleRounds + 1
        }
        deliveryErrors.poll()?.let { throw CheckFailed("delivery thread failed: $it").also { e -> e.initCause(it) } }
    }

    /**
     * Takes a node off the network: its PeerManager drops every connection (releasing the socket
     * descriptors it holds, which in turn reference the PeerManager), and the net forgets it.
     */
    override fun shutdown(node: NetPeer) {
        node.pm.disconnectAllPeers()
        settle()
        nodes.remove(node)
    }

    override fun close() {
        stop = true
        thread?.interrupt()
        thread?.join()
    }
}
