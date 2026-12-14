// Peer connections over real localhost TCP sockets: the equivalent of the old bindings' Java-side
// NioPeerHandler, written against the raw PeerManager/SocketDescriptor API. One selector thread
// per PeerManager reads sockets and feeds `read_event`; `send_data` writes straight to the
// non-blocking socket and, when the kernel takes only part of the data, waits for writability
// before calling `write_buffer_space_avail`; reads are paused and resumed as LDK asks.
package ldktest

import uniffi.ldk.*
import java.io.IOException
import java.net.InetSocketAddress
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.CancelledKeyException
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong

class TcpPeerHandler(private val pm: PeerManager, private val sendBufferBytes: Int? = null) : AutoCloseable {
    private val selector: Selector = Selector.open()
    private val nextId = AtomicLong(1)
    private val listeners = ArrayList<ServerSocketChannel>()
    private val conns: MutableSet<Conn> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    @Volatile private var shutdown = false
    val bytesRead = AtomicLong()
    val bytesWritten = AtomicLong()
    val partialWrites = AtomicLong()
    val spaceAvailCalls = AtomicLong()
    val readPauses = AtomicLong()
    val errors = ConcurrentLinkedQueue<Throwable>()

    inner class Conn(val chan: SocketChannel) : SocketDescriptor {
        val id = nextId.getAndIncrement().toULong()
        @Volatile var key: SelectionKey? = null
        private fun setInterest(f: (Int) -> Int) {
            val k = key ?: return
            try { synchronized(this) { k.interestOps(f(k.interestOps())) }; selector.wakeup() } catch (e: CancelledKeyException) {}
        }
        override fun sendData(data: ByteArray, continueRead: Boolean): ULong {
            return try {
                val written = chan.write(ByteBuffer.wrap(data))
                bytesWritten.addAndGet(written.toLong())
                // Whether to keep reading is LDK's call (it pauses reads when its own outbound buffer
                // for the peer grows too long). A short write means the kernel's buffer is full: ask
                // to be told when there is room again. (The old NioPeerHandler also stopped reading
                // then, which can deadlock two peers that are both sending in bulk.)
                val partial = written != data.size
                if (partial) partialWrites.incrementAndGet()
                if (!continueRead) readPauses.incrementAndGet()
                setInterest {
                    var ops = if (continueRead) it or SelectionKey.OP_READ else it and SelectionKey.OP_READ.inv()
                    ops = if (partial) ops or SelectionKey.OP_WRITE else ops and SelectionKey.OP_WRITE.inv()
                    ops
                }
                written.toULong()
            } catch (e: IOException) {
                0uL  // most likely disconnected: the selector thread will notice
            }
        }
        override fun disconnectSocket() {
            // LDK is done with this connection; it must not be told `socket_disconnected` afterwards.
            conns.remove(this)
            try { key?.cancel(); chan.close() } catch (e: IOException) {}
            selector.wakeup()
        }
        override fun eq(other: SocketDescriptor): Boolean = other.hash() == id
        override fun hash(): ULong = id
        /** A handle naming this socket to the PeerManager (see MemNet.Sock.handle). */
        fun handle(): AnySocketDescriptor = AnySocketDescriptor(this)
        fun closeFromOurSide(tellLdk: Boolean) {
            if (!conns.remove(this)) return
            try { key?.cancel(); chan.close() } catch (e: IOException) {}
            if (tellLdk) pm.socketDisconnected(handle())
        }
    }

    private val thread = Thread({ run() }, "TcpPeerHandler").apply { isDaemon = true; start() }

    private fun setup(chan: SocketChannel): Conn {
        chan.configureBlocking(false)
        chan.setOption(StandardSocketOptions.TCP_NODELAY, true)
        if (sendBufferBytes != null) chan.setOption(StandardSocketOptions.SO_SNDBUF, sendBufferBytes)
        return Conn(chan).also { conns.add(it) }
    }

    private fun run() {
        val buf = ByteBuffer.allocate(16 * 1024)
        while (!shutdown) {
            try {
                selector.select(50)
                if (shutdown) break
                val keys = ArrayList(selector.selectedKeys())
                selector.selectedKeys().clear()
                for (key in keys) {
                    try {
                        if (!key.isValid) continue
                        if (key.isAcceptable) {
                            val chan = (key.channel() as ServerSocketChannel).accept() ?: continue
                            val conn = setup(chan)
                            conn.key = chan.register(selector, SelectionKey.OP_READ, conn)
                            val remote = chan.remoteAddress as InetSocketAddress
                            try {
                                pm.newInboundConnection(conn.handle(), SocketAddress.TcpIpV4(remote.address.address, remote.port.toUShort()))
                            } catch (e: PeerHandleException) { conn.closeFromOurSide(false) }
                            continue
                        }
                        val conn = key.attachment() as Conn
                        if (key.isValid && key.isWritable) {
                            spaceAvailCalls.incrementAndGet()
                            // (Room again: LDK resumes writing, and says in `send_data` whether to resume reading.)
                            synchronized(conn) { key.interestOps(key.interestOps() and SelectionKey.OP_WRITE.inv()) }
                            try { pm.writeBufferSpaceAvail(conn.handle()) } catch (e: PeerHandleException) { conn.closeFromOurSide(false); continue }
                        }
                        if (key.isValid && key.isReadable) {
                            buf.clear()
                            val n = try { conn.chan.read(buf) } catch (e: IOException) { -1 }
                            if (n < 0) {
                                conn.closeFromOurSide(true)
                            } else if (n > 0) {
                                bytesRead.addAndGet(n.toLong())
                                buf.flip()
                                val data = ByteArray(n); buf.get(data)
                                try { pm.readEvent(conn.handle(), data) } catch (e: PeerHandleException) { conn.closeFromOurSide(false) }
                            }
                        }
                    } catch (e: CancelledKeyException) {
                        // closed under us by disconnectSocket()
                    }
                }
                pm.processEvents()
            } catch (e: Throwable) {
                if (!shutdown) errors.add(e)
            }
        }
    }

    /** Listens on 127.0.0.1 (an ephemeral port by default); returns the port. */
    fun bind(port: Int = 0): Int {
        val server = ServerSocketChannel.open()
        try {
            server.bind(InetSocketAddress("127.0.0.1", port))
            server.configureBlocking(false)
            server.register(selector, SelectionKey.OP_ACCEPT)
        } catch (e: IOException) { server.close(); throw e }
        selector.wakeup()
        synchronized(listeners) { listeners.add(server) }
        return (server.localAddress as InetSocketAddress).port
    }

    fun connect(theirNodeId: ByteArray, port: Int, timeoutMs: Int = 2000) {
        val chan = SocketChannel.open()
        try {
            chan.socket().connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
        } catch (e: IOException) { chan.close(); throw e }
        val conn = setup(chan)
        val firstAct = try {
            pm.newOutboundConnection(theirNodeId, conn.handle(), SocketAddress.TcpIpV4(byteArrayOf(127, 0, 0, 1), port.toUShort()))
        } catch (e: PeerHandleException) { conn.closeFromOurSide(false); throw IOException("LDK refused the outbound connection") }
        if (chan.write(ByteBuffer.wrap(firstAct)) != firstAct.size) { conn.closeFromOurSide(true); throw IOException("could not write the first handshake message") }
        conn.key = chan.register(selector, SelectionKey.OP_READ, conn)
        selector.wakeup()
    }

    fun wake() { selector.wakeup() }
    fun openConnections(): Int = conns.size
    /** Closes every socket without a word to LDK first, as a network failure would. */
    fun dropAllSockets() { for (c in ArrayList(conns)) c.closeFromOurSide(true) }

    override fun close() {
        if (shutdown) return
        pm.disconnectAllPeers()
        shutdown = true
        selector.wakeup()
        thread.join(10_000)
        for (c in ArrayList(conns)) c.closeFromOurSide(false)
        synchronized(listeners) { listeners.forEach { it.close() }; listeners.clear() }
        selector.close()
    }
}

/** What a Scenario needs of a network, in memory or over TCP. */
interface TestNet : AutoCloseable {
    fun connect(a: NetPeer, b: NetPeer)
    fun settle()
    fun shutdown(node: NetPeer)
}

class TcpNet(private val sendBufferBytes: Int? = null) : TestNet {
    class Entry(val peer: NetPeer, val handler: TcpPeerHandler, val port: Int)
    val entries = ArrayList<Entry>()

    fun entry(peer: NetPeer): Entry = entries.firstOrNull { it.peer === peer } ?: run {
        val handler = TcpPeerHandler(peer.pm, sendBufferBytes)
        Entry(peer, handler, handler.bind()).also { entries.add(it) }
    }

    override fun connect(a: NetPeer, b: NetPeer) {
        val (ea, eb) = Pair(entry(a), entry(b))
        ea.handler.connect(b.nodeId, eb.port)
        waitFor("the TCP handshake") { a.pm.peerByNodeId(b.nodeId) != null && b.pm.peerByNodeId(a.nodeId) != null }
        settle()
    }

    private fun traffic(): Long = entries.sumOf { it.handler.bytesRead.get() + it.handler.bytesWritten.get() }

    /** Waits for the network to go quiet: no bytes moved and no housekeeping done for a little while. */
    override fun settle() {
        var last = traffic()
        var quietSince = System.nanoTime()
        val deadline = System.currentTimeMillis() + 30_000
        while (true) {
            var busy = false
            for (e in entries) { e.peer.pm.processEvents(); if (e.peer.tick()) busy = true; e.handler.wake() }
            val now = traffic()
            if (now != last || busy) { last = now; quietSince = System.nanoTime() }
            if (System.nanoTime() - quietSince > 60_000_000L) break
            if (System.currentTimeMillis() > deadline) throw CheckFailed("TCP network did not settle")
            Thread.sleep(2)
        }
        for (e in entries) e.handler.errors.poll()?.let { throw CheckFailed("socket thread of a node failed: $it").also { c -> c.initCause(it) } }
    }

    override fun shutdown(node: NetPeer) {
        val e = entries.firstOrNull { it.peer === node } ?: return
        e.handler.close()
        entries.remove(e)
        // The other side learns of it from its socket closing.
        waitFor("peers to notice the disconnect") { entries.all { it.peer.pm.peerByNodeId(node.nodeId) == null } }
    }

    override fun close() { for (e in ArrayList(entries)) e.handler.close(); entries.clear() }
}
