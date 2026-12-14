// Trait handles (`AnyX`), the live monitor view and `clone()`: who keeps what alive, what is
// shared, and what a use after the fact looks like. (Builders and what they borrow: BuilderTests.kt.)
package ldktest

import uniffi.ldk.*
import java.lang.ref.WeakReference
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

private fun keys(seed: Int) = KeysManager(ByteArray(32) { seed.toByte() }, 1uL, 1u, true)

class CountingFeeEstimator(val calls: AtomicLong) : FeeEstimator {
    @Volatile var self: AnyFeeEstimator? = null
    override fun getEstSatPer1000Weight(confirmationTarget: ConfirmationTarget): UInt { calls.incrementAndGet(); return 253u }
}

/** A MessageRouter which knows no paths (offers and refunds built with it are path-less). */
class NoPathsRouter : MessageRouter {
    override fun findPath(sender: PublicKey, peers: List<PublicKey>, destination: Destination): OnionMessagePath = throw UnitException.Unit()
    override fun createBlindedPaths(recipient: PublicKey, localNodeReceiveKey: ReceiveAuthKey, context: MessageContext, peers: List<MessageForwardNode>): List<BlindedMessagePath> = emptyList()
}

// Each returns something whose source no Kotlin code references any more.
private fun handleOfTemporaryKeys(seed: Int): AnyNodeSigner = keys(seed).asNodeSigner()
private fun handleOfTemporaryImplementation(calls: AtomicLong): AnyFeeEstimator = AnyFeeEstimator(CountingFeeEstimator(calls))
private fun graphWhoseLoggerOnlyNativeCodeHolds(logs: AtomicLong): Pair<Array<NetworkGraph?>, WeakReference<TestLogger>> {
    val impl = TestLogger("only-native", logs)
    return Pair(arrayOf(NetworkGraph(NETWORK, AnyLogger(impl))), WeakReference(impl))
}
private fun manyHandlesOfOneImplementation(calls: AtomicLong): WeakReference<CountingFeeEstimator> {
    val impl = CountingFeeEstimator(calls)
    val handles = (0 until 500).map { AnyFeeEstimator(impl) }
    for (h in handles) checkEq(h.getEstSatPer1000Weight(ConfirmationTarget.URGENT_ON_CHAIN_SWEEP), 253u, "fee through one of many handles")
    return WeakReference(impl)
}
private fun destroyedHandle(calls: AtomicLong): Pair<AnyFeeEstimator, WeakReference<CountingFeeEstimator>> {
    val impl = CountingFeeEstimator(calls)
    val handle = AnyFeeEstimator(impl)
    handle.destroy()
    return Pair(handle, WeakReference(impl))
}
private fun selfHandled(): WeakReference<CountingFeeEstimator> {
    val impl = CountingFeeEstimator(AtomicLong())
    impl.self = AnyFeeEstimator(impl)
    return WeakReference(impl)
}
/** Runs ten payments between two nodes while sampling every thread's stack: which traits' callback
 *  glue was seen on a stack (and in how many samples), and which Kotlin wrappers of native trait objects. */
private fun sampleCallbacksDuringPayments(cfg: NodeConfig): Pair<Map<String, Long>, Set<String>> {
    val s = Scenario(LifecycleOpts(cfg = cfg, threadedNet = true))
    val stop = AtomicBoolean(false)
    val callbacks = ConcurrentHashMap<String, AtomicLong>()
    val throughKotlinWrappers = ConcurrentHashMap.newKeySet<String>()
    val wrapper = Regex("""uniffi\.ldk\.\w+Impl""")
    val sampler = Thread {
        while (!stop.get()) {
            for (stack in Thread.getAllStackTraces().values) {
                val cb = stack.firstOrNull { it.className.startsWith("uniffi.ldk.uniffiCallbackInterface") } ?: continue
                callbacks.computeIfAbsent(cb.className.removePrefix("uniffi.ldk.uniffiCallbackInterface").substringBefore('$')) { AtomicLong() }.incrementAndGet()
                stack.firstOrNull { wrapper.matches(it.className) }?.let { throughKotlinWrappers.add(it.className + "." + it.methodName) }
            }
        }
    }.apply { isDaemon = true; start() }
    try {
        s.connect(); s.openChannel()
        for (i in 0 until 10) {
            val inbound = s.b.cm.createInboundPayment(null, 3600u, null, null)
            val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(s.b.nodeId, 42u), 4_000uL)
            s.a.cm.sendPayment(inbound.a, RecipientOnionFields.secretOnly(inbound.b, 4_000uL), ByteArray(32) { (i + 1).toByte() }, params, Retry.Attempts(0u))
            val claimable = s.expectEvent<Event.PaymentClaimable>(s.b)
            s.b.cm.claimFunds(paymentPurposePreimage(claimable.purpose)!!)
            s.expectEvent<Event.PaymentClaimed>(s.b)
            s.expectEvents(s.a, 2, "PaymentSent, PaymentPathSuccessful")
        }
    } finally { stop.set(true); sampler.join(10_000) }
    s.teardown()
    return Pair(callbacks.entries.associate { it.key to it.value.get() }.toSortedMap(), throughKotlinWrappers.toSet())
}
fun registerHandleTests() {
    val logs = AtomicLong()

    Registry.group("handles") {
        Registry.test("handles-of-native-objects-keep-them-alive") {
            Gc.Hammer().use {
                // Handles whose object nothing else references
                val handles = (0 until 100).map { handleOfTemporaryKeys(it % 5 + 1) }
                repeat(3) { Gc.collect() }
                val ids = handles.map { it.getNodeId(Recipient.NODE).hex() }
                checkEq(ids.toSet().size, 5, "distinct node ids behind 100 handles of 5 seeds")
                for (i in ids.indices) checkEq(ids[i], ids[i % 5], "node id through handle $i")
                // Many handles of one object, the object's wrapper destroyed under them
                val km = keys(9)
                val nodeId = km.asNodeSigner().getNodeId(Recipient.NODE)
                val many = (0 until 1000).map { km.asNodeSigner() }
                km.destroy()
                expectThrows<IllegalStateException>("a new handle of a destroyed object") { km.asNodeSigner() }
                for (h in many) checkEq(h.getNodeId(Recipient.NODE), nodeId, "node id through a handle of a destroyed wrapper")
                // A destroyed handle says so; the object and its other handles do not care
                val km2 = keys(10)
                val h1 = km2.asEntropySource(); val h2 = km2.asEntropySource()
                h1.destroy()
                expectThrows<IllegalStateException>("call through a destroyed handle") { h1.getSecureRandomBytes() }
                expectThrows<IllegalStateException>("a destroyed handle as an argument") { Nonce.fromEntropySource(h1) }
                checkEq(h2.getSecureRandomBytes().size, 32, "another handle of the same object")
                checkEq(km2.getNodeSecretKey().size, 32, "the object itself")
                // A handle put into a slot and dropped: the object lives on in the slot
                val router = DefaultMessageRouter(NetworkGraph(NETWORK, AnyLogger(TestLogger("g", logs))), keys(3).asEntropySource())
                repeat(2) { Gc.collect() }
                val destination = ByteArray(33) { if (it == 0) 2 else 7 }
                checkEq(router.asMessageRouter().findPath(nodeId, listOf(destination), Destination.Node(destination)).getIntermediateNodes().size, 0, "a direct path from a router in a slot")
            }
        }

        Registry.test("handles-of-kotlin-implementations") {
            // Native code is the only one holding the implementation (through the handle it was given) ...
            val (graph, logger) = graphWhoseLoggerOnlyNativeCodeHolds(logs)
            check(Gc.staysAlive(logger, 400)) { "a Kotlin Logger only native code holds was collected" }
            checkEq(graph[0]!!.readOnly().listChannels().size, 0, "the graph holding it")
            graph[0] = null
            check(Gc.awaitCleared(logger)) { "the Logger was not released with the graph" }
            // ... and the reverse: only Kotlin holds the handle, which calls the implementation through native code.
            val calls = AtomicLong()
            val handle = handleOfTemporaryImplementation(calls)
            repeat(3) { Gc.collect() }
            checkEq(handle.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE), 253u, "fee through a handle whose implementation nothing else references")
            checkEq(calls.get(), 1L, "calls of the implementation")
            // Many handles of one implementation: every one calls it, none of them leaks it.
            val impl = manyHandlesOfOneImplementation(calls)
            checkEq(calls.get(), 501L, "calls of the implementation through 500 handles")
            check(Gc.awaitCleared(impl)) { "an implementation wrapped 500 times was not released" }
            // A destroyed handle releases what it wraps even while the handle object itself is still referenced.
            val (destroyed, wrapped) = destroyedHandle(calls)
            expectThrows<IllegalStateException>("call through a destroyed handle") { destroyed.getEstSatPer1000Weight(ConfirmationTarget.NON_ANCHOR_CHANNEL_FEE) }
            check(Gc.awaitCleared(wrapped)) { "a destroyed handle still holds its implementation" }
        }

        // What wrapping adds to the ways of leaking: an implementation which keeps its own handle.
        Registry.test("kotlin-implementation-holding-its-own-handle-is-a-cycle") {
            val impl = selfHandled()
            check(Gc.staysAlive(impl, 1000)) { "an implementation <-> own handle cycle was collected (good news: update this test)" }
            impl.get()!!.self = null
            check(Gc.awaitCleared(impl)) { "the implementation was not collected after it let go of its handle" }
            val impl2 = selfHandled()
            impl2.get()!!.self!!.destroy()
            check(Gc.awaitCleared(impl2)) { "the implementation was not collected after its handle was destroyed" }
        }

        // With every slot rust-lightning can fill itself filled natively, native code calls into
        // Kotlin only for the Kotlin implementations - no longer for native objects in slots
        // (which uniffi's trait objects used to route through the JVM).
        Registry.test("native-objects-in-slots-are-not-called-through-kotlin") {
            val (callbacks, throughKotlinWrappers) = sampleCallbacksDuringPayments(NodeConfig())
            Log.v { "callbacks sampled: $callbacks" }
            check(callbacks.values.sum() > 20) { "the sampler saw hardly any callback: $callbacks" }
            // The node's Kotlin implementations, and nothing else:
            val kotlinSlots = setOf("Logger", "FeeEstimator", "BroadcasterInterface", "Persist", "SocketDescriptor", "EventHandler", "UtxoLookup", "CustomMessageHandler", "Type")
            checkEq((callbacks.keys - kotlinSlots).sorted(), emptyList<String>(), "traits called back into Kotlin although the node fills them natively")
            // (The one wrapper left: the `other` socket handed to SocketDescriptor.eq, a Kotlin object which
            // comes back through native code and is asked for its hash() that way.)
            checkEq(throughKotlinWrappers.filter { !it.startsWith("uniffi.ldk.SocketDescriptorImpl.") }.sorted(), emptyList<String>(), "native trait objects called through Kotlin wrappers")
            // The control: the same run with Kotlin key wrappers in those slots is seen calling them.
            val wrapped = sampleCallbacksDuringPayments(NodeConfig(keys = KeysMode.WRAPPED)).first
            Log.v { "callbacks sampled with Kotlin key wrappers: $wrapped" }
            check("NodeSigner" in wrapped.keys || "EntropySource" in wrapped.keys) { "the sampler does not see Kotlin key wrappers being called: $wrapped" }
        }
    }

    Registry.group("monitor") {
        Registry.test("live-monitor-view-follows-updates-and-fails-once-the-monitor-is-archived") {
            val s = Scenario(LifecycleOpts())
            s.connect(); s.openChannel()
            val (a, b) = Pair(s.a, s.b)
            val chainMonitor = a.chainMonitor!!
            val view = chainMonitor.getMonitor(s.channelId)
            val snapshot = view.asChannelMonitor()
            val id0 = view.getLatestUpdateId()
            val invoice = s.createInvoice("monitor view")
            s.sendPayment(invoice); s.claimPayment(invoice)
            // The view is the monitor as it is now; the snapshot is the monitor as it was.
            val id1 = view.getLatestUpdateId()
            check(id1 > id0) { "the view did not follow the monitor's updates ($id0 -> $id1)" }
            checkEq(snapshot.getLatestUpdateId(), id0, "a snapshot taken before the payment")
            checkEq(view.write(), a.monitorStore.bytes[monitorNameToStr(view.persistenceKey())], "the view serializes what the Persist implementation was last given")
            // Outstanding views hold no lock: a thousand of them, and the monitor is still updated.
            val views = (0 until 1000).map { chainMonitor.getMonitor(s.channelId) }
            val invoice2 = s.createInvoice("second", 2_000_000)
            a.cm.payForBolt11Invoice(invoice2, ByteArray(32) { 5 }, null, OptionalBolt11PaymentParams.default())
            val claimable = s.expectEvent<Event.PaymentClaimable>(b)
            b.cm.claimFunds(paymentPurposePreimage(claimable.purpose)!!)
            s.expectEvent<Event.PaymentClaimed>(b)
            s.expectEvents(a, 2, "PaymentSent, PaymentPathSuccessful")
            val id2 = view.getLatestUpdateId()
            check(id2 > id1 && views.all { it.getLatestUpdateId() == id2 }) { "views after a second payment" }

            // Close, confirm, and let the ChainMonitor archive the fully resolved monitor (4032 blocks later).
            a.cm.closeChannel(s.channelId, b.nodeId)
            s.net.settle()
            check(s.expectEvent<Event.ChannelClosed>(a).reason is ClosureReason.LocallyInitiatedCooperativeClosure)
            s.expectEvent<Event.ChannelClosed>(b)
            s.chain.mine(listOf(a.broadcasts.all().last()))
            repeat(30) { s.chain.mine() }
            s.syncBoth(); s.net.settle()
            a.drainEvents(); a.drainMonitorEvents()
            checkEq(view.getClaimableBalances().size, 0, "balances of the closed, confirmed channel through the view")
            var height = s.chain.height
            var archived = false
            for (pass in 0 until 4) {
                s.net.settle(); a.drainEvents(); a.drainMonitorEvents()
                chainMonitor.archiveFullyResolvedChannelMonitors()
                if (chainMonitor.listMonitors().isEmpty()) { archived = true; break }
                check(view.getLatestUpdateId() >= id2) { "the view of a monitor which is still there" }
                height += 4040
                val header = ByteWriter().u32(2).bytes(ByteArray(32) { 99 }).bytes(ByteArray(32)).u32(System.currentTimeMillis() / 1000).u32(0x207fffffL).u32(0).done()
                a.cm.asConfirm().bestBlockUpdated(header, height.toUInt())
                chainMonitor.asConfirm().bestBlockUpdated(header, height.toUInt())
            }
            check(archived) { "the monitor was not archived" }
            check(a.monitorStore.archived.isNotEmpty()) { "the Kotlin Persist was not told about the archival" }
            // The monitor is gone: its views say so, its snapshots are unaffected.
            val gone = expectThrows<InternalException>("a view of an archived monitor") { view.getLatestUpdateId() }
            check(gone.message!!.contains("is gone")) { "message: ${gone.message}" }
            expectThrows<InternalException>("another view of the archived monitor") { views[500].write() }
            expectThrows<InternalException>("a snapshot from a view of the archived monitor") { view.asChannelMonitor() }
            checkEq(snapshot.getLatestUpdateId(), id0, "the snapshot taken at the start")
            expectThrows<UnitException.Unit>("a new view of the archived monitor") { chainMonitor.getMonitor(s.channelId) }
            s.net.shutdown(a); s.net.shutdown(b)
        }
    }

    Registry.group("clone") {
        Registry.test("clone-is-an-independent-copy-and-assignment-is-not") {
            val config = UserConfig.default()
            val alias = config
            val copy = config.clone()
            config.setAcceptInboundChannels(false)
            check(!alias.getAcceptInboundChannels()) { "an alias shows what was set on the object" }
            check(copy.getAcceptInboundChannels()) { "a clone does not" }
            copy.setHtlcInterceptionFlags(3u)
            checkEq(config.getHtlcInterceptionFlags(), UserConfig.default().getHtlcInterceptionFlags(), "the original after its clone was changed")
            // A clone outlives its original, and a destroyed object cannot be cloned.
            val outpoint = OutPoint(ByteArray(32) { 4 }, 2u)
            val outpointCopy = outpoint.clone()
            outpoint.destroy()
            check(outpointCopy.getIndex() == 2.toUShort() && outpointCopy == OutPoint(ByteArray(32) { 4 }, 2u))
            expectThrows<IllegalStateException>("clone of a destroyed object") { outpoint.clone() }
            // Clones of objects with views and of builders are independent too.
            val params = RouteParameters.fromPaymentParamsAndValue(PaymentParameters.fromNodeId(ByteArray(33) { if (it == 0) 2 else 1 }, 42u), 1000uL)
            val paramsCopy = params.clone()
            paramsCopy.setFinalValueMsat(5uL)
            check(params.getFinalValueMsat() == 1000uL && paramsCopy.getFinalValueMsat() == 5uL)
            Gc.Hammer().use { repeat(200) { checkEq(OutPoint(ByteArray(32) { 6 }, it.toUShort()).clone().clone().getIndex(), it.toUShort(), "a clone of a clone of a temporary") } }
        }
    }
}
