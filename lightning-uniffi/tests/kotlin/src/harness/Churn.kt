// Every use of API which is known to be about to change shape is funnelled through this file,
// so that the tests need updating in one place only. See README.md ("API churn") for the list of
// pending changes; each function names the one it isolates.
package ldktest

import uniffi.ldk.*

object Churn {
    // (1) Methods hoisted from lifetime-bound guards onto their parent object. These will move
    // onto view objects (`graph.readOnly().listChannels()`, `tx.trust().txid()`, ...).
    fun graphChannels(graph: NetworkGraph): List<ULong> = graph.listChannels()
    fun graphChannel(graph: NetworkGraph, scid: ULong): ChannelInfo? = graph.channel(scid)
    fun graphNodes(graph: NetworkGraph): List<NodeId> = graph.listNodes()
    fun graphNode(graph: NetworkGraph, id: NodeId): NodeInfo? = graph.node(id)
    fun commitmentTxid(tx: CommitmentTransaction): ByteArray = tx.txid()
    fun commitmentBuiltTransaction(tx: CommitmentTransaction): BuiltCommitmentTransaction = tx.builtTransaction()
    fun holderBroadcastableContestDelay(params: ChannelTransactionParameters): UShort = params.holderBroadcastableContestDelay()
    fun counterpartyBroadcastableContestDelay(params: ChannelTransactionParameters): UShort = params.counterpartyBroadcastableContestDelay()

    // (3) Builder-style methods which currently return a new object and will update in place.
    fun withCustomTlvs(fields: RecipientOnionFields, tlvs: RecipientCustomTlvs): RecipientOnionFields = fields.withCustomTlvs(tlvs)

    // (4) `BackgroundProcessor.start` will regain a liquidity-manager parameter.
    fun startBackgroundProcessor(
        kvStore: KvStoreSync, eventHandler: EventHandler, chainMonitor: ChainMonitor, channelManager: ChannelManager,
        onionMessenger: OnionMessenger?, gossipSync: GossipSync, peerManager: PeerManager, sweeper: OutputSweeperSync?,
        logger: Logger, scorer: ProbabilisticScorer?,
    ): BackgroundProcessor =
        BackgroundProcessor.start(kvStore, eventHandler, chainMonitor, channelManager, onionMessenger, gossipSync, peerManager, sweeper, logger, scorer)

    // (2) Provided trait methods which are currently hidden will become *required* methods of
    // foreign implementations. The foreign implementations affected all live in ForeignImpls.kt
    // (`Listen.blockConnected`, `Router.findRouteWithId`, `Persist.getAndClearCompletedUpdates`,
    // ...). Native-side calls which today have to use the non-provided twin go through here:
    fun listenBlockConnected(listen: Listen, block: Block) =
        listen.filteredBlockConnected(block.header, block.txs.mapIndexed { i, tx -> TupleU64Transaction(i.toULong(), tx) }, block.height.toUInt())
}
