// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Structs and traits which allow other parts of rust-lightning to interact with the blockchain.
pub mod chaininterface;
pub mod chainmonitor;
pub mod channelmonitor;
pub mod transaction;

/// Identifies a position in the chain by its block hash and height, along with recent ancestor
/// hashes used to locate the fork point of a reorg.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct BlockLocator {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::BlockLocator>,
}
impl core::fmt::Debug for BlockLocator {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for BlockLocator {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for BlockLocator {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl BlockLocator {
	/// Serialize the BlockLocator object into a byte array which can be read by BlockLocator::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlockLocator from a byte array, created by BlockLocator::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::chain::BlockLocator as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The block's hash.
	pub fn get_block_hash(&self) -> bitcoin::hash_types::BlockHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).block_hash;
		Clone::clone(inner_val)
	}
	/// The block's hash.
	pub fn set_block_hash(&self, val: bitcoin::hash_types::BlockHash) {
		self.inner.write().unwrap().block_hash = val;
	}
	/// The block's height.
	pub fn get_height(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).height;
		*inner_val
	}
	/// The block's height.
	pub fn set_height(&self, val: u32) {
		self.inner.write().unwrap().height = val;
	}
	/// Ancestor block hashes immediately before [`Self::block_hash`], in reverse chronological
	/// order.
	///
	/// These ensure we can find the fork point of a reorg if our block source no longer has the
	/// previous tip after a restart.
	pub fn get_previous_blocks(&self) -> Vec<Option<bitcoin::hash_types::BlockHash>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).previous_blocks;
		inner_val.iter().map(|inner_val| inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))).collect()
	}
	/// Creates a copy of this BlockLocator: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs a `BlockLocator` that represents the genesis block at height 0 of the given
	/// network.
	#[uniffi::constructor]
	pub fn from_network(network: bitcoin::network::Network) -> Self {
		let mut ret = <lightning::chain::BlockLocator>::from_network(network);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Advances to a new block at height [`Self::height`] + 1.
	pub fn advance(&self, new_hash: bitcoin::hash_types::BlockHash) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.advance(new_hash);
		ret
	}
	/// Updates this locator for a new chain tip, either delegating to [`Self::advance`] if the new
	/// block is simply one higher than the current tip and wiping [`Self::previous_blocks`] if a
	/// few blocks have been skipped.
	pub fn update_for_new_tip(&self, new_tip_hash: bitcoin::hash_types::BlockHash, new_tip_height: u32) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.update_for_new_tip(new_tip_hash, new_tip_height);
		ret
	}
	/// Returns the block hash at the given height, if available in our history.
	pub fn get_hash_at_height(&self, height: u32) -> Option<bitcoin::hash_types::BlockHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_hash_at_height(height);
		ret.map(|inner_ret| inner_ret)
	}
	/// Finds the most recent common ancestor between two [`BlockLocator`]s by searching their
	/// ancestor hash histories.
	///
	/// Returns the common block hash and height, or None if no common block is found in the
	/// available histories.
	pub fn find_common_ancestor(&self, other: std::sync::Arc<crate::lightning::chain::BlockLocator>) -> Option<crate::tuples::TupleBlockHashU32> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.find_common_ancestor(&*other.inner.read().unwrap());
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleBlockHashU32 { a: orig_a, b: orig_b, } })
	}
}

/// The `Listen` trait is used to notify when blocks have been connected or disconnected from the
/// chain.
///
/// Useful when needing to replay chain data upon startup or as new chain events occur. Clients
/// sourcing chain data using a block-oriented API should prefer this interface over [`Confirm`].
/// Such clients fetch the entire header chain whereas clients using [`Confirm`] only fetch headers
/// when needed.
///
/// By using [`Listen::filtered_block_connected`] this interface supports clients fetching the
/// entire header chain and only blocks with matching transaction data using BIP 157 filters or
/// other similar filtering.
///
/// # Requirements
///
/// Each block must be connected in chain order with one call to either
/// [`Listen::block_connected`] or [`Listen::filtered_block_connected`]. If a call to the
/// [`Filter`] interface was made during block processing and further transaction(s) from the same
/// block now match the filter, a second call to [`Listen::filtered_block_connected`] should be
/// made immediately for the same block (prior to any other calls to the [`Listen`] interface).
///
/// In case of a reorg, you must call [`Listen::blocks_disconnected`] once with information on the
/// \"fork point\" block, i.e. the highest block that is in both forks. You may call
/// [`Listen::blocks_disconnected`] multiple times as you walk the chain backwards, but each must
/// include a fork point block that is before the last.
///
/// # Object Birthday
///
/// Note that most implementations take a [`BlockLocator`] on construction identifying the best
/// block at that time, and blocks only need to be applied starting from that point.
#[uniffi::export(with_foreign)]
pub trait Listen: Send + Sync {
	/// Notifies the listener that a block was added at the given height, with the transaction data
	/// possibly filtered.
	fn filtered_block_connected(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32);
	/// Notifies the listener that a block was added at the given height.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `listen_block_connected_default` with itself and its arguments.)
	fn block_connected(&self, block: bitcoin::block::Block, height: u32);
	/// Notifies the listener that one or more blocks were removed in anticipation of a reorg.
	///
	/// The provided [`BlockLocator`] identifies the new best block after disconnecting blocks in
	/// the reorg but before connecting new ones (i.e. the \"fork point\" block). For backwards
	/// compatibility, you may instead walk the chain backwards, calling `blocks_disconnected` for
	/// each block that is disconnected in a reorg.
	fn blocks_disconnected(&self, fork_point_block: std::sync::Arc<crate::lightning::chain::BlockLocator>);
}

/// A holder for a (possibly foreign-language) implementation of Listen,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ListenAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Listen>,
}
/// Transparent view through which [`ListenAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct ListenAdapterRef(ListenAdapter);
impl core::ops::Deref for ListenAdapter {
	type Target = ListenAdapterRef;
	fn deref(&self) -> &ListenAdapterRef {
		// SAFETY: ListenAdapterRef is a repr(transparent) wrapper around ListenAdapter
		unsafe { &*(self as *const ListenAdapter as *const ListenAdapterRef) }
	}
}
impl Clone for ListenAdapterRef {
	fn clone(&self) -> Self { ListenAdapterRef(self.0.clone()) }
}
impl lightning::chain::Listen for ListenAdapterRef {
	fn filtered_block_connected(&self, header: &bitcoin::block::Header, txdata: &[(usize, &bitcoin::transaction::Transaction)], height: u32) {
		let mut ret = self.0.inner.filtered_block_connected(Clone::clone(header), txdata.iter().map(|inner_val| crate::tuples::TupleU64Transaction { a: (*(&(inner_val).0)) as u64, b: Clone::clone((*(&(inner_val).1))), }).collect(), height);
		ret
	}
	fn block_connected(&self, block: &bitcoin::block::Block, height: u32) {
		let mut ret = self.0.inner.block_connected(Clone::clone(block), height);
		ret
	}
	fn blocks_disconnected(&self, fork_point_block: lightning::chain::BlockLocator) {
		let mut ret = self.0.inner.blocks_disconnected(std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(fork_point_block) }));
		ret
	}
}
impl lightning::chain::Listen for ListenAdapter {
	fn filtered_block_connected(&self, header: &bitcoin::block::Header, txdata: &[(usize, &bitcoin::transaction::Transaction)], height: u32) {
		let mut ret = self.inner.filtered_block_connected(Clone::clone(header), txdata.iter().map(|inner_val| crate::tuples::TupleU64Transaction { a: (*(&(inner_val).0)) as u64, b: Clone::clone((*(&(inner_val).1))), }).collect(), height);
		ret
	}
	fn block_connected(&self, block: &bitcoin::block::Block, height: u32) {
		let mut ret = self.inner.block_connected(Clone::clone(block), height);
		ret
	}
	fn blocks_disconnected(&self, fork_point_block: lightning::chain::BlockLocator) {
		let mut ret = self.inner.blocks_disconnected(std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(fork_point_block) }));
		ret
	}
}

/// rust-lightning's default implementation of `Listen::block_connected`, for implementations of Listen which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `block_connected` is not called).
///
/// Notifies the listener that a block was added at the given height.
#[uniffi::export]
pub fn listen_block_connected_default(this: std::sync::Arc<dyn Listen>, block: bitcoin::block::Block, height: u32) {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `block_connected` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(ListenAdapter);
	impl lightning::chain::Listen for DefaultOnly {
		fn filtered_block_connected(&self, header: &bitcoin::block::Header, txdata: &[(usize, &bitcoin::transaction::Transaction)], height: u32) {
			<ListenAdapter as lightning::chain::Listen>::filtered_block_connected(&self.0, header, txdata, height)
		}
		fn blocks_disconnected(&self, fork_point_block: lightning::chain::BlockLocator) {
			<ListenAdapter as lightning::chain::Listen>::blocks_disconnected(&self.0, fork_point_block)
		}
	}
	let mut default_only = DefaultOnly(ListenAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::chain::Listen>::block_connected(&default_only, &block, height);
	ret
}

/// The `Confirm` trait is used to notify LDK when relevant transactions have been confirmed on
/// chain or unconfirmed during a chain reorganization.
///
/// Clients sourcing chain data using a transaction-oriented API should prefer this interface over
/// [`Listen`]. For instance, an Electrum-based transaction sync implementation may implement
/// [`Filter`] to subscribe to relevant transactions and unspent outputs it should monitor for
/// on-chain activity. Then, it needs to notify LDK via this interface upon observing any changes
/// with reference to the confirmation status of the monitored objects.
///
/// # Use
/// The intended use is as follows:
/// - Call [`transactions_confirmed`] to notify LDK whenever any of the registered transactions or
///   outputs are, respectively, confirmed or spent on chain.
/// - Call [`transaction_unconfirmed`] to notify LDK whenever any transaction returned by
///   [`get_relevant_txids`] is no longer confirmed in the block with the given block hash.
/// - Call [`best_block_updated`] to notify LDK whenever a new chain tip becomes available.
///
/// # Order
///
/// Clients must call these methods in chain order. Specifically:
/// - Transactions which are confirmed in a particular block must be given before transactions
///   confirmed in a later block.
/// - Dependent transactions within the same block must be given in topological order, possibly in
///   separate calls.
/// - All unconfirmed transactions must be given after the original confirmations and before *any*
///   reconfirmations, i.e., [`transactions_confirmed`] and [`transaction_unconfirmed`] calls should
///   never be interleaved, but always conduced *en bloc*.
/// - Any reconfirmed transactions need to be explicitly unconfirmed before they are reconfirmed
///   in regard to the new block.
///
/// See individual method documentation for further details.
///
/// [`transactions_confirmed`]: Self::transactions_confirmed
/// [`transaction_unconfirmed`]: Self::transaction_unconfirmed
/// [`best_block_updated`]: Self::best_block_updated
/// [`get_relevant_txids`]: Self::get_relevant_txids
#[uniffi::export(with_foreign)]
pub trait Confirm: Send + Sync {
	/// Notifies LDK of transactions confirmed in a block with a given header and height.
	///
	/// Must be called for any transactions registered by [`Filter::register_tx`] or any
	/// transactions spending an output registered by [`Filter::register_output`]. Such transactions
	/// appearing in the same block do not need to be included in the same call; instead, multiple
	/// calls with additional transactions may be made so long as they are made in [chain order].
	///
	/// May be called before or after [`best_block_updated`] for the corresponding block. However,
	/// in the event of a chain reorganization, it must not be called with a `header` that is no
	/// longer in the chain as of the last call to [`best_block_updated`].
	///
	/// [chain order]: Confirm#order
	/// [`best_block_updated`]: Self::best_block_updated
	fn transactions_confirmed(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32);
	/// Notifies LDK of a transaction that is no longer confirmed as result of a chain reorganization.
	///
	/// Must be called for any transaction returned by [`get_relevant_txids`] if it has been
	/// reorganized out of the best chain or if it is no longer confirmed in the block with the
	/// given block hash. Once called, the given transaction will not be returned
	/// by [`get_relevant_txids`], unless it has been reconfirmed via [`transactions_confirmed`].
	///
	/// [`get_relevant_txids`]: Self::get_relevant_txids
	/// [`transactions_confirmed`]: Self::transactions_confirmed
	fn transaction_unconfirmed(&self, txid: bitcoin::hash_types::Txid);
	/// Notifies LDK of an update to the best header connected at the given height.
	///
	/// Must be called whenever a new chain tip becomes available. May be skipped for intermediary
	/// blocks.
	fn best_block_updated(&self, header: bitcoin::block::Header, height: u32);
	/// Returns transactions that must be monitored for reorganization out of the chain along
	/// with the height and the hash of the block as part of which it had been previously confirmed.
	///
	/// Note that the returned `Option<BlockHash>` might be `None` for channels created with LDK
	/// 0.0.112 and prior, in which case you need to manually track previous confirmations.
	///
	/// Will include any transactions passed to [`transactions_confirmed`] that have insufficient
	/// confirmations to be safe from a chain reorganization. Will not include any transactions
	/// passed to [`transaction_unconfirmed`], unless later reconfirmed.
	///
	/// Must be called to determine the subset of transactions that must be monitored for
	/// reorganization. Will be idempotent between calls but may change as a result of calls to the
	/// other interface methods. Thus, this is useful to determine which transactions must be
	/// given to [`transaction_unconfirmed`].
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn get_relevant_txids(&self) -> Vec<crate::tuples::TupleTxidU32OptionBlockHash>;
}

/// A holder for a (possibly foreign-language) implementation of Confirm,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ConfirmAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Confirm>,
}
/// Transparent view through which [`ConfirmAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct ConfirmAdapterRef(ConfirmAdapter);
impl core::ops::Deref for ConfirmAdapter {
	type Target = ConfirmAdapterRef;
	fn deref(&self) -> &ConfirmAdapterRef {
		// SAFETY: ConfirmAdapterRef is a repr(transparent) wrapper around ConfirmAdapter
		unsafe { &*(self as *const ConfirmAdapter as *const ConfirmAdapterRef) }
	}
}
impl Clone for ConfirmAdapterRef {
	fn clone(&self) -> Self { ConfirmAdapterRef(self.0.clone()) }
}
impl lightning::chain::Confirm for ConfirmAdapterRef {
	fn transactions_confirmed(&self, header: &bitcoin::block::Header, txdata: &[(usize, &bitcoin::transaction::Transaction)], height: u32) {
		let mut ret = self.0.inner.transactions_confirmed(Clone::clone(header), txdata.iter().map(|inner_val| crate::tuples::TupleU64Transaction { a: (*(&(inner_val).0)) as u64, b: Clone::clone((*(&(inner_val).1))), }).collect(), height);
		ret
	}
	fn transaction_unconfirmed(&self, txid: &bitcoin::hash_types::Txid) {
		let mut ret = self.0.inner.transaction_unconfirmed(Clone::clone(txid));
		ret
	}
	fn best_block_updated(&self, header: &bitcoin::block::Header, height: u32) {
		let mut ret = self.0.inner.best_block_updated(Clone::clone(header), height);
		ret
	}
	fn get_relevant_txids(&self) -> Vec<(bitcoin::hash_types::Txid, u32, Option<bitcoin::hash_types::BlockHash>)> {
		let mut ret = self.0.inner.get_relevant_txids();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b, tuple_conv_val.c.map(|inner_arg| inner_arg)) }).collect()
	}
}
impl lightning::chain::Confirm for ConfirmAdapter {
	fn transactions_confirmed(&self, header: &bitcoin::block::Header, txdata: &[(usize, &bitcoin::transaction::Transaction)], height: u32) {
		let mut ret = self.inner.transactions_confirmed(Clone::clone(header), txdata.iter().map(|inner_val| crate::tuples::TupleU64Transaction { a: (*(&(inner_val).0)) as u64, b: Clone::clone((*(&(inner_val).1))), }).collect(), height);
		ret
	}
	fn transaction_unconfirmed(&self, txid: &bitcoin::hash_types::Txid) {
		let mut ret = self.inner.transaction_unconfirmed(Clone::clone(txid));
		ret
	}
	fn best_block_updated(&self, header: &bitcoin::block::Header, height: u32) {
		let mut ret = self.inner.best_block_updated(Clone::clone(header), height);
		ret
	}
	fn get_relevant_txids(&self) -> Vec<(bitcoin::hash_types::Txid, u32, Option<bitcoin::hash_types::BlockHash>)> {
		let mut ret = self.inner.get_relevant_txids();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b, tuple_conv_val.c.map(|inner_arg| inner_arg)) }).collect()
	}
}

/// An enum representing the status of a channel monitor update persistence.
///
/// These are generally used as the return value for an implementation of [`Persist`] which is used
/// as the storage layer for a [`ChainMonitor`]. See the docs on [`Persist`] for a high-level
/// explanation of how to handle different cases.
///
/// While `UnrecoverableError` is provided as a failure variant, it is not truly \"handled\" on the
/// calling side, and generally results in an immediate panic. For those who prefer to avoid
/// panics, `InProgress` can be used and you can retry the update operation in the background or
/// shut down cleanly.
///
/// Note that channels should generally *not* be force-closed after a persistence failure.
/// Force-closing with the latest [`ChannelMonitorUpdate`] applied may result in a transaction
/// being broadcast which can only be spent by the latest [`ChannelMonitor`]! Thus, if the
/// latest [`ChannelMonitor`] is not durably persisted anywhere and exists only in memory, naively
/// calling [`ChannelManager::force_close_broadcasting_latest_txn`] *may result in loss of funds*!
///
/// [`Persist`]: chainmonitor::Persist
/// [`ChainMonitor`]: chainmonitor::ChainMonitor
/// [`ChannelManager::force_close_broadcasting_latest_txn`]: crate::ln::channelmanager::ChannelManager::force_close_broadcasting_latest_txn
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ChannelMonitorUpdateStatus {
	/// The update has been durably persisted and all copies of the relevant [`ChannelMonitor`]
	/// have been updated.
	///
	/// This includes performing any `fsync()` calls required to ensure the update is guaranteed to
	/// be available on restart even if the application crashes.
	///
	/// You cannot switch from [`InProgress`] to this variant for the same channel without first
	/// restarting. However, switching from this variant to [`InProgress`] is always allowed.
	///
	/// [`InProgress`]: ChannelMonitorUpdateStatus::InProgress
	Completed,
	/// Indicates that the update will happen asynchronously in the background or that a transient
	/// failure occurred which is being retried in the background and will eventually complete.
	///
	/// This will \"freeze\" a channel, preventing us from revoking old states or submitting a new
	/// commitment transaction to the counterparty. Once the update(s) which are `InProgress` have
	/// been completed, a [`MonitorEvent::Completed`] can be used to restore the channel to an
	/// operational state.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	InProgress,
	/// Indicates that an update has failed and will not complete at any point in the future.
	///
	/// Currently returning this variant will cause LDK to immediately panic to encourage immediate
	/// shutdown. In the future this may be updated to disconnect peers and refuse to continue
	/// normal operation without a panic.
	///
	/// Applications which wish to perform an orderly shutdown after failure should consider
	/// returning [`InProgress`] instead and simply shut down without ever marking the update
	/// complete.
	///
	/// [`InProgress`]: ChannelMonitorUpdateStatus::InProgress
	UnrecoverableError,
}
impl ChannelMonitorUpdateStatus {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::chain::ChannelMonitorUpdateStatus) -> Self {
		match native {
			lightning::chain::ChannelMonitorUpdateStatus::Completed => ChannelMonitorUpdateStatus::Completed,
			lightning::chain::ChannelMonitorUpdateStatus::InProgress => ChannelMonitorUpdateStatus::InProgress,
			lightning::chain::ChannelMonitorUpdateStatus::UnrecoverableError => ChannelMonitorUpdateStatus::UnrecoverableError,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ChannelMonitorUpdateStatus are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::chain::ChannelMonitorUpdateStatus {
		match self {
			ChannelMonitorUpdateStatus::Completed => lightning::chain::ChannelMonitorUpdateStatus::Completed,
			ChannelMonitorUpdateStatus::InProgress => lightning::chain::ChannelMonitorUpdateStatus::InProgress,
			ChannelMonitorUpdateStatus::UnrecoverableError => lightning::chain::ChannelMonitorUpdateStatus::UnrecoverableError,
		}
	}
}

/// The `Watch` trait defines behavior for watching on-chain activity pertaining to channels as
/// blocks are connected and disconnected.
///
/// Each channel is associated with a [`ChannelMonitor`]. Implementations of this trait are
/// responsible for maintaining a set of monitors such that they can be updated as channel state
/// changes. On each update, *all copies* of a [`ChannelMonitor`] must be updated and the update
/// persisted to disk to ensure that the latest [`ChannelMonitor`] state can be reloaded if the
/// application crashes.
///
/// See method documentation and [`ChannelMonitorUpdateStatus`] for specific requirements.
#[uniffi::export(with_foreign)]
pub trait Watch: Send + Sync {
	/// Watches a channel identified by `channel_id` using `monitor`.
	///
	/// Implementations are responsible for watching the chain for the funding transaction along
	/// with any spends of outputs returned by [`get_outputs_to_watch`]. In practice, this means
	/// calling [`block_connected`] and [`blocks_disconnected`] on the monitor.
	///
	/// A return of `Err(())` indicates that the channel should immediately be force-closed without
	/// broadcasting the funding transaction.
	///
	/// If the given `channel_id` has previously been registered via `watch_channel`, `Err(())`
	/// must be returned.
	///
	/// [`get_outputs_to_watch`]: channelmonitor::ChannelMonitor::get_outputs_to_watch
	/// [`block_connected`]: channelmonitor::ChannelMonitor::block_connected
	/// [`blocks_disconnected`]: channelmonitor::ChannelMonitor::blocks_disconnected
	fn watch_channel(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> Result<crate::lightning::chain::ChannelMonitorUpdateStatus, crate::UnitError>;
	/// Updates a channel identified by `channel_id` by applying `update` to its monitor.
	///
	/// Implementations must call [`ChannelMonitor::update_monitor`] with the given update. This
	/// may fail (returning an `Err(())`), in which case this should return
	/// [`ChannelMonitorUpdateStatus::InProgress`] (and the update should never complete). This
	/// generally implies the channel has been closed (either by the funding outpoint being spent
	/// on-chain or the [`ChannelMonitor`] having decided to do so and broadcasted a transaction),
	/// and the [`ChannelManager`] state will be updated once it sees the funding spend on-chain.
	///
	/// In general, persistence failures should be retried after returning
	/// [`ChannelMonitorUpdateStatus::InProgress`] and eventually complete. If a failure truly
	/// cannot be retried, the node should shut down immediately after returning
	/// [`ChannelMonitorUpdateStatus::UnrecoverableError`], see its documentation for more info.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn update_channel(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, update: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>) -> crate::lightning::chain::ChannelMonitorUpdateStatus;
	/// Returns any monitor events since the last call. Subsequent calls must only return new
	/// events.
	///
	/// Note that after any block- or transaction-connection calls to a [`ChannelMonitor`], no
	/// further events may be returned here until the [`ChannelMonitor`] has been fully persisted
	/// to disk.
	///
	/// No [`MonitorEvent::HTLCEvent`]s for failing HTLCs may be returned for a [`ChannelMonitor`]
	/// while any [`ChannelMonitorUpdate`] applied to it has not yet been fully persisted to disk.
	///
	/// For details on asynchronous [`ChannelMonitor`] updating and returning
	/// [`MonitorEvent::Completed`] here, see [`ChannelMonitorUpdateStatus::InProgress`].
	fn release_pending_monitor_events(&self) -> Vec<crate::tuples::TupleOutPointChannelIdVecMonitorEventPublicKey>;
}

/// A holder for a (possibly foreign-language) implementation of Watch,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct WatchAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Watch>,
}
/// Transparent view through which [`WatchAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct WatchAdapterRef(WatchAdapter);
impl core::ops::Deref for WatchAdapter {
	type Target = WatchAdapterRef;
	fn deref(&self) -> &WatchAdapterRef {
		// SAFETY: WatchAdapterRef is a repr(transparent) wrapper around WatchAdapter
		unsafe { &*(self as *const WatchAdapter as *const WatchAdapterRef) }
	}
}
impl Clone for WatchAdapterRef {
	fn clone(&self) -> Self { WatchAdapterRef(self.0.clone()) }
}
impl lightning::chain::Watch<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter> for WatchAdapterRef {
	fn watch_channel(&self, channel_id: lightning::ln::types::ChannelId, monitor: lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>) -> Result<lightning::chain::ChannelMonitorUpdateStatus, ()> {
		let mut ret = self.0.inner.watch_channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(channel_id) }), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(monitor) }));
		match ret {
			Ok(res) => Ok(res.into_native()),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn update_channel(&self, channel_id: lightning::ln::types::ChannelId, update: &lightning::chain::channelmonitor::ChannelMonitorUpdate) -> lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = self.0.inner.update_channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(channel_id) }), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitorUpdate { inner: std::sync::RwLock::new(Clone::clone(update)) }));
		ret.into_native()
	}
	fn release_pending_monitor_events(&self) -> Vec<(lightning::chain::transaction::OutPoint, lightning::ln::types::ChannelId, Vec<lightning::chain::channelmonitor::MonitorEvent>, bitcoin::secp256k1::PublicKey)> {
		let mut ret = self.0.inner.release_pending_monitor_events();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }, tuple_conv_val.c.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), tuple_conv_val.d) }).collect()
	}
}

/// The `Filter` trait defines behavior for indicating chain activity of interest pertaining to
/// channels.
///
/// This is useful in order to have a [`Watch`] implementation convey to a chain source which
/// transactions to be notified of. Notification may take the form of pre-filtering blocks or, in
/// the case of [BIP 157]/[BIP 158], only fetching a block if the compact filter matches. If
/// receiving full blocks from a chain source, any further filtering is unnecessary.
///
/// After an output has been registered, subsequent block retrievals from the chain source must not
/// exclude any transactions matching the new criteria nor any in-block descendants of such
/// transactions.
///
/// Note that use as part of a [`Watch`] implementation involves reentrancy. Therefore, the `Filter`
/// should not block on I/O. Implementations should instead queue the newly monitored data to be
/// processed later. Then, in order to block until the data has been processed, any [`Watch`]
/// invocation that has called the `Filter` must return [`InProgress`].
///
/// [`InProgress`]: ChannelMonitorUpdateStatus::InProgress
/// [BIP 157]: https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki
/// [BIP 158]: https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki
#[uniffi::export(with_foreign)]
pub trait Filter: Send + Sync {
	/// Registers interest in a transaction with `txid` and having an output with `script_pubkey` as
	/// a spending condition.
	///
	/// This may be used, for example, to monitor for when a funding transaction confirms.
	///
	/// The `script_pubkey` is provided for informational purposes and may be useful for block
	/// sources which only support filtering on scripts.
	fn register_tx(&self, txid: bitcoin::hash_types::Txid, script_pubkey: bitcoin::script::ScriptBuf);
	/// Registers interest in spends of a transaction output.
	///
	/// Note that this method might be called during processing of a new block. You therefore need
	/// to ensure that also dependent output spents within an already connected block are correctly
	/// handled, e.g., by re-scanning the block in question whenever new outputs have been
	/// registered mid-processing.
	///
	/// This may be used, for example, to monitor for when a funding output is spent (by any
	/// transaction).
	fn register_output(&self, output: std::sync::Arc<crate::lightning::chain::WatchedOutput>);
}

/// A holder for a (possibly foreign-language) implementation of Filter,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct FilterAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Filter>,
}
/// Transparent view through which [`FilterAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct FilterAdapterRef(FilterAdapter);
impl core::ops::Deref for FilterAdapter {
	type Target = FilterAdapterRef;
	fn deref(&self) -> &FilterAdapterRef {
		// SAFETY: FilterAdapterRef is a repr(transparent) wrapper around FilterAdapter
		unsafe { &*(self as *const FilterAdapter as *const FilterAdapterRef) }
	}
}
impl Clone for FilterAdapterRef {
	fn clone(&self) -> Self { FilterAdapterRef(self.0.clone()) }
}
impl lightning::chain::Filter for FilterAdapterRef {
	fn register_tx(&self, txid: &bitcoin::hash_types::Txid, script_pubkey: &bitcoin::script::Script) {
		let mut ret = self.0.inner.register_tx(Clone::clone(txid), script_pubkey.to_owned());
		ret
	}
	fn register_output(&self, output: lightning::chain::WatchedOutput) {
		let mut ret = self.0.inner.register_output(std::sync::Arc::new(crate::lightning::chain::WatchedOutput { inner: std::sync::RwLock::new(output) }));
		ret
	}
}

/// A transaction output watched by a [`ChannelMonitor`] for spends on-chain.
///
/// Used to convey to a [`Filter`] such an output with a given spending condition. Any transaction
/// spending the output must be given to [`ChannelMonitor::block_connected`] either directly or via
/// [`Confirm::transactions_confirmed`].
///
/// If `block_hash` is `Some`, this indicates the output was created in the corresponding block and
/// may have been spent there. See [`Filter::register_output`] for details.
///
/// Depending on your block source, you may need one or both of either [`Self::outpoint`] or
/// [`Self::script_pubkey`].
///
/// [`ChannelMonitor`]: channelmonitor::ChannelMonitor
/// [`ChannelMonitor::block_connected`]: channelmonitor::ChannelMonitor::block_connected
#[derive(uniffi::Object)]
#[uniffi::export(Eq, Hash)]
pub struct WatchedOutput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::WatchedOutput>,
}
impl core::cmp::PartialEq for WatchedOutput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for WatchedOutput {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl WatchedOutput {
	/// Constructs a new WatchedOutput given each field
	#[uniffi::constructor]
	pub fn new(block_hash_arg: Option<bitcoin::hash_types::BlockHash>, outpoint_arg: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>, script_pubkey_arg: bitcoin::script::ScriptBuf) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::chain::WatchedOutput {
			block_hash: block_hash_arg.map(|inner_arg| inner_arg),
			outpoint: { let inner_lock = outpoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			script_pubkey: script_pubkey_arg,
		}) }
	}
	/// First block where the transaction output may have been spent.
	pub fn get_block_hash(&self) -> Option<bitcoin::hash_types::BlockHash> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).block_hash;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// First block where the transaction output may have been spent.
	pub fn set_block_hash(&self, val: Option<bitcoin::hash_types::BlockHash>) {
		self.inner.write().unwrap().block_hash = val.map(|inner_arg| inner_arg);
	}
	/// Outpoint identifying the transaction output.
	///
	/// The returned value is a copy: changing it does not change this WatchedOutput. To change this
	/// WatchedOutput, pass the changed value to `set_outpoint`.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Outpoint identifying the transaction output.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this WatchedOutput.
	pub fn set_outpoint(&self, val: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) {
		self.inner.write().unwrap().outpoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Spending condition of the transaction output.
	pub fn get_script_pubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).script_pubkey;
		Clone::clone(inner_val)
	}
	/// Spending condition of the transaction output.
	pub fn set_script_pubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().script_pubkey = val;
	}
	/// Creates a copy of this WatchedOutput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
