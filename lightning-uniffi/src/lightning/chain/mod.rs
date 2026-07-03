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

/// The best known block as identified by its hash and height.
#[derive(uniffi::Object)]
pub struct BestBlock {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::BestBlock>,
}
#[uniffi::export]
impl BestBlock {
	/// Constructs a new BestBlock given each field
	#[uniffi::constructor]
	pub fn new(block_hash_arg: bitcoin::hash_types::BlockHash, height_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::chain::BestBlock {
			block_hash: block_hash_arg,
			height: height_arg,
		}) }
	}
	/// Serialize the BestBlock object into a byte array which can be read by BestBlock::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BestBlock from a byte array, created by BestBlock::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::chain::BestBlock as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BestBlock { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The block's hash
	pub fn get_block_hash(&self) -> bitcoin::hash_types::BlockHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.block_hash;
		Clone::clone(inner_val)
	}
	/// The block's hash
	pub fn set_block_hash(&self, val: bitcoin::hash_types::BlockHash) {
		self.inner.write().unwrap().block_hash = val;
	}
	/// The height at which the block was confirmed.
	pub fn get_height(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.height;
		*inner_val
	}
	/// The height at which the block was confirmed.
	pub fn set_height(&self, val: u32) {
		self.inner.write().unwrap().height = val;
	}
	/// Constructs a `BestBlock` that represents the genesis block at height 0 of the given
	/// network.
	#[uniffi::constructor]
	pub fn from_network(network: bitcoin::network::Network) -> Self {
		let mut ret = <lightning::chain::BestBlock>::from_network(network);
		Self { inner: std::sync::RwLock::new(ret) }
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
	/// If you return this variant, you cannot later return [`InProgress`] from the same instance of
	/// [`Persist`]/[`Watch`] without first restarting.
	///
	/// [`InProgress`]: ChannelMonitorUpdateStatus::InProgress
	/// [`Persist`]: chainmonitor::Persist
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
	fn watch_channel(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> Result<crate::lightning::chain::ChannelMonitorUpdateStatus, crate::LdkError>;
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
impl lightning::chain::Watch<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter> for WatchAdapter {
	fn watch_channel(&self, channel_id: lightning::ln::types::ChannelId, monitor: lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>) -> Result<lightning::chain::ChannelMonitorUpdateStatus, ()> {
		let mut ret = self.inner.watch_channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(channel_id) }), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(monitor) }));
		match ret {
			Ok(res) => Ok(res.into_native()),
			Err(_) => Err(()),
		}
	}
	fn update_channel(&self, channel_id: lightning::ln::types::ChannelId, update: &lightning::chain::channelmonitor::ChannelMonitorUpdate) -> lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = self.inner.update_channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(channel_id) }), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitorUpdate { inner: std::sync::RwLock::new(Clone::clone(update)) }));
		ret.into_native()
	}
	fn release_pending_monitor_events(&self) -> Vec<(lightning::chain::transaction::OutPoint, lightning::ln::types::ChannelId, Vec<lightning::chain::channelmonitor::MonitorEvent>, bitcoin::secp256k1::PublicKey)> {
		let mut ret = self.inner.release_pending_monitor_events();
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
impl lightning::chain::Filter for FilterAdapter {
	fn register_tx(&self, txid: &bitcoin::hash_types::Txid, script_pubkey: &bitcoin::script::Script) {
		let mut ret = self.inner.register_tx(Clone::clone(txid), script_pubkey.to_owned());
		ret
	}
	fn register_output(&self, output: lightning::chain::WatchedOutput) {
		let mut ret = self.inner.register_output(std::sync::Arc::new(crate::lightning::chain::WatchedOutput { inner: std::sync::RwLock::new(output) }));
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
pub struct WatchedOutput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::WatchedOutput>,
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
		let inner_val = &inner_lock.block_hash;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// First block where the transaction output may have been spent.
	pub fn set_block_hash(&self, val: Option<bitcoin::hash_types::BlockHash>) {
		self.inner.write().unwrap().block_hash = val.map(|inner_arg| inner_arg);
	}
	/// Outpoint identifying the transaction output.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Outpoint identifying the transaction output.
	pub fn set_outpoint(&self, val: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) {
		self.inner.write().unwrap().outpoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Spending condition of the transaction output.
	pub fn get_script_pubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.script_pubkey;
		Clone::clone(inner_val)
	}
	/// Spending condition of the transaction output.
	pub fn set_script_pubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().script_pubkey = val;
	}
}
