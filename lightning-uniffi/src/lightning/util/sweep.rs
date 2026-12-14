// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains an [`OutputSweeper`] utility that keeps track of
//! [`SpendableOutputDescriptor`]s, i.e., persists them in a given [`KVStoreSync`] and regularly retries
//! sweeping them.

/// The state of a spendable output currently tracked by an [`OutputSweeper`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct TrackedSpendableOutput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::sweep::TrackedSpendableOutput>,
}
impl core::fmt::Debug for TrackedSpendableOutput {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TrackedSpendableOutput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl TrackedSpendableOutput {
	/// Constructs a new TrackedSpendableOutput given each field
	#[uniffi::constructor]
	pub fn new(descriptor_arg: crate::lightning::sign::SpendableOutputDescriptor, channel_id_arg: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, counterparty_node_id_arg: Option<bitcoin::secp256k1::PublicKey>, status_arg: crate::lightning::util::sweep::OutputSpendStatus) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::sweep::TrackedSpendableOutput {
			descriptor: descriptor_arg.into_native(),
			channel_id: channel_id_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			counterparty_node_id: counterparty_node_id_arg.map(|inner_arg| inner_arg),
			status: status_arg.into_native(),
		}) }
	}
	/// Serialize the TrackedSpendableOutput object into a byte array which can be read by TrackedSpendableOutput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TrackedSpendableOutput from a byte array, created by TrackedSpendableOutput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::sweep::TrackedSpendableOutput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The tracked output descriptor.
	///
	/// The returned value is a copy: changing it does not change this TrackedSpendableOutput. To change this
	/// TrackedSpendableOutput, pass the changed value to `set_descriptor`.
	pub fn get_descriptor(&self) -> crate::lightning::sign::SpendableOutputDescriptor {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).descriptor;
		crate::lightning::sign::SpendableOutputDescriptor::from_native(inner_val)
	}
	/// The tracked output descriptor.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TrackedSpendableOutput.
	pub fn set_descriptor(&self, val: crate::lightning::sign::SpendableOutputDescriptor) {
		self.inner.write().unwrap().descriptor = val.into_native();
	}
	/// The channel this output belongs to.
	///
	/// Will be `None` if no `channel_id` was given to [`OutputSweeper::track_spendable_outputs`]
	///
	/// The returned value is a copy: changing it does not change this TrackedSpendableOutput. To change this
	/// TrackedSpendableOutput, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The channel this output belongs to.
	///
	/// Will be `None` if no `channel_id` was given to [`OutputSweeper::track_spendable_outputs`]
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TrackedSpendableOutput.
	pub fn set_channel_id(&self, val: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>) {
		self.inner.write().unwrap().channel_id = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The `node_id` of the channel counterparty.
	///
	/// Will be `None` if no `counterparty_node_id` was given to
	/// [`OutputSweeper::track_spendable_outputs`].
	///
	/// This will be `None` for outputs tracked with LDK 0.2 and prior.
	pub fn get_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_node_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The `node_id` of the channel counterparty.
	///
	/// Will be `None` if no `counterparty_node_id` was given to
	/// [`OutputSweeper::track_spendable_outputs`].
	///
	/// This will be `None` for outputs tracked with LDK 0.2 and prior.
	pub fn set_counterparty_node_id(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().counterparty_node_id = val.map(|inner_arg| inner_arg);
	}
	/// The current status of the output spend.
	pub fn get_status(&self) -> crate::lightning::util::sweep::OutputSpendStatus {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).status;
		crate::lightning::util::sweep::OutputSpendStatus::from_native(inner_val)
	}
	/// The current status of the output spend.
	pub fn set_status(&self, val: crate::lightning::util::sweep::OutputSpendStatus) {
		self.inner.write().unwrap().status = val.into_native();
	}
	/// Creates a copy of this TrackedSpendableOutput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns whether the output is spent in the given transaction.
	pub fn is_spent_in(&self, tx: bitcoin::transaction::Transaction) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_spent_in(&tx);
		ret
	}
}

/// The current status of the output spend.
#[derive(Clone, uniffi::Enum)]
pub enum OutputSpendStatus {
	/// The output is tracked but an initial spending transaction hasn't been generated and
	/// broadcasted yet.
	PendingInitialBroadcast {
		/// The height at which we will first generate and broadcast a spending transaction.
		delayed_until_height: Option<u32>,
	},
	/// A transaction spending the output has been broadcasted but is pending its first confirmation on-chain.
	PendingFirstConfirmation {
		/// The hash of the chain tip when we first broadcast a transaction spending this output.
		first_broadcast_hash: bitcoin::hash_types::BlockHash,
		/// The best height when we last broadcast a transaction spending this output.
		latest_broadcast_height: u32,
		/// The transaction spending this output we last broadcasted.
		latest_spending_tx: bitcoin::transaction::Transaction,
	},
	/// A transaction spending the output has been confirmed on-chain but will be tracked until it
	/// reaches at least [`PRUNE_DELAY_BLOCKS`] confirmations to ensure [`Event::SpendableOutputs`]
	/// stemming from lingering [`ChannelMonitor`]s can safely be replayed.
	///
	/// [`Event::SpendableOutputs`]: crate::events::Event::SpendableOutputs
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	PendingThresholdConfirmations {
		/// The hash of the chain tip when we first broadcast a transaction spending this output.
		first_broadcast_hash: bitcoin::hash_types::BlockHash,
		/// The best height when we last broadcast a transaction spending this output.
		latest_broadcast_height: u32,
		/// The transaction spending this output we saw confirmed on-chain.
		latest_spending_tx: bitcoin::transaction::Transaction,
		/// The height at which the spending transaction was confirmed.
		confirmation_height: u32,
		/// The hash of the block in which the spending transaction was confirmed.
		confirmation_hash: bitcoin::hash_types::BlockHash,
	},
}
impl OutputSpendStatus {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::sweep::OutputSpendStatus) -> Self {
		match native {
			lightning::util::sweep::OutputSpendStatus::PendingInitialBroadcast { delayed_until_height, .. } => OutputSpendStatus::PendingInitialBroadcast {
				delayed_until_height: delayed_until_height.as_ref().map(|inner_val| *inner_val),
			},
			lightning::util::sweep::OutputSpendStatus::PendingFirstConfirmation { first_broadcast_hash, latest_broadcast_height, latest_spending_tx, .. } => OutputSpendStatus::PendingFirstConfirmation {
				first_broadcast_hash: Clone::clone(first_broadcast_hash),
				latest_broadcast_height: *latest_broadcast_height,
				latest_spending_tx: Clone::clone(latest_spending_tx),
			},
			lightning::util::sweep::OutputSpendStatus::PendingThresholdConfirmations { first_broadcast_hash, latest_broadcast_height, latest_spending_tx, confirmation_height, confirmation_hash, .. } => OutputSpendStatus::PendingThresholdConfirmations {
				first_broadcast_hash: Clone::clone(first_broadcast_hash),
				latest_broadcast_height: *latest_broadcast_height,
				latest_spending_tx: Clone::clone(latest_spending_tx),
				confirmation_height: *confirmation_height,
				confirmation_hash: Clone::clone(confirmation_hash),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of OutputSpendStatus are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::sweep::OutputSpendStatus {
		match self {
			OutputSpendStatus::PendingInitialBroadcast { delayed_until_height, } => lightning::util::sweep::OutputSpendStatus::PendingInitialBroadcast {
				delayed_until_height: delayed_until_height.map(|inner_arg| inner_arg),
			},
			OutputSpendStatus::PendingFirstConfirmation { first_broadcast_hash, latest_broadcast_height, latest_spending_tx, } => lightning::util::sweep::OutputSpendStatus::PendingFirstConfirmation {
				first_broadcast_hash: first_broadcast_hash,
				latest_broadcast_height: latest_broadcast_height,
				latest_spending_tx: latest_spending_tx,
			},
			OutputSpendStatus::PendingThresholdConfirmations { first_broadcast_hash, latest_broadcast_height, latest_spending_tx, confirmation_height, confirmation_hash, } => lightning::util::sweep::OutputSpendStatus::PendingThresholdConfirmations {
				first_broadcast_hash: first_broadcast_hash,
				latest_broadcast_height: latest_broadcast_height,
				latest_spending_tx: latest_spending_tx,
				confirmation_height: confirmation_height,
				confirmation_hash: confirmation_hash,
			},
		}
	}
}

/// Serialize the OutputSpendStatus into a byte array which can be read by output_spend_status_read
#[uniffi::export]
pub fn output_spend_status_write(obj: crate::lightning::util::sweep::OutputSpendStatus) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a OutputSpendStatus from a byte array, created by output_spend_status_write
#[uniffi::export]
pub fn output_spend_status_read(ser: Vec<u8>) -> Result<crate::lightning::util::sweep::OutputSpendStatus, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::util::sweep::OutputSpendStatus as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::util::sweep::OutputSpendStatus::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// A `enum` signalling to the [`OutputSweeper`] that it should delay spending an output until a
/// future block height is reached.
#[derive(Clone, uniffi::Enum)]
pub enum SpendingDelay {
	/// A relative delay indicating we shouldn't spend the output before `cur_height + num_blocks`
	/// is reached.
	Relative {
		/// The number of blocks until we'll generate and broadcast the spending transaction.
		num_blocks: u32,
	},
	/// An absolute delay indicating we shouldn't spend the output before `height` is reached.
	Absolute {
		/// The height at which we'll generate and broadcast the spending transaction.
		height: u32,
	},
}
impl SpendingDelay {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::sweep::SpendingDelay) -> Self {
		match native {
			lightning::util::sweep::SpendingDelay::Relative { num_blocks, .. } => SpendingDelay::Relative {
				num_blocks: *num_blocks,
			},
			lightning::util::sweep::SpendingDelay::Absolute { height, .. } => SpendingDelay::Absolute {
				height: *height,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SpendingDelay are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::sweep::SpendingDelay {
		match self {
			SpendingDelay::Relative { num_blocks, } => lightning::util::sweep::SpendingDelay::Relative {
				num_blocks: num_blocks,
			},
			SpendingDelay::Absolute { height, } => lightning::util::sweep::SpendingDelay::Absolute {
				height: height,
			},
		}
	}
}

/// A utility that keeps track of [`SpendableOutputDescriptor`]s, persists them in a given
/// [`KVStoreSync`] and regularly retries sweeping them based on a callback given to the constructor
/// methods.
///
/// Users should call [`Self::track_spendable_outputs`] for any [`SpendableOutputDescriptor`]s
/// received via [`Event::SpendableOutputs`].
///
/// This needs to be notified of chain state changes either via its [`Listen`] or [`Confirm`]
/// implementation and hence has to be connected with the utilized chain data sources.
///
/// If chain data is provided via the [`Confirm`] interface or via filtered blocks, users are
/// required to give their chain data sources (i.e., [`Filter`] implementation) to the respective
/// constructor.
///
/// For an asynchronous version of this struct, see [`OutputSweeper`].
///
/// [`Event::SpendableOutputs`]: crate::events::Event::SpendableOutputs
#[derive(uniffi::Object)]
pub struct OutputSweeperSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::util::sweep::OutputSweeperSync<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::ChangeDestinationSourceSyncAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::chain::FilterAdapter, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::OutputSpenderAdapter>>,
}
#[uniffi::export]
impl OutputSweeperSync {
	/// Constructs a new [`OutputSweeperSync`] instance.
	///
	/// If chain data is provided via the [`Confirm`] interface or via filtered blocks, users also
	/// need to register their [`Filter`] implementation via the given `chain_data_source`.
	#[uniffi::constructor]
	pub fn new(best_block: std::sync::Arc<crate::lightning::chain::BlockLocator>, broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, fee_estimator: std::sync::Arc<dyn crate::lightning::chain::chaininterface::FeeEstimator>, chain_data_source: Option<std::sync::Arc<dyn crate::lightning::chain::Filter>>, output_spender: std::sync::Arc<dyn crate::lightning::sign::OutputSpender>, change_destination_source: std::sync::Arc<dyn crate::lightning::sign::ChangeDestinationSourceSync>, kv_store: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::util::sweep::OutputSweeperSync<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::ChangeDestinationSourceSyncAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::chain::FilterAdapter, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::OutputSpenderAdapter>>::new({ let inner_lock = best_block.inner.read().unwrap(); Clone::clone(&*inner_lock) }, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: broadcaster }, crate::lightning::chain::chaininterface::FeeEstimatorAdapter { inner: fee_estimator }, chain_data_source.map(|inner_arg| crate::lightning::chain::FilterAdapter { inner: inner_arg }), crate::lightning::sign::OutputSpenderAdapter { inner: output_spender }, crate::lightning::sign::ChangeDestinationSourceSyncAdapter { inner: change_destination_source }, crate::lightning::util::persist::KVStoreSyncAdapter { inner: kv_store }, crate::lightning::util::logger::LoggerAdapter { inner: logger });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Tells the sweeper to track the given outputs descriptors.
	///
	/// Usually, this should be called based on the values emitted by the
	/// [`Event::SpendableOutputs`].
	///
	/// The given `exclude_static_outputs` flag controls whether the sweeper will filter out
	/// [`SpendableOutputDescriptor::StaticOutput`]s, which may be handled directly by the on-chain
	/// wallet implementation.
	///
	/// If `delay_until_height` is set, we will delay the spending until the respective block
	/// height is reached. This can be used to batch spends, e.g., to reduce on-chain fees.
	///
	/// Returns `Err` on persistence failure, in which case the call may be safely retried.
	///
	/// [`Event::SpendableOutputs`]: crate::events::Event::SpendableOutputs
	pub fn track_spendable_outputs(&self, output_descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, counterparty_node_id: Option<bitcoin::secp256k1::PublicKey>, exclude_static_outputs: bool, delay_until_height: Option<u32>) -> Result<(), crate::UnitError> {
		let mut ret = self.inner.track_spendable_outputs(output_descriptors.into_iter().map(|inner_arg| inner_arg.into_native()).collect(), channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), counterparty_node_id.map(|inner_arg| inner_arg), exclude_static_outputs, delay_until_height.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns a list of the currently tracked spendable outputs.
	///
	/// Wraps [`OutputSweeper::tracked_spendable_outputs`].
	pub fn tracked_spendable_outputs(&self) -> Vec<std::sync::Arc<crate::lightning::util::sweep::TrackedSpendableOutput>> {
		let mut ret = self.inner.tracked_spendable_outputs();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::util::sweep::TrackedSpendableOutput { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Gets the latest best block which was connected either via [`Listen`] or [`Confirm`]
	/// interfaces.
	pub fn current_best_block(&self) -> std::sync::Arc<crate::lightning::chain::BlockLocator> {
		let mut ret = self.inner.current_best_block();
		std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(ret) })
	}
	/// Regenerates and broadcasts the spending transaction for any outputs that are pending. This method will be a
	/// no-op if a sweep is already pending.
	///
	/// Wraps [`OutputSweeper::regenerate_and_broadcast_spend_if_necessary`].
	pub fn regenerate_and_broadcast_spend_if_necessary(&self) -> Result<(), crate::UnitError> {
		let mut ret = self.inner.regenerate_and_broadcast_spend_if_necessary();
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_listen view below)
impl crate::lightning::chain::Listen for OutputSweeperSync {
	fn filtered_block_connected(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32) {
		let mut ret = lightning::chain::Listen::filtered_block_connected(&*self.inner, &header, &txdata.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a as usize, tuple_conv_val.b) }).collect::<Vec<_>>().iter().map(|inner_tuple| (Clone::clone(&inner_tuple.0), &inner_tuple.1)).collect::<Vec<_>>()[..], height);
		ret
	}
	fn block_connected(&self, block: bitcoin::block::Block, height: u32) {
		let mut ret = lightning::chain::Listen::block_connected(&*self.inner, &block, height);
		ret
	}
	fn blocks_disconnected(&self, fork_point_block: std::sync::Arc<crate::lightning::chain::BlockLocator>) {
		let mut ret = lightning::chain::Listen::blocks_disconnected(&*self.inner, { let inner_lock = fork_point_block.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
}

// (Reached by foreign code through the as_confirm view below)
impl crate::lightning::chain::Confirm for OutputSweeperSync {
	fn transactions_confirmed(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32) {
		let mut ret = lightning::chain::Confirm::transactions_confirmed(&*self.inner, &header, &txdata.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a as usize, tuple_conv_val.b) }).collect::<Vec<_>>().iter().map(|inner_tuple| (Clone::clone(&inner_tuple.0), &inner_tuple.1)).collect::<Vec<_>>()[..], height);
		ret
	}
	fn transaction_unconfirmed(&self, txid: bitcoin::hash_types::Txid) {
		let mut ret = lightning::chain::Confirm::transaction_unconfirmed(&*self.inner, &txid);
		ret
	}
	fn best_block_updated(&self, header: bitcoin::block::Header, height: u32) {
		let mut ret = lightning::chain::Confirm::best_block_updated(&*self.inner, &header, height);
		ret
	}
	fn get_relevant_txids(&self) -> Vec<crate::tuples::TupleTxidU32OptionBlockHash> {
		let mut ret = lightning::chain::Confirm::get_relevant_txids(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleTxidU32OptionBlockHash { a: orig_a, b: orig_b, c: orig_c.map(|inner_ret| inner_ret), } }).collect()
	}
}

#[uniffi::export]
impl OutputSweeperSync {
	/// This OutputSweeperSync as an implementation of Listen (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_listen(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::chain::Listen> {
		self
	}
	/// This OutputSweeperSync as an implementation of Confirm (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_confirm(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::chain::Confirm> {
		self
	}
}

/// Reads a OutputSweeperSync (with the other element of the native tuple it is read with) from a byte array created
/// by its `write` method, given the additional arguments its deserialization requires.
#[uniffi::export]
pub fn output_sweeper_sync_read(ser: Vec<u8>, arg_a: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, arg_b: std::sync::Arc<dyn crate::lightning::chain::chaininterface::FeeEstimator>, arg_c: Option<std::sync::Arc<dyn crate::lightning::chain::Filter>>, arg_d: std::sync::Arc<dyn crate::lightning::sign::OutputSpender>, arg_e: std::sync::Arc<dyn crate::lightning::sign::ChangeDestinationSourceSync>, arg_f: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>, arg_g: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Result<crate::tuples::TupleBlockLocatorOutputSweeperSync, crate::lightning::ln::msgs::DecodeError> {
	let args = (crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: arg_a }, crate::lightning::chain::chaininterface::FeeEstimatorAdapter { inner: arg_b }, arg_c.map(|inner_arg| crate::lightning::chain::FilterAdapter { inner: inner_arg }), crate::lightning::sign::OutputSpenderAdapter { inner: arg_d }, crate::lightning::sign::ChangeDestinationSourceSyncAdapter { inner: arg_e }, crate::lightning::util::persist::KVStoreSyncAdapter { inner: arg_f }, crate::lightning::util::logger::LoggerAdapter { inner: arg_g });
	let res: Result<(lightning::chain::BlockLocator, lightning::util::sweep::OutputSweeperSync<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::ChangeDestinationSourceSyncAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::chain::FilterAdapter, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::OutputSpenderAdapter>), _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);
	match res {
		Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleBlockLocatorOutputSweeperSync { a: std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::util::sweep::OutputSweeperSync { inner: std::sync::Arc::new(orig_b) }), } }),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}
