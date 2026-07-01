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
pub struct TrackedSpendableOutput {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::sweep::TrackedSpendableOutput,
}
#[uniffi::export]
impl TrackedSpendableOutput {
	/// Constructs a new TrackedSpendableOutput given each field
	#[uniffi::constructor]
	pub fn new(descriptor_arg: crate::lightning::sign::SpendableOutputDescriptor, channel_id_arg: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, status_arg: crate::lightning::util::sweep::OutputSpendStatus) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::util::sweep::TrackedSpendableOutput {
			descriptor: descriptor_arg.into_native()?,
			channel_id: channel_id_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
			status: status_arg.into_native(),
		} })
	}
	/// Serialize the TrackedSpendableOutput object into a byte array which can be read by TrackedSpendableOutput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a TrackedSpendableOutput from a byte array, created by TrackedSpendableOutput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::util::sweep::TrackedSpendableOutput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(TrackedSpendableOutput { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The tracked output descriptor.
	pub fn get_descriptor(&self) -> crate::lightning::sign::SpendableOutputDescriptor {
		let inner_val = &self.inner.descriptor;
		crate::lightning::sign::SpendableOutputDescriptor::from_native(inner_val)
	}
	/// The channel this output belongs to.
	///
	/// Will be `None` if no `channel_id` was given to [`OutputSweeper::track_spendable_outputs`]
	pub fn get_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		let inner_val = &self.inner.channel_id;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: Clone::clone(inner_val) }))
	}
	/// The current status of the output spend.
	pub fn get_status(&self) -> crate::lightning::util::sweep::OutputSpendStatus {
		let inner_val = &self.inner.status;
		crate::lightning::util::sweep::OutputSpendStatus::from_native(inner_val)
	}
	/// Returns whether the output is spent in the given transaction.
	pub fn is_spent_in(&self, tx: bitcoin::transaction::Transaction) -> bool {
		let mut ret = self.inner.is_spent_in(&tx);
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
