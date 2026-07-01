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
	pub fn new(descriptor_arg: std::sync::Arc<crate::lightning::sign::SpendableOutputDescriptor>, channel_id_arg: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, status_arg: std::sync::Arc<crate::lightning::util::sweep::OutputSpendStatus>) -> Self {
		Self { inner: lightning::util::sweep::TrackedSpendableOutput {
			descriptor: Clone::clone(&descriptor_arg.inner),
			channel_id: channel_id_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
			status: Clone::clone(&status_arg.inner),
		} }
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
	pub fn get_descriptor(&self) -> std::sync::Arc<crate::lightning::sign::SpendableOutputDescriptor> {
		let inner_val = &self.inner.descriptor;
		std::sync::Arc::new(crate::lightning::sign::SpendableOutputDescriptor { inner: Clone::clone(inner_val) })
	}
	/// The channel this output belongs to.
	///
	/// Will be `None` if no `channel_id` was given to [`OutputSweeper::track_spendable_outputs`]
	pub fn get_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		let inner_val = &self.inner.channel_id;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: Clone::clone(inner_val) }))
	}
	/// The current status of the output spend.
	pub fn get_status(&self) -> std::sync::Arc<crate::lightning::util::sweep::OutputSpendStatus> {
		let inner_val = &self.inner.status;
		std::sync::Arc::new(crate::lightning::util::sweep::OutputSpendStatus { inner: Clone::clone(inner_val) })
	}
}

/// The current status of the output spend.
#[derive(uniffi::Object)]
pub struct OutputSpendStatus {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::sweep::OutputSpendStatus,
}
#[uniffi::export]
impl OutputSpendStatus {
	/// Serialize the OutputSpendStatus object into a byte array which can be read by OutputSpendStatus::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a OutputSpendStatus from a byte array, created by OutputSpendStatus::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::util::sweep::OutputSpendStatus as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OutputSpendStatus { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
