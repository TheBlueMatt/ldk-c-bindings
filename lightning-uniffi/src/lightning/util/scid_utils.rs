// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for creating and parsing short channel ids.

/// A `short_channel_id` construction error
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum ShortChannelIdError {
	/// Block height too high
	BlockOverflow,
	/// Tx index too high
	TxIndexOverflow,
	/// Vout index too high
	VoutIndexOverflow,
}
impl ShortChannelIdError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::scid_utils::ShortChannelIdError) -> Self {
		match native {
			lightning::util::scid_utils::ShortChannelIdError::BlockOverflow => ShortChannelIdError::BlockOverflow,
			lightning::util::scid_utils::ShortChannelIdError::TxIndexOverflow => ShortChannelIdError::TxIndexOverflow,
			lightning::util::scid_utils::ShortChannelIdError::VoutIndexOverflow => ShortChannelIdError::VoutIndexOverflow,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ShortChannelIdError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::util::scid_utils::ShortChannelIdError {
		match self {
			ShortChannelIdError::BlockOverflow => lightning::util::scid_utils::ShortChannelIdError::BlockOverflow,
			ShortChannelIdError::TxIndexOverflow => lightning::util::scid_utils::ShortChannelIdError::TxIndexOverflow,
			ShortChannelIdError::VoutIndexOverflow => lightning::util::scid_utils::ShortChannelIdError::VoutIndexOverflow,
		}
	}
}
impl core::fmt::Display for ShortChannelIdError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			ShortChannelIdError::BlockOverflow { .. } => "BlockOverflow",
			ShortChannelIdError::TxIndexOverflow { .. } => "TxIndexOverflow",
			ShortChannelIdError::VoutIndexOverflow { .. } => "VoutIndexOverflow",
		})
	}
}
impl std::error::Error for ShortChannelIdError {}

/// Extracts the block height (most significant 3-bytes) from the `short_channel_id`
#[uniffi::export]
pub fn block_from_scid(short_channel_id: u64) -> u32 {
	let mut ret = lightning::util::scid_utils::block_from_scid(short_channel_id);
	ret
}

/// Extracts the tx index (bytes [2..4]) from the `short_channel_id`
#[uniffi::export]
pub fn tx_index_from_scid(short_channel_id: u64) -> u32 {
	let mut ret = lightning::util::scid_utils::tx_index_from_scid(short_channel_id);
	ret
}

/// Extracts the vout (bytes [0..2]) from the `short_channel_id`
#[uniffi::export]
pub fn vout_from_scid(short_channel_id: u64) -> u16 {
	let mut ret = lightning::util::scid_utils::vout_from_scid(short_channel_id);
	ret
}

/// Constructs a `short_channel_id` using the components pieces. Results in an error
/// if the block height, tx index, or vout index overflow the maximum sizes.
#[uniffi::export]
pub fn scid_from_parts(block: u64, tx_index: u64, vout_index: u64) -> Result<u64, crate::lightning::util::scid_utils::ShortChannelIdError> {
	let mut ret = lightning::util::scid_utils::scid_from_parts(block, tx_index, vout_index);
	match ret {
		Ok(res) => Ok(res),
		Err(e) => Err(crate::lightning::util::scid_utils::ShortChannelIdError::from_native(&e)),
	}
}

/// Maximum block height that can be used in a `short_channel_id`. This
/// value is based on the 3-bytes available for block height.
///
/// (The native constant `lightning::util::scid_utils::MAX_SCID_BLOCK`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_scid_block() -> u64 {
	let mut ret = lightning::util::scid_utils::MAX_SCID_BLOCK;
	ret
}

/// Maximum transaction index that can be used in a `short_channel_id`.
/// This value is based on the 3-bytes available for tx index.
///
/// (The native constant `lightning::util::scid_utils::MAX_SCID_TX_INDEX`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_scid_tx_index() -> u64 {
	let mut ret = lightning::util::scid_utils::MAX_SCID_TX_INDEX;
	ret
}

/// Maximum vout index that can be used in a `short_channel_id`. This
/// value is based on the 2-bytes available for the vout index.
///
/// (The native constant `lightning::util::scid_utils::MAX_SCID_VOUT_INDEX`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_scid_vout_index() -> u64 {
	let mut ret = lightning::util::scid_utils::MAX_SCID_VOUT_INDEX;
	ret
}
