// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for creating and parsing short channel ids.

/// A `short_channel_id` construction error
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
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
