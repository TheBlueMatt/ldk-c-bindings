// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Selective disclosure support for BOLT 12 payer proofs.

/// Error during selective disclosure operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum SelectiveDisclosureError {
	/// The omitted markers are not in strict ascending order.
	InvalidOmittedMarkersOrder,
	/// The omitted markers contain an invalid marker (0 or signature type).
	InvalidOmittedMarker,
	/// The nonce_hashes count doesn't match included TLVs.
	LeafHashCountMismatch,
	/// Insufficient missing_hashes to reconstruct the tree.
	InsufficientMissingHashes,
}
impl SelectiveDisclosureError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::selective_disclosure::SelectiveDisclosureError) -> Self {
		match native {
			lightning::offers::selective_disclosure::SelectiveDisclosureError::InvalidOmittedMarkersOrder => SelectiveDisclosureError::InvalidOmittedMarkersOrder,
			lightning::offers::selective_disclosure::SelectiveDisclosureError::InvalidOmittedMarker => SelectiveDisclosureError::InvalidOmittedMarker,
			lightning::offers::selective_disclosure::SelectiveDisclosureError::LeafHashCountMismatch => SelectiveDisclosureError::LeafHashCountMismatch,
			lightning::offers::selective_disclosure::SelectiveDisclosureError::InsufficientMissingHashes => SelectiveDisclosureError::InsufficientMissingHashes,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SelectiveDisclosureError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::offers::selective_disclosure::SelectiveDisclosureError {
		match self {
			SelectiveDisclosureError::InvalidOmittedMarkersOrder => lightning::offers::selective_disclosure::SelectiveDisclosureError::InvalidOmittedMarkersOrder,
			SelectiveDisclosureError::InvalidOmittedMarker => lightning::offers::selective_disclosure::SelectiveDisclosureError::InvalidOmittedMarker,
			SelectiveDisclosureError::LeafHashCountMismatch => lightning::offers::selective_disclosure::SelectiveDisclosureError::LeafHashCountMismatch,
			SelectiveDisclosureError::InsufficientMissingHashes => lightning::offers::selective_disclosure::SelectiveDisclosureError::InsufficientMissingHashes,
		}
	}
}
impl core::fmt::Display for SelectiveDisclosureError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			SelectiveDisclosureError::InvalidOmittedMarkersOrder { .. } => "InvalidOmittedMarkersOrder",
			SelectiveDisclosureError::InvalidOmittedMarker { .. } => "InvalidOmittedMarker",
			SelectiveDisclosureError::LeafHashCountMismatch { .. } => "LeafHashCountMismatch",
			SelectiveDisclosureError::InsufficientMissingHashes { .. } => "InsufficientMissingHashes",
		})
	}
}
impl std::error::Error for SelectiveDisclosureError {}
