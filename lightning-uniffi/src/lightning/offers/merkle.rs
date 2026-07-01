// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Tagged hashes for use in signature calculation and verification.

/// A hash for use in a specific context by tweaking with a context-dependent tag as per [BIP 340]
/// and computed over the merkle root of a TLV stream to sign as defined in [BOLT 12].
///
/// [BIP 340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
/// [BOLT 12]: https://github.com/rustyrussell/lightning-rfc/blob/guilt/offers/12-offer-encoding.md#signature-calculation
#[derive(uniffi::Object)]
pub struct TaggedHash {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::merkle::TaggedHash,
}

/// Error when signing messages.
#[derive(uniffi::Object)]
pub struct SignError {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::merkle::SignError,
}
