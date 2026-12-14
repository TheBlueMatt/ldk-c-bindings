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
#[uniffi::export(Debug, Eq)]
pub struct TaggedHash {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::merkle::TaggedHash>,
}
impl core::fmt::Debug for TaggedHash {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TaggedHash {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl TaggedHash {
	/// Creates a copy of this TaggedHash: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the digest to sign.
	pub fn as_digest(&self) -> bitcoin::secp256k1::Message {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_digest();
		Clone::clone(ret)
	}
	/// Returns the tag used in the tagged hash.
	pub fn tag(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tag();
		ret.to_owned()
	}
	/// Returns the merkle root used in the tagged hash.
	pub fn merkle_root(&self) -> bitcoin::hashes::sha256::Hash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.merkle_root();
		ret
	}
}

/// Error when signing messages.
#[derive(Clone, uniffi::Error)]
pub enum SignError {
	/// User-defined error when signing the message.
	Signing,
	/// Error when verifying the produced signature using the given pubkey.
	Verification(crate::Secp256k1Error),
}
impl SignError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::merkle::SignError) -> Self {
		match native {
			lightning::offers::merkle::SignError::Signing => SignError::Signing,
			lightning::offers::merkle::SignError::Verification(orig_a, ..) => SignError::Verification(crate::Secp256k1Error::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SignError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::merkle::SignError {
		match self {
			SignError::Signing => lightning::offers::merkle::SignError::Signing,
			SignError::Verification(orig_a) => lightning::offers::merkle::SignError::Verification(<bitcoin::secp256k1::Error>::from(orig_a.into_native())),
		}
	}
}
impl core::fmt::Display for SignError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			SignError::Signing { .. } => "Signing",
			SignError::Verification { .. } => "Verification",
		})
	}
}
impl core::fmt::Debug for SignError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for SignError {}

/// Verifies the signature with a pubkey over the given message using a tagged hash as the message
/// digest.
#[uniffi::export]
pub fn verify_signature(signature: bitcoin::secp256k1::schnorr::Signature, message: std::sync::Arc<crate::lightning::offers::merkle::TaggedHash>, pubkey: bitcoin::secp256k1::PublicKey) -> Result<(), crate::Secp256k1Error> {
	let mut ret = lightning::offers::merkle::verify_signature(&signature, &*message.inner.read().unwrap(), pubkey);
	match ret {
		Ok(res) => Ok(()),
		Err(e) => Err(crate::Secp256k1Error::from_native(&e)),
	}
}
