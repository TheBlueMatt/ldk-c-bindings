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
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SignError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::merkle::SignError>,
}
// (Raised types must implement Display, which the native type does not)
impl core::fmt::Display for SignError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Debug for SignError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SignError {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SignError {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::offers::merkle::SignError::Signing => "Signing".to_owned(),
			lightning::offers::merkle::SignError::Verification(..) => "Verification".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Constructs a new Signing-variant SignError
	#[uniffi::constructor]
	pub fn signing() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::merkle::SignError::Signing) }
	}
}

/// Verifies the signature with a pubkey over the given message using a tagged hash as the message
/// digest.
#[uniffi::export]
pub fn verify_signature(signature: bitcoin::secp256k1::schnorr::Signature, message: std::sync::Arc<crate::lightning::offers::merkle::TaggedHash>, pubkey: bitcoin::secp256k1::PublicKey) -> Result<(), crate::LdkError> {
	let mut ret = lightning::offers::merkle::verify_signature(&signature, &*message.inner.read().unwrap(), pubkey);
	match ret {
		Ok(res) => Ok(()),
		Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
	}
}
