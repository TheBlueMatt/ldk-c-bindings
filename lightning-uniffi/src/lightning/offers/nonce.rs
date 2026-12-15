// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! A number used only once.

/// A 128-bit number used only once.
///
/// Needed when constructing [`Offer::metadata`] and deriving [`Offer::issuer_signing_pubkey`] from
/// [`ExpandedKey`]. Must not be reused for any other derivation without first hashing.
///
/// [`Offer::metadata`]: crate::offers::offer::Offer::metadata
/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Nonce {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::nonce::Nonce>,
}
impl core::fmt::Debug for Nonce {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Nonce {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Nonce {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Nonce {
	/// Serialize the Nonce object into a byte array which can be read by Nonce::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Nonce from a byte array, created by Nonce::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::nonce::Nonce as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Nonce: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a `Nonce` from the given [`EntropySource`].
	#[uniffi::constructor]
	pub fn from_entropy_source(entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Self {
		let mut ret = <lightning::offers::nonce::Nonce>::from_entropy_source(Clone::clone(&*entropy_source));
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns a slice of the underlying bytes of size [`Nonce::LENGTH`].
	pub fn as_slice(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_slice();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Tries to convert a Bytes into a Nonce (the native type's `TryFrom<&[u8]>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, crate::UnitError> {
		match <lightning::offers::nonce::Nonce as core::convert::TryFrom<&[u8]>>::try_from(&value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Number of bytes in the nonce.
///
/// (The native constant `lightning::offers::nonce::Nonce::LENGTH`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn nonce_length() -> u64 {
	let mut ret = <lightning::offers::nonce::Nonce>::LENGTH;
	ret as u64
}
