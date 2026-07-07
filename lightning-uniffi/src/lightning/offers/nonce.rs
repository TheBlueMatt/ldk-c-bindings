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
pub struct Nonce {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::nonce::Nonce>,
}
#[uniffi::export]
impl Nonce {
	/// Serialize the Nonce object into a byte array which can be read by Nonce::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Nonce from a byte array, created by Nonce::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::offers::nonce::Nonce as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Nonce { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a `Nonce` from the given [`EntropySource`].
	#[uniffi::constructor]
	pub fn from_entropy_source(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::offers::nonce::Nonce>::from_entropy_source(std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns a slice of the underlying bytes of size [`Nonce::LENGTH`].
	pub fn as_slice(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_slice();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
}
