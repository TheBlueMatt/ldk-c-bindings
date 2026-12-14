// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! URL utilities for LSPS5 webhook notifications.

/// Represents a parsed URL for LSPS5 webhook notifications.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct LSPSUrl {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::url_utils::LSPSUrl>,
}
impl core::fmt::Debug for LSPSUrl {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPSUrl {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPSUrl {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPSUrl {
	/// Serialize the LSPSUrl object into a byte array which can be read by LSPSUrl::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPSUrl from a byte array, created by LSPSUrl::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps5::url_utils::LSPSUrl as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this LSPSUrl: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Parses a URL string into a URL instance.
	///
	/// # Arguments
	/// * `url_str` - The URL string to parse
	///
	/// # Returns
	/// A Result containing either the parsed URL or an error message.
	#[uniffi::constructor]
	pub fn parse(url_str: String) -> Result<Self, crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError> {
		let mut ret = <lightning_liquidity::lsps5::url_utils::LSPSUrl>::parse(url_str);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&e)),
		}
	}
	/// Returns URL length in bytes.
	pub fn url_length(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.url_length();
		ret as u64
	}
	/// Returns the full URL string.
	pub fn url(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.url();
		ret.to_owned()
	}
}
