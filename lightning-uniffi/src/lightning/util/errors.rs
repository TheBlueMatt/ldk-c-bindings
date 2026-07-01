// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Error types live here.

/// Indicates an error on the client's part (usually some variant of attempting to use too-low or
/// too-high values)
#[derive(uniffi::Object)]
pub struct APIError {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::errors::APIError,
}
#[uniffi::export]
impl APIError {
	/// Serialize the APIError object into a byte array which can be read by APIError::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}
