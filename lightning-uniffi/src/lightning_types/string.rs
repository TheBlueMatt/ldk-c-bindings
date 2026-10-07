// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for strings.

/// Struct to `Display` fields in a safe way using `PrintableString`
#[derive(uniffi::Object)]
pub struct UntrustedString {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::string::UntrustedString>,
}
#[uniffi::export]
impl UntrustedString {
	/// Constructs a new UntrustedString given each field
	#[uniffi::constructor]
	pub fn new(a_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_types::string::UntrustedString(
			a_arg,
		)) }
	}
	/// Constructs a UntrustedString with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Serialize the UntrustedString object into a byte array which can be read by UntrustedString::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UntrustedString from a byte array, created by UntrustedString::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::string::UntrustedString as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(UntrustedString { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Get the string representation of a UntrustedString
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	pub fn get_a(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.0;
		inner_val.clone()
	}
	pub fn set_a(&self, val: String) {
		self.inner.write().unwrap().0 = val;
	}
}
