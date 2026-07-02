// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Abstractions for scripts used in the Lightning Network.

/// A script pubkey for shutting down a channel as defined by [BOLT #2].
///
/// [BOLT #2]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md
#[derive(uniffi::Object)]
pub struct ShutdownScript {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::script::ShutdownScript>,
}
#[uniffi::export]
impl ShutdownScript {
	/// Serialize the ShutdownScript object into a byte array which can be read by ShutdownScript::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ShutdownScript from a byte array, created by ShutdownScript::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::script::ShutdownScript as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ShutdownScript { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Converts the shutdown script into the underlying [`ScriptBuf`].
	pub fn into_inner(&self) -> bitcoin::script::ScriptBuf {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_inner();
		ret
	}
}

/// An error occurring when converting from [`ScriptBuf`] to [`ShutdownScript`].
#[derive(uniffi::Object)]
pub struct InvalidShutdownScript {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::script::InvalidShutdownScript>,
}
#[uniffi::export]
impl InvalidShutdownScript {
	/// Constructs a new InvalidShutdownScript given each field
	#[uniffi::constructor]
	pub fn new(script_arg: bitcoin::script::ScriptBuf) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::script::InvalidShutdownScript {
			script: script_arg,
		}) }
	}
	/// The script that did not meet the requirements from [BOLT #2].
	///
	/// [BOLT #2]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md
	pub fn get_script(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.script;
		Clone::clone(inner_val)
	}
	/// The script that did not meet the requirements from [BOLT #2].
	///
	/// [BOLT #2]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md
	pub fn set_script(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().script = val;
	}
}
