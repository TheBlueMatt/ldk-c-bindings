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
	/// Get the string representation of a ShutdownScript
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	/// Generates a P2WPKH script pubkey from the given [`WPubkeyHash`].
	#[uniffi::constructor]
	pub fn new_p2wpkh(pubkey_hash: bitcoin::WPubkeyHash) -> Self {
		let mut ret = <lightning::ln::script::ShutdownScript>::new_p2wpkh(&pubkey_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Generates a P2WSH script pubkey from the given [`WScriptHash`].
	#[uniffi::constructor]
	pub fn new_p2wsh(script_hash: bitcoin::WScriptHash) -> Self {
		let mut ret = <lightning::ln::script::ShutdownScript>::new_p2wsh(&script_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Generates a witness script pubkey from the given segwit version and program.
	///
	/// Note for version-zero witness scripts you must use [`ShutdownScript::new_p2wpkh`] or
	/// [`ShutdownScript::new_p2wsh`] instead.
	///
	/// # Errors
	///
	/// This function may return an error if `program` is invalid for the segwit `version`.
	#[uniffi::constructor]
	pub fn new_witness_program(witness_program: bitcoin::WitnessProgram) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::script::ShutdownScript>::new_witness_program(&witness_program);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Converts the shutdown script into the underlying [`ScriptBuf`].
	pub fn into_inner(&self) -> bitcoin::script::ScriptBuf {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_inner();
		ret
	}
	/// Returns the [`PublicKey`] used for a P2WPKH shutdown script if constructed directly from it.
	pub fn as_legacy_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_legacy_pubkey();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// Returns whether the shutdown script is compatible with the features as defined by BOLT #2.
	///
	/// Specifically, checks for compliance with feature `option_shutdown_anysegwit` and/or
	/// `option_simple_close`.
	pub fn is_compatible(&self, features: std::sync::Arc<crate::lightning_types::features::InitFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_compatible(&*features.inner.read().unwrap());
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
