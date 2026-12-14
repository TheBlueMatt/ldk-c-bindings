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
#[uniffi::export(Display, Eq)]
pub struct ShutdownScript {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::script::ShutdownScript>,
}
impl core::fmt::Display for ShutdownScript {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ShutdownScript {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ShutdownScript {
	/// Serialize the ShutdownScript object into a byte array which can be read by ShutdownScript::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ShutdownScript from a byte array, created by ShutdownScript::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::script::ShutdownScript as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this ShutdownScript: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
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
	/// Generates an `OP_RETURN` script pubkey from the given `data` bytes.
	///
	/// This is only needed and valid for channels supporting `option_simple_close`. Please refer
	/// to [BOLT-2] for more information.
	///
	/// # Errors
	///
	/// This function may return an error if `data` is not [BOLT-2] compliant.
	///
	/// [BOLT-2]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-negotiation-closing_complete-and-closing_sig
	#[uniffi::constructor]
	pub fn new_op_return(data: bitcoin::script::PushBytesBuf) -> Result<Self, std::sync::Arc<crate::lightning::ln::script::InvalidShutdownScript>> {
		let mut ret = <lightning::ln::script::ShutdownScript>::new_op_return(data);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::ln::script::InvalidShutdownScript { inner: std::sync::RwLock::new(e) })),
		}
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
	pub fn new_witness_program(witness_program: bitcoin::WitnessProgram) -> Result<Self, std::sync::Arc<crate::lightning::ln::script::InvalidShutdownScript>> {
		let mut ret = <lightning::ln::script::ShutdownScript>::new_witness_program(&witness_program);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::ln::script::InvalidShutdownScript { inner: std::sync::RwLock::new(e) })),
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
	/// Tries to convert a ScriptBuf into a ShutdownScript (the native type's `TryFrom<ScriptBuf>` implementation)
	#[uniffi::constructor]
	pub fn try_from_script_buf(value: bitcoin::script::ScriptBuf) -> Result<Self, std::sync::Arc<crate::lightning::ln::script::InvalidShutdownScript>> {
		match <lightning::ln::script::ShutdownScript as core::convert::TryFrom<bitcoin::script::ScriptBuf>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::ln::script::InvalidShutdownScript { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Tries to convert a ScriptBuf and a InitFeatures into a ShutdownScript (the native type's `TryFrom<(ScriptBuf, &InitFeatures)>` implementation)
	#[uniffi::constructor]
	pub fn try_from_script_buf_init_features(a: bitcoin::script::ScriptBuf, b: std::sync::Arc<crate::lightning_types::features::InitFeatures>) -> Result<Self, std::sync::Arc<crate::lightning::ln::script::InvalidShutdownScript>> {
		match <lightning::ln::script::ShutdownScript as core::convert::TryFrom<(bitcoin::script::ScriptBuf, &lightning_types::features::InitFeatures)>>::try_from((a, &*b.inner.read().unwrap(),)) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::ln::script::InvalidShutdownScript { inner: std::sync::RwLock::new(e) })),
		}
	}
}

/// An error occurring when converting from [`ScriptBuf`] to [`ShutdownScript`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct InvalidShutdownScript {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::script::InvalidShutdownScript>,
}
// (Raised types must implement Display, which the native type does not)
impl core::fmt::Display for InvalidShutdownScript {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Debug for InvalidShutdownScript {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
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
		let inner_val = &(&*inner_lock).script;
		Clone::clone(inner_val)
	}
	/// The script that did not meet the requirements from [BOLT #2].
	///
	/// [BOLT #2]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md
	pub fn set_script(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().script = val;
	}
	/// Creates a copy of this InvalidShutdownScript: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
