// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! A very simple serialization framework which is used to serialize/deserialize messages as well
//! as [`ChannelManager`]s and [`ChannelMonitor`]s.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor

/// Lightning TLV uses a custom variable-length integer called `BigSize`. It is similar to Bitcoin's
/// variable-length integers except that it is serialized in big-endian instead of little-endian.
///
/// Like Bitcoin's variable-length integer, it exhibits ambiguity in that certain values can be
/// encoded in several different ways, which we must check for at deserialization-time. Thus, if
/// you're looking for an example of a variable-length integer to use for your own project, move
/// along, this is a rather poor design.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct BigSize {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::ser::BigSize>,
}
impl core::fmt::Debug for BigSize {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for BigSize {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for BigSize {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl BigSize {
	/// Constructs a new BigSize given each field
	#[uniffi::constructor]
	pub fn new(a_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::ser::BigSize(
			a_arg,
		)) }
	}
	/// Serialize the BigSize object into a byte array which can be read by BigSize::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BigSize from a byte array, created by BigSize::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::ser::BigSize as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		*inner_val
	}
	pub fn set_a(&self, val: u64) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this BigSize: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The lightning protocol uses u16s for lengths in most cases. As our serialization framework
/// primarily targets that, we must as well. However, because we may serialize objects that have
/// more than 65K entries, we need to be able to store larger values. Thus, we define a variable
/// length integer here that is backwards-compatible for values < 0xffff. We treat 0xffff as
/// \"read eight more bytes\".
///
/// To ensure we only have one valid encoding per value, we add 0xffff to values written as eight
/// bytes. Thus, 0xfffe is serialized as 0xfffe, whereas 0xffff is serialized as
/// 0xffff0000000000000000 (i.e. read-eight-bytes then zero).
#[derive(uniffi::Object)]
pub struct CollectionLength {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::ser::CollectionLength>,
}
#[uniffi::export]
impl CollectionLength {
	/// Constructs a new CollectionLength given each field
	#[uniffi::constructor]
	pub fn new(a_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::ser::CollectionLength(
			a_arg,
		)) }
	}
	/// Serialize the CollectionLength object into a byte array which can be read by CollectionLength::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a CollectionLength from a byte array, created by CollectionLength::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::ser::CollectionLength as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		*inner_val
	}
	pub fn set_a(&self, val: u64) {
		self.inner.write().unwrap().0 = val;
	}
}

/// Represents a hostname for serialization purposes.
/// Only the character set and length will be validated.
/// The character set consists of ASCII alphanumeric characters, hyphens, and periods.
/// Its length is guaranteed to be representable by a single byte.
/// This serialization is used by [`BOLT 7`] hostnames.
///
/// [`BOLT 7`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Hostname {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::ser::Hostname>,
}
impl core::fmt::Debug for Hostname {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Hostname {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Hostname {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Hostname {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Hostname {
	/// Serialize the Hostname object into a byte array which can be read by Hostname::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Hostname from a byte array, created by Hostname::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::ser::Hostname as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Hostname: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the length of the hostname.
	pub fn len(&self) -> u8 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.len();
		ret
	}
	/// Tries to convert a Bytes into a Hostname (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, crate::UnitError> {
		match <lightning::util::ser::Hostname as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Tries to convert a String into a Hostname (the native type's `TryFrom<String>` implementation)
	#[uniffi::constructor]
	pub fn try_from_string(value: String) -> Result<Self, crate::UnitError> {
		match <lightning::util::ser::Hostname as core::convert::TryFrom<String>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// The `String` which this Hostname dereferences to (the native type's `Deref`
	/// implementation).
	pub fn as_string(&self) -> String {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::util::ser::Hostname as core::ops::Deref>::deref(&*this_guard);
		ret.clone()
	}
}

/// serialization buffer size
///
/// (The native constant `lightning::util::ser::MAX_BUF_SIZE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_buf_size() -> u64 {
	let mut ret = lightning::util::ser::MAX_BUF_SIZE;
	ret as u64
}
