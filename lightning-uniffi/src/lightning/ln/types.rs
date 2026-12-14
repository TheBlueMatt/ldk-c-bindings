// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Various wrapper types (most around 32-byte arrays) for use in lightning.

/// A unique 32-byte identifier for a channel.
/// Depending on how the ID is generated, several varieties are distinguished
/// (but all are stored as 32 bytes):
///   _v1_ and _temporary_.
/// A _v1_ channel ID is generated based on funding tx outpoint (txid & index).
/// A _temporary_ ID is generated randomly.
/// (Later revocation-point-based _v2_ is a possibility.)
/// The variety (context) is not stored, it is relevant only at creation.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct ChannelId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::types::ChannelId>,
}
impl core::fmt::Debug for ChannelId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for ChannelId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelId {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelId {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelId {
	/// Constructs a new ChannelId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::types::ChannelId(
			a_arg.0,
		)) }
	}
	/// Serialize the ChannelId object into a byte array which can be read by ChannelId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelId from a byte array, created by ChannelId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::types::ChannelId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		crate::custom_types::Bytes32(*inner_val)
	}
	pub fn set_a(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().0 = val.0;
	}
	/// Creates a copy of this ChannelId: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create _v1_ channel ID based on a funding TX ID and output index
	#[uniffi::constructor]
	pub fn v1_from_funding_txid(txid: crate::custom_types::Bytes32, output_index: u16) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::v1_from_funding_txid(&(txid.0), output_index);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create _v1_ channel ID from a funding tx outpoint
	#[uniffi::constructor]
	pub fn v1_from_funding_outpoint(outpoint: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::v1_from_funding_outpoint({ let inner_lock = outpoint.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a _temporary_ channel ID randomly, based on an entropy source.
	#[uniffi::constructor]
	pub fn temporary_from_entropy_source(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::temporary_from_entropy_source(&(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Generic constructor; create a new channel ID from the provided data.
	/// Use a more specific `*_from_*` constructor when possible.
	#[uniffi::constructor]
	pub fn from_bytes(data: crate::custom_types::Bytes32) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::from_bytes(data.0);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a channel ID consisting of all-zeros data (e.g. when uninitialized or a placeholder).
	#[uniffi::constructor]
	pub fn new_zero() -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::new_zero();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Check whether ID is consisting of all zeros (uninitialized)
	pub fn is_zero(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_zero();
		ret
	}
	/// Create _v2_ channel ID by concatenating the holder revocation basepoint with the counterparty
	/// revocation basepoint and hashing the result. The basepoints will be concatenated in increasing
	/// sorted order.
	#[uniffi::constructor]
	pub fn v2_from_revocation_basepoints(ours: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, theirs: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::v2_from_revocation_basepoints(&*ours.inner.read().unwrap(), &*theirs.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create temporary _v2_ channel ID by concatenating a zeroed out basepoint with the holder
	/// revocation basepoint and hashing the result.
	#[uniffi::constructor]
	pub fn temporary_v2_from_revocation_basepoint(our_revocation_basepoint: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::temporary_v2_from_revocation_basepoint(&*our_revocation_basepoint.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Indicates whether this is a V2 channel ID for the given local and remote revocation basepoints.
	pub fn is_v2_channel_id(&self, ours: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, theirs: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_v2_channel_id(&*ours.inner.read().unwrap(), &*theirs.inner.read().unwrap());
		ret
	}
}
