// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types describing on-chain transactions.

/// A reference to a transaction output.
///
/// Differs from bitcoin::transaction::OutPoint as the index is a u16 instead of u32
/// due to LN's restrictions on index values. Should reduce (possibly) unsafe conversions this way.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct OutPoint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::transaction::OutPoint>,
}
impl core::fmt::Debug for OutPoint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for OutPoint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OutPoint {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OutPoint {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OutPoint {
	/// Constructs a new OutPoint given each field
	#[uniffi::constructor]
	pub fn new(txid_arg: bitcoin::hash_types::Txid, index_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::chain::transaction::OutPoint {
			txid: txid_arg,
			index: index_arg,
		}) }
	}
	/// Serialize the OutPoint object into a byte array which can be read by OutPoint::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OutPoint from a byte array, created by OutPoint::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::chain::transaction::OutPoint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The referenced transaction's txid.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).txid;
		Clone::clone(inner_val)
	}
	/// The referenced transaction's txid.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// The index of the referenced output in its transaction's vout.
	pub fn get_index(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).index;
		*inner_val
	}
	/// The index of the referenced output in its transaction's vout.
	pub fn set_index(&self, val: u16) {
		self.inner.write().unwrap().index = val;
	}
	/// Creates a copy of this OutPoint: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Converts this OutPoint into the OutPoint field as used by rust-bitcoin
	pub fn into_bitcoin_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_bitcoin_outpoint();
		ret
	}
}
