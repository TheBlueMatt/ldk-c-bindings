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
pub struct OutPoint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::chain::transaction::OutPoint>,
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
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::chain::transaction::OutPoint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OutPoint { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Get the string representation of a OutPoint
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	/// The referenced transaction's txid.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.txid;
		Clone::clone(inner_val)
	}
	/// The referenced transaction's txid.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// The index of the referenced output in its transaction's vout.
	pub fn get_index(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.index;
		*inner_val
	}
	/// The index of the referenced output in its transaction's vout.
	pub fn set_index(&self, val: u16) {
		self.inner.write().unwrap().index = val;
	}
}
