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
pub struct ChannelId {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::types::ChannelId,
}
#[uniffi::export]
impl ChannelId {
	/// Constructs a new ChannelId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::ln::types::ChannelId(
			a_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		) })
	}
	/// Serialize the ChannelId object into a byte array which can be read by ChannelId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ChannelId from a byte array, created by ChannelId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::types::ChannelId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelId { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	pub fn get_a(&self) -> Vec<u8> {
		let inner_val = &self.inner.0;
		inner_val.to_vec()
	}
	/// Create _v1_ channel ID based on a funding TX ID and output index
	#[uniffi::constructor]
	pub fn v1_from_funding_txid(txid: Vec<u8>, output_index: u16) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::types::ChannelId>::v1_from_funding_txid(&(txid.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), output_index);
		Ok(Self { inner: ret })
	}
	/// Create _v1_ channel ID from a funding tx outpoint
	#[uniffi::constructor]
	pub fn v1_from_funding_outpoint(outpoint: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::v1_from_funding_outpoint(Clone::clone(&outpoint.inner));
		Self { inner: ret }
	}
	/// Generic constructor; create a new channel ID from the provided data.
	/// Use a more specific `*_from_*` constructor when possible.
	#[uniffi::constructor]
	pub fn from_bytes(data: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::types::ChannelId>::from_bytes(data.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?);
		Ok(Self { inner: ret })
	}
	/// Create a channel ID consisting of all-zeros data (e.g. when uninitialized or a placeholder).
	#[uniffi::constructor]
	pub fn new_zero() -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::new_zero();
		Self { inner: ret }
	}
	/// Check whether ID is consisting of all zeros (uninitialized)
	pub fn is_zero(&self) -> bool {
		let mut ret = self.inner.is_zero();
		ret
	}
	/// Create _v2_ channel ID by concatenating the holder revocation basepoint with the counterparty
	/// revocation basepoint and hashing the result. The basepoints will be concatenated in increasing
	/// sorted order.
	#[uniffi::constructor]
	pub fn v2_from_revocation_basepoints(ours: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, theirs: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::v2_from_revocation_basepoints(&ours.inner, &theirs.inner);
		Self { inner: ret }
	}
	/// Create temporary _v2_ channel ID by concatenating a zeroed out basepoint with the holder
	/// revocation basepoint and hashing the result.
	#[uniffi::constructor]
	pub fn temporary_v2_from_revocation_basepoint(our_revocation_basepoint: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> Self {
		let mut ret = <lightning::ln::types::ChannelId>::temporary_v2_from_revocation_basepoint(&our_revocation_basepoint.inner);
		Self { inner: ret }
	}
	/// Indicates whether this is a V2 channel ID for the given local and remote revocation basepoints.
	pub fn is_v2_channel_id(&self, ours: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, theirs: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) -> bool {
		let mut ret = self.inner.is_v2_channel_id(&ours.inner, &theirs.inner);
		ret
	}
}
