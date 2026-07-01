// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Structs and enums useful for constructing and reading an onion message packet.

/// Packet of hop data for next peer
#[derive(uniffi::Object)]
pub struct Packet {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::packet::Packet,
}
#[uniffi::export]
impl Packet {
	/// Constructs a new Packet given each field
	#[uniffi::constructor]
	pub fn new(version_arg: u8, public_key_arg: bitcoin::secp256k1::PublicKey, hop_data_arg: Vec<u8>, hmac_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::onion_message::packet::Packet {
			version: version_arg,
			public_key: public_key_arg,
			hop_data: hop_data_arg,
			hmac: hmac_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		} })
	}
	/// Serialize the Packet object into a byte array which can be read by Packet::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a Packet from a byte array, created by Packet::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::packet::Packet as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Packet { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Bolt 04 version number
	pub fn get_version(&self) -> u8 {
		let inner_val = &self.inner.version;
		*inner_val
	}
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub fn get_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.public_key;
		Clone::clone(inner_val)
	}
	/// Encrypted payload for the next hop
	pub fn get_hop_data(&self) -> Vec<u8> {
		let inner_val = &self.inner.hop_data;
		inner_val.clone()
	}
	/// HMAC to verify the integrity of hop_data
	pub fn get_hmac(&self) -> Vec<u8> {
		let inner_val = &self.inner.hmac;
		inner_val.to_vec()
	}
}
