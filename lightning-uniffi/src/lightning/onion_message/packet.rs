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
#[uniffi::export(Debug, Eq, Hash)]
pub struct Packet {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::packet::Packet>,
}
impl core::fmt::Debug for Packet {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Packet {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Packet {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Packet {
	/// Constructs a new Packet given each field
	#[uniffi::constructor]
	pub fn new(version_arg: u8, public_key_arg: bitcoin::secp256k1::PublicKey, hop_data_arg: Vec<u8>, hmac_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::packet::Packet {
			version: version_arg,
			public_key: public_key_arg,
			hop_data: hop_data_arg,
			hmac: hmac_arg.0,
		}) }
	}
	/// Serialize the Packet object into a byte array which can be read by Packet::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Packet from a byte array, created by Packet::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::packet::Packet as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Bolt 04 version number
	pub fn get_version(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).version;
		*inner_val
	}
	/// Bolt 04 version number
	pub fn set_version(&self, val: u8) {
		self.inner.write().unwrap().version = val;
	}
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub fn get_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).public_key;
		Clone::clone(inner_val)
	}
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub fn set_public_key(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().public_key = val;
	}
	/// Encrypted payload for the next hop
	pub fn get_hop_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hop_data;
		inner_val.clone()
	}
	/// Encrypted payload for the next hop
	pub fn set_hop_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().hop_data = val;
	}
	/// HMAC to verify the integrity of hop_data
	pub fn get_hmac(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hmac;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// HMAC to verify the integrity of hop_data
	pub fn set_hmac(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().hmac = val.0;
	}
	/// Creates a copy of this Packet: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The contents of an [`OnionMessage`] as read from the wire.
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, uniffi::Enum)]
pub enum ParsedOnionMessageContents {
	/// A message related to BOLT 12 Offers.
	Offers(crate::lightning::onion_message::offers::OffersMessage),
	/// A message related to async payments.
	AsyncPayments(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage),
	/// A message requesting or providing a DNSSEC proof
	DNSResolver(crate::lightning::onion_message::dns_resolution::DNSResolverMessage),
	/// A custom onion message specified by the user.
	Custom(Option<std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>>),
}
impl ParsedOnionMessageContents {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::packet::ParsedOnionMessageContents<crate::lightning::onion_message::packet::OnionMessageContentsAdapter>) -> Self {
		match native {
			lightning::onion_message::packet::ParsedOnionMessageContents::Offers(orig_a, ..) => ParsedOnionMessageContents::Offers(crate::lightning::onion_message::offers::OffersMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::AsyncPayments(orig_a, ..) => ParsedOnionMessageContents::AsyncPayments(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::DNSResolver(orig_a, ..) => ParsedOnionMessageContents::DNSResolver(crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::Custom(orig_a, ..) => ParsedOnionMessageContents::Custom(Some(std::sync::Arc::clone(&orig_a.inner))),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ParsedOnionMessageContents are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::packet::ParsedOnionMessageContents<crate::lightning::onion_message::packet::OnionMessageContentsAdapter> {
		match self {
			ParsedOnionMessageContents::Offers(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::Offers(orig_a.into_native()),
			ParsedOnionMessageContents::AsyncPayments(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::AsyncPayments(orig_a.into_native()),
			ParsedOnionMessageContents::DNSResolver(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::DNSResolver(orig_a.into_native()),
			ParsedOnionMessageContents::Custom(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::Custom(crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: orig_a.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::ReleaseHeldHtlc {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>) }),
		}
	}
}

/// Serialize the ParsedOnionMessageContents into a byte array which can be read by parsed_onion_message_contents_read
#[uniffi::export]
pub fn parsed_onion_message_contents_write(obj: crate::lightning::onion_message::packet::ParsedOnionMessageContents) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

// (Reached by foreign code through the as_onion_message_contents view below)
impl crate::lightning::onion_message::packet::OnionMessageContents for ParsedOnionMessageContents {
	fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&Clone::clone(self).into_native())
	}
	fn tlv_type(&self) -> u64 {
		let mut ret = lightning::onion_message::packet::OnionMessageContents::tlv_type(&Clone::clone(self).into_native());
		ret
	}
	fn msg_type(&self) -> String {
		let mut ret = lightning::onion_message::packet::OnionMessageContents::msg_type(&Clone::clone(self).into_native());
		ret
	}
}

/// The given ParsedOnionMessageContents as an implementation of OnionMessageContents (its native implementation of the trait),
/// usable wherever one is expected. The view's methods are the trait's.
#[uniffi::export]
pub fn parsed_onion_message_contents_as_onion_message_contents(this: crate::lightning::onion_message::packet::ParsedOnionMessageContents) -> std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents> {
	std::sync::Arc::new(this)
}

/// The contents of an onion message.
#[uniffi::export(with_foreign)]
pub trait OnionMessageContents: Send + Sync {
	/// Returns the TLV type identifying the message contents. MUST be >= 64.
	fn tlv_type(&self) -> u64;
	/// Returns the message type
	fn msg_type(&self) -> String;
	/// Serialize the object into a byte array (its native serialized form)
	fn write(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of OnionMessageContents,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct OnionMessageContentsAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OnionMessageContents>,
}
/// Transparent view through which [`OnionMessageContentsAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct OnionMessageContentsAdapterRef(OnionMessageContentsAdapter);
impl core::ops::Deref for OnionMessageContentsAdapter {
	type Target = OnionMessageContentsAdapterRef;
	fn deref(&self) -> &OnionMessageContentsAdapterRef {
		// SAFETY: OnionMessageContentsAdapterRef is a repr(transparent) wrapper around OnionMessageContentsAdapter
		unsafe { &*(self as *const OnionMessageContentsAdapter as *const OnionMessageContentsAdapterRef) }
	}
}
impl Clone for OnionMessageContentsAdapterRef {
	fn clone(&self) -> Self { OnionMessageContentsAdapterRef(self.0.clone()) }
}
impl core::fmt::Debug for OnionMessageContentsAdapter {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("OnionMessageContentsAdapter")
	}
}
impl core::fmt::Debug for OnionMessageContentsAdapterRef {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("OnionMessageContentsAdapter")
	}
}
impl lightning::onion_message::packet::OnionMessageContents for OnionMessageContentsAdapterRef {
	fn tlv_type(&self) -> u64 {
		let mut ret = self.0.inner.tlv_type();
		ret
	}
	fn msg_type(&self) -> String {
		let mut ret = self.0.inner.msg_type();
		ret
	}
}
impl lightning::util::ser::Writeable for OnionMessageContentsAdapterRef {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		w.write_all(&self.0.inner.write())
	}
}
impl lightning::onion_message::packet::OnionMessageContents for OnionMessageContentsAdapter {
	fn tlv_type(&self) -> u64 {
		let mut ret = self.inner.tlv_type();
		ret
	}
	fn msg_type(&self) -> String {
		let mut ret = self.inner.msg_type();
		ret
	}
}
impl lightning::util::ser::Writeable for OnionMessageContentsAdapter {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		w.write_all(&self.inner.write())
	}
}
