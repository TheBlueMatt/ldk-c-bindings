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
	Custom(Option<std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents>>),
}
impl ParsedOnionMessageContents {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::packet::ParsedOnionMessageContents<crate::lightning::onion_message::packet::AnyOnionMessageContents>) -> Self {
		match native {
			lightning::onion_message::packet::ParsedOnionMessageContents::Offers(orig_a, ..) => ParsedOnionMessageContents::Offers(crate::lightning::onion_message::offers::OffersMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::AsyncPayments(orig_a, ..) => ParsedOnionMessageContents::AsyncPayments(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::DNSResolver(orig_a, ..) => ParsedOnionMessageContents::DNSResolver(crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(orig_a)),
			lightning::onion_message::packet::ParsedOnionMessageContents::Custom(orig_a, ..) => ParsedOnionMessageContents::Custom(Some(std::sync::Arc::new(Clone::clone(orig_a)))),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ParsedOnionMessageContents are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::packet::ParsedOnionMessageContents<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
		match self {
			ParsedOnionMessageContents::Offers(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::Offers(orig_a.into_native()),
			ParsedOnionMessageContents::AsyncPayments(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::AsyncPayments(orig_a.into_native()),
			ParsedOnionMessageContents::DNSResolver(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::DNSResolver(orig_a.into_native()),
			ParsedOnionMessageContents::Custom(orig_a) => lightning::onion_message::packet::ParsedOnionMessageContents::Custom(orig_a.map(|handle| Clone::clone(&*handle)).unwrap_or_else(|| crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::ReleaseHeldHtlc(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::ReleaseHeldHtlc {}) })) })),
		}
	}
}

/// Serialize the ParsedOnionMessageContents into a byte array which can be read by parsed_onion_message_contents_read
#[uniffi::export]
pub fn parsed_onion_message_contents_write(obj: crate::lightning::onion_message::packet::ParsedOnionMessageContents) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// The given ParsedOnionMessageContents as an implementation of OnionMessageContents (its native implementation of the trait): an
/// [`AnyOnionMessageContents`] holding the value, usable wherever one is expected.
#[uniffi::export]
pub fn parsed_onion_message_contents_as_onion_message_contents(this: crate::lightning::onion_message::packet::ParsedOnionMessageContents) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
	std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::ParsedOnionMessageContents(std::sync::Arc::new(this.into_native())) })
}

/// The contents of an onion message.
///
/// (This is the interface implementations of OnionMessageContents written against these bindings implement. An
/// implementation is wrapped in an [`AnyOnionMessageContents`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyOnionMessageContents`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait OnionMessageContents: Send + Sync {
	/// Returns the TLV type identifying the message contents. MUST be >= 64.
	fn tlv_type(&self) -> u64;
	/// Returns the message type
	fn msg_type(&self) -> String;
	/// Serialize the object into a byte array (its native serialized form)
	fn write(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of OnionMessageContents, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct OnionMessageContentsAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OnionMessageContents>,
}
impl core::fmt::Debug for OnionMessageContentsAdapter {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("OnionMessageContentsAdapter")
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

/// The implementation of OnionMessageContents an [`AnyOnionMessageContents`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`OnionMessageContents`] trait, called through its adapter.
/// This is what native code generic over a OnionMessageContents is instantiated with (through the [`AnyOnionMessageContents`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum OnionMessageContentsImpl {
	/// A native [`lightning::onion_message::async_payments::AsyncPaymentsMessage`]
	AsyncPaymentsMessage(std::sync::Arc<lightning::onion_message::async_payments::AsyncPaymentsMessage>),
	/// A native [`lightning::onion_message::dns_resolution::DNSResolverMessage`]
	DNSResolverMessage(std::sync::Arc<lightning::onion_message::dns_resolution::DNSResolverMessage>),
	/// A [`crate::lightning::onion_message::async_payments::OfferPaths`]
	OfferPaths(std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>),
	/// A native [`lightning::onion_message::offers::OffersMessage`]
	OffersMessage(std::sync::Arc<lightning::onion_message::offers::OffersMessage>),
	/// A native [`lightning::onion_message::packet::ParsedOnionMessageContents`]
	ParsedOnionMessageContents(std::sync::Arc<lightning::onion_message::packet::ParsedOnionMessageContents<crate::lightning::onion_message::packet::AnyOnionMessageContents>>),
	/// A [`crate::lightning::onion_message::async_payments::ReleaseHeldHtlc`]
	ReleaseHeldHtlc(std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>),
	/// A [`crate::lightning::onion_message::async_payments::ServeStaticInvoice`]
	ServeStaticInvoice(std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>),
	/// A (possibly foreign-language) implementation of [`OnionMessageContents`]
	Foreign(OnionMessageContentsAdapter),
}
impl core::fmt::Debug for OnionMessageContentsImpl {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("OnionMessageContentsImpl")
	}
}
impl core::fmt::Debug for AnyOnionMessageContents {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("AnyOnionMessageContents")
	}
}
impl lightning::onion_message::packet::OnionMessageContents for OnionMessageContentsImpl {
	#[inline]
	fn tlv_type(&self) -> u64 {
		match self {
			OnionMessageContentsImpl::AsyncPaymentsMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&**this_impl),
			OnionMessageContentsImpl::DNSResolverMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&**this_impl),
			OnionMessageContentsImpl::OfferPaths(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::OffersMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&**this_impl),
			OnionMessageContentsImpl::ParsedOnionMessageContents(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&**this_impl),
			OnionMessageContentsImpl::ReleaseHeldHtlc(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::ServeStaticInvoice(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::Foreign(this_impl) => lightning::onion_message::packet::OnionMessageContents::tlv_type(this_impl),
		}
	}
	#[inline]
	fn msg_type(&self) -> String {
		match self {
			OnionMessageContentsImpl::AsyncPaymentsMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&**this_impl),
			OnionMessageContentsImpl::DNSResolverMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&**this_impl),
			OnionMessageContentsImpl::OfferPaths(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::OffersMessage(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&**this_impl),
			OnionMessageContentsImpl::ParsedOnionMessageContents(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&**this_impl),
			OnionMessageContentsImpl::ReleaseHeldHtlc(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::ServeStaticInvoice(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(&*this_impl.inner.read().unwrap()),
			OnionMessageContentsImpl::Foreign(this_impl) => lightning::onion_message::packet::OnionMessageContents::msg_type(this_impl),
		}
	}
}
impl lightning::util::ser::Writeable for OnionMessageContentsImpl {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		match self {
			OnionMessageContentsImpl::AsyncPaymentsMessage(this_impl) => lightning::util::ser::Writeable::write(&**this_impl, w),
			OnionMessageContentsImpl::DNSResolverMessage(this_impl) => lightning::util::ser::Writeable::write(&**this_impl, w),
			OnionMessageContentsImpl::OfferPaths(this_impl) => lightning::util::ser::Writeable::write(&*this_impl.inner.read().unwrap(), w),
			OnionMessageContentsImpl::OffersMessage(this_impl) => lightning::util::ser::Writeable::write(&**this_impl, w),
			OnionMessageContentsImpl::ParsedOnionMessageContents(this_impl) => lightning::util::ser::Writeable::write(&**this_impl, w),
			OnionMessageContentsImpl::ReleaseHeldHtlc(this_impl) => lightning::util::ser::Writeable::write(&*this_impl.inner.read().unwrap(), w),
			OnionMessageContentsImpl::ServeStaticInvoice(this_impl) => lightning::util::ser::Writeable::write(&*this_impl.inner.read().unwrap(), w),
			OnionMessageContentsImpl::Foreign(this_impl) => lightning::util::ser::Writeable::write(this_impl, w),
		}
	}
}

/// Some implementation of OnionMessageContents: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`AsyncPaymentsMessage`], [`DNSResolverMessage`], [`OfferPaths`], [`OffersMessage`], [`ParsedOnionMessageContents`], [`ReleaseHeldHtlc`], [`ServeStaticInvoice`]) return this from
/// their `as_onion_message_contents` method (or `{enum}_as_..` function): the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`OnionMessageContents`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyOnionMessageContents` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnyOnionMessageContents` itself right after passing it on. An implementation must not store an
/// `AnyOnionMessageContents` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnyOnionMessageContents` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyOnionMessageContents {
	/// The implementation held
	pub(crate) inner: OnionMessageContentsImpl,
}
impl core::ops::Deref for AnyOnionMessageContents {
	type Target = OnionMessageContentsImpl;
	fn deref(&self) -> &OnionMessageContentsImpl { &self.inner }
}
impl lightning::onion_message::packet::OnionMessageContents for AnyOnionMessageContents {
	#[inline]
	fn tlv_type(&self) -> u64 {
		lightning::onion_message::packet::OnionMessageContents::tlv_type(&self.inner)
	}
	#[inline]
	fn msg_type(&self) -> String {
		lightning::onion_message::packet::OnionMessageContents::msg_type(&self.inner)
	}
}
impl lightning::util::ser::Writeable for AnyOnionMessageContents {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		lightning::util::ser::Writeable::write(&self.inner, w)
	}
}
#[uniffi::export]
impl AnyOnionMessageContents {
	/// Wraps an implementation of the [`OnionMessageContents`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyOnionMessageContents` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn OnionMessageContents>) -> Self {
		Self { inner: OnionMessageContentsImpl::Foreign(OnionMessageContentsAdapter { inner: implementation }) }
	}
	/// Returns the TLV type identifying the message contents. MUST be >= 64.
	pub fn tlv_type(&self) -> u64 {
		let mut ret = lightning::onion_message::packet::OnionMessageContents::tlv_type(&self.inner);
		ret
	}
	/// Returns the message type
	pub fn msg_type(&self) -> String {
		let mut ret = lightning::onion_message::packet::OnionMessageContents::msg_type(&self.inner);
		ret
	}
	/// Serialize the object into a byte array (its native serialized form)
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}
