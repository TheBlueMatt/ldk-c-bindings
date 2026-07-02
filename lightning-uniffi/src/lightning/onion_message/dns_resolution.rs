// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module defines message handling for DNSSEC proof fetching using [bLIP 32].
//!
//! It contains [`DNSResolverMessage`]s as well as a [`DNSResolverMessageHandler`] trait to handle
//! such messages using an [`OnionMessenger`].
//!
//! With the `dnssec` feature enabled, it also contains `OMNameResolver`, which does all the work
//! required to resolve BIP 353 [`HumanReadableName`]s using [bLIP 32] - sending onion messages to
//! a DNS resolver, validating the proofs, and ultimately surfacing validated data back to the
//! caller.
//!
//! [bLIP 32]: https://github.com/lightning/blips/blob/master/blip-0032.md
//! [`OnionMessenger`]: super::messenger::OnionMessenger

/// An enum containing the possible onion messages which are used uses to request and receive
/// DNSSEC proofs.
#[derive(Clone, uniffi::Enum)]
pub enum DNSResolverMessage {
	/// A query requesting a DNSSEC proof
	DNSSECQuery(std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>),
	/// A response containing a DNSSEC proof
	DNSSECProof(std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>),
}
impl DNSResolverMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::dns_resolution::DNSResolverMessage) -> Self {
		match native {
			lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECQuery(orig_a, ..) => DNSResolverMessage::DNSSECQuery(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECQuery { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECProof(orig_a, ..) => DNSResolverMessage::DNSSECProof(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECProof { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of DNSResolverMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::dns_resolution::DNSResolverMessage {
		match self {
			DNSResolverMessage::DNSSECQuery(orig_a) => lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECQuery({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			DNSResolverMessage::DNSSECProof(orig_a) => lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECProof({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// A message which is sent to a DNSSEC prover requesting a DNSSEC proof for the given name.
#[derive(uniffi::Object)]
pub struct DNSSECQuery {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::DNSSECQuery>,
}

/// A message which is sent in response to [`DNSSECQuery`] containing a DNSSEC proof.
#[derive(uniffi::Object)]
pub struct DNSSECProof {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::DNSSECProof>,
}
#[uniffi::export]
impl DNSSECProof {
	/// An [RFC 9102 DNSSEC AuthenticationChain] providing a DNSSEC proof.
	///
	/// [RFC 9102 DNSSEC AuthenticationChain]: https://www.rfc-editor.org/rfc/rfc9102.html#name-dnssec-authentication-chain
	pub fn get_proof(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.proof;
		inner_val.clone()
	}
	/// An [RFC 9102 DNSSEC AuthenticationChain] providing a DNSSEC proof.
	///
	/// [RFC 9102 DNSSEC AuthenticationChain]: https://www.rfc-editor.org/rfc/rfc9102.html#name-dnssec-authentication-chain
	pub fn set_proof(&self, val: Vec<u8>) {
		self.inner.write().unwrap().proof = val;
	}
}

/// A struct containing the two parts of a BIP 353 Human Readable Name - the user and domain parts.
///
/// The `user` and `domain` parts, together, cannot exceed 231 bytes in length, and both must be
/// non-empty.
///
/// If you intend to handle non-ASCII `user` or `domain` parts, you must handle [Homograph Attacks]
/// and do punycode en-/de-coding yourself. This struct will always handle only plain ASCII `user`
/// and `domain` parts.
///
/// This struct can also be used for LN-Address recipients.
///
/// [Homograph Attacks]: https://en.wikipedia.org/wiki/IDN_homograph_attack
#[derive(uniffi::Object)]
pub struct HumanReadableName {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::HumanReadableName>,
}
#[uniffi::export]
impl HumanReadableName {
	/// Serialize the HumanReadableName object into a byte array which can be read by HumanReadableName::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HumanReadableName from a byte array, created by HumanReadableName::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::dns_resolution::HumanReadableName as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HumanReadableName { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Constructs a new [`HumanReadableName`] from the `user` and `domain` parts. See the
	/// struct-level documentation for more on the requirements on each.
	#[uniffi::constructor]
	pub fn new(user: String, domain: String) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::onion_message::dns_resolution::HumanReadableName>::new(&user, &domain);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Constructs a new [`HumanReadableName`] from the standard encoding - `user`@`domain`.
	///
	/// If `user` includes the standard BIP 353 ₿ prefix it is automatically removed as required by
	/// BIP 353.
	#[uniffi::constructor]
	pub fn from_encoded(encoded: String) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::onion_message::dns_resolution::HumanReadableName>::from_encoded(&encoded);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// A stateful resolver which maps BIP 353 Human Readable Names to URIs and BOLT12 [`Offer`]s.
///
/// It does not directly implement [`DNSResolverMessageHandler`] but implements all the core logic
/// which is required in a client which intends to.
///
/// It relies on being made aware of the passage of time with regular calls to
/// [`Self::new_best_block`] in order to time out existing queries. Queries time out after two
/// blocks.
#[derive(uniffi::Object)]
pub struct OMNameResolver {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::OMNameResolver>,
}
#[uniffi::export]
impl OMNameResolver {
	/// Builds a new [`OMNameResolver`].
	#[uniffi::constructor]
	pub fn new(latest_block_time: u32, latest_block_height: u32) -> Self {
		let mut ret = <lightning::onion_message::dns_resolution::OMNameResolver>::new(latest_block_time, latest_block_height);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Builds a new [`OMNameResolver`] which will not validate the time limits on DNSSEC proofs
	/// (for builds without the \"std\" feature and until [`Self::new_best_block`] is called).
	///
	/// If possible, you should prefer [`Self::new`] so that providing stale proofs is not
	/// possible, however in no-std environments where there is some trust in the resolver used and
	/// no time source is available, this may be acceptable.
	///
	/// Note that not calling [`Self::new_best_block`] will result in requests not timing out and
	/// unresolved requests leaking memory. You must instead call
	/// [`Self::expire_pending_resolution`] as unresolved requests expire.
	#[uniffi::constructor]
	pub fn new_without_no_std_expiry_validation() -> Self {
		let mut ret = <lightning::onion_message::dns_resolution::OMNameResolver>::new_without_no_std_expiry_validation();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Informs the [`OMNameResolver`] of the passage of time in the form of a new best Bitcoin
	/// block.
	///
	/// This is used to prune stale requests (by block height) and keep track of the current time
	/// to validate that DNSSEC proofs are current.
	pub fn new_best_block(&self, height: u32, time: u32) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.new_best_block(height, time);
		ret
	}
	/// Removes any pending resolutions for the given `name` and `payment_id`.
	///
	/// Any future calls to [`Self::handle_dnssec_proof_for_offer`] or
	/// [`Self::handle_dnssec_proof_for_uri`] will no longer return a result for the given
	/// resolution.
	pub fn expire_pending_resolution(&self, name: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>, payment_id: lightning::ln::channelmanager::PaymentId) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expire_pending_resolution(&*name.inner.read().unwrap(), payment_id);
		ret
	}
}
