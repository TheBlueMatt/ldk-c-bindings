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
#[derive(uniffi::Object)]
pub struct DNSResolverMessage {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::dns_resolution::DNSResolverMessage,
}
#[uniffi::export]
impl DNSResolverMessage {
	/// Serialize the DNSResolverMessage object into a byte array which can be read by DNSResolverMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}

/// A message which is sent to a DNSSEC prover requesting a DNSSEC proof for the given name.
#[derive(uniffi::Object)]
pub struct DNSSECQuery {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::dns_resolution::DNSSECQuery,
}

/// A message which is sent in response to [`DNSSECQuery`] containing a DNSSEC proof.
#[derive(uniffi::Object)]
pub struct DNSSECProof {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::dns_resolution::DNSSECProof,
}
#[uniffi::export]
impl DNSSECProof {
	/// An [RFC 9102 DNSSEC AuthenticationChain] providing a DNSSEC proof.
	///
	/// [RFC 9102 DNSSEC AuthenticationChain]: https://www.rfc-editor.org/rfc/rfc9102.html#name-dnssec-authentication-chain
	pub fn get_proof(&self) -> Vec<u8> {
		let inner_val = &self.inner.proof;
		inner_val.clone()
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
	pub(crate) inner: lightning::onion_message::dns_resolution::HumanReadableName,
}
#[uniffi::export]
impl HumanReadableName {
	/// Serialize the HumanReadableName object into a byte array which can be read by HumanReadableName::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HumanReadableName from a byte array, created by HumanReadableName::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::dns_resolution::HumanReadableName as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HumanReadableName { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
	pub(crate) inner: lightning::onion_message::dns_resolution::OMNameResolver,
}
