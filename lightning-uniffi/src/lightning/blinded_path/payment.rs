// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and methods for constructing [`BlindedPaymentPath`]s to send a payment over.

/// Information needed to route a payment across a [`BlindedPaymentPath`].
#[derive(uniffi::Object)]
pub struct BlindedPayInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::BlindedPayInfo,
}
#[uniffi::export]
impl BlindedPayInfo {
	/// Serialize the BlindedPayInfo object into a byte array which can be read by BlindedPayInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a BlindedPayInfo from a byte array, created by BlindedPayInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::BlindedPayInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedPayInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Base fee charged (in millisatoshi) for the entire blinded path.
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_val = &self.inner.fee_base_msat;
		*inner_val
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for the entire blinded path
	/// (i.e., 10,000 is 1%).
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_val = &self.inner.fee_proportional_millionths;
		*inner_val
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for the entire blinded
	/// path.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_val = &self.inner.cltv_expiry_delta;
		*inner_val
	}
	/// The minimum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_minimum_msat;
		*inner_val
	}
	/// The maximum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_maximum_msat;
		*inner_val
	}
}

/// A blinded path to be used for sending or receiving a payment, hiding the identity of the
/// recipient.
#[derive(uniffi::Object)]
pub struct BlindedPaymentPath {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::BlindedPaymentPath,
}
#[uniffi::export]
impl BlindedPaymentPath {
	/// The [`BlindedPayInfo`] used to pay this blinded path.
	pub fn get_payinfo(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPayInfo> {
		let inner_val = &self.inner.payinfo;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPayInfo { inner: Clone::clone(inner_val) })
	}
	/// The [`IntroductionNode`] of the blinded path.
	pub fn introduction_node(&self) -> crate::lightning::blinded_path::IntroductionNode {
		let mut ret = self.inner.introduction_node();
		crate::lightning::blinded_path::IntroductionNode::from_native(ret)
	}
	/// Used by the [`IntroductionNode`] to decrypt its [`encrypted_payload`] to forward the payment.
	///
	/// [`encrypted_payload`]: BlindedHop::encrypted_payload
	pub fn blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.blinding_point();
		ret
	}
	/// Builds a new [`BlindedPaymentPath`] from its constituent parts.
	///
	/// Useful when reconstructing a blinded path from previously serialized components.
	///
	/// Parameters:
	/// * `introduction_node_id`: The public key of the introduction node in the path.
	/// * `blinding_point`: The public key used for blinding the path.
	/// * `blinded_hops`: The encrypted routing information for each hop in the path.
	/// * `payinfo`: The [`BlindedPayInfo`] for the blinded path.
	#[uniffi::constructor]
	pub fn from_blinded_path_and_payinfo(introduction_node_id: bitcoin::secp256k1::PublicKey, blinding_point: bitcoin::secp256k1::PublicKey, blinded_hops: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>, payinfo: std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPayInfo>) -> Self {
		let mut ret = <lightning::blinded_path::payment::BlindedPaymentPath>::from_blinded_path_and_payinfo(introduction_node_id, blinding_point, blinded_hops.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect(), Clone::clone(&payinfo.inner));
		Self { inner: ret }
	}
}

/// An intermediate node, its outbound channel, and relay parameters.
#[derive(uniffi::Object)]
pub struct PaymentForwardNode {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::PaymentForwardNode,
}
#[uniffi::export]
impl PaymentForwardNode {
	/// Constructs a new PaymentForwardNode given each field
	#[uniffi::constructor]
	pub fn new(tlvs_arg: std::sync::Arc<crate::lightning::blinded_path::payment::ForwardTlvs>, node_id_arg: bitcoin::secp256k1::PublicKey, htlc_maximum_msat_arg: u64) -> Self {
		Self { inner: lightning::blinded_path::payment::PaymentForwardNode {
			tlvs: Clone::clone(&tlvs_arg.inner),
			node_id: node_id_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
		} }
	}
	/// The TLVs for this node's [`BlindedHop`], where the fee parameters contained within are also
	/// used for [`BlindedPayInfo`] construction.
	pub fn get_tlvs(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::ForwardTlvs> {
		let inner_val = &self.inner.tlvs;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::ForwardTlvs { inner: Clone::clone(inner_val) })
	}
	/// This node's pubkey.
	pub fn get_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.node_id;
		Clone::clone(inner_val)
	}
	/// The maximum value, in msat, that may be accepted by this node.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_maximum_msat;
		*inner_val
	}
}

/// Data to construct a [`BlindedHop`] for forwarding a payment.
#[derive(uniffi::Object)]
pub struct ForwardTlvs {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::ForwardTlvs,
}
#[uniffi::export]
impl ForwardTlvs {
	/// Serialize the ForwardTlvs object into a byte array which can be read by ForwardTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// The short channel id this payment should be forwarded out over.
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_val = &self.inner.short_channel_id;
		*inner_val
	}
	/// Payment parameters for relaying over [`Self::short_channel_id`].
	pub fn get_payment_relay(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay> {
		let inner_val = &self.inner.payment_relay;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentRelay { inner: Clone::clone(inner_val) })
	}
	/// Payment constraints for relaying over [`Self::short_channel_id`].
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_val = &self.inner.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: Clone::clone(inner_val) })
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_val = &self.inner.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
}

/// Data to construct a [`BlindedHop`] for forwarding a Trampoline payment.
#[derive(uniffi::Object)]
pub struct TrampolineForwardTlvs {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::TrampolineForwardTlvs,
}
#[uniffi::export]
impl TrampolineForwardTlvs {
	/// Serialize the TrampolineForwardTlvs object into a byte array which can be read by TrampolineForwardTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// The node id to which the trampoline node must find a route.
	pub fn get_next_trampoline(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.next_trampoline;
		Clone::clone(inner_val)
	}
	/// Payment parameters for relaying over [`Self::next_trampoline`].
	pub fn get_payment_relay(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay> {
		let inner_val = &self.inner.payment_relay;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentRelay { inner: Clone::clone(inner_val) })
	}
	/// Payment constraints for relaying over [`Self::next_trampoline`].
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_val = &self.inner.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: Clone::clone(inner_val) })
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_val = &self.inner.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
}

/// Data to construct a [`BlindedHop`] for receiving a payment. This payload is custom to LDK and
/// may not be valid if received by another lightning implementation.
///
/// Can only be constructed by calling [`UnauthenticatedReceiveTlvs::authenticate`].
#[derive(uniffi::Object)]
pub struct ReceiveTlvs {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::ReceiveTlvs,
}
#[uniffi::export]
impl ReceiveTlvs {
	/// Serialize the ReceiveTlvs object into a byte array which can be read by ReceiveTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Returns the underlying TLVs.
	pub fn tlvs(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::UnauthenticatedReceiveTlvs> {
		let mut ret = self.inner.tlvs();
		std::sync::Arc::new(crate::lightning::blinded_path::payment::UnauthenticatedReceiveTlvs { inner: Clone::clone(ret) })
	}
}

/// An unauthenticated [`ReceiveTlvs`].
#[derive(uniffi::Object)]
pub struct UnauthenticatedReceiveTlvs {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::UnauthenticatedReceiveTlvs,
}
#[uniffi::export]
impl UnauthenticatedReceiveTlvs {
	/// Constructs a new UnauthenticatedReceiveTlvs given each field
	#[uniffi::constructor]
	pub fn new(payment_secret_arg: lightning_types::payment::PaymentSecret, payment_constraints_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>, payment_context_arg: crate::lightning::blinded_path::payment::PaymentContext) -> Self {
		Self { inner: lightning::blinded_path::payment::UnauthenticatedReceiveTlvs {
			payment_secret: payment_secret_arg,
			payment_constraints: Clone::clone(&payment_constraints_arg.inner),
			payment_context: payment_context_arg.into_native(),
		} }
	}
	/// Serialize the UnauthenticatedReceiveTlvs object into a byte array which can be read by UnauthenticatedReceiveTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Used to authenticate the sender of a payment to the receiver and tie MPP HTLCs together.
	pub fn get_payment_secret(&self) -> lightning_types::payment::PaymentSecret {
		let inner_val = &self.inner.payment_secret;
		Clone::clone(inner_val)
	}
	/// Constraints for the receiver of this payment.
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_val = &self.inner.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: Clone::clone(inner_val) })
	}
	/// Context for the receiver of this payment.
	pub fn get_payment_context(&self) -> crate::lightning::blinded_path::payment::PaymentContext {
		let inner_val = &self.inner.payment_context;
		crate::lightning::blinded_path::payment::PaymentContext::from_native(inner_val)
	}
}

use crate::lightning::ln::channelmanager::Verification;
/// UnauthenticatedReceiveTlvs can be used directly anywhere an implementation of Verification is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl Verification for UnauthenticatedReceiveTlvs {
	fn hmac_for_offer_payment(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Vec<u8> {
		let mut ret = lightning::ln::channelmanager::Verification::hmac_for_offer_payment(&self.inner, Clone::clone(&nonce.inner), &expanded_key.inner);
		ret.to_vec()
	}
	fn verify_for_offer_payment(&self, hmac: Vec<u8>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<(), crate::LdkError> {
		let mut ret = lightning::ln::channelmanager::Verification::verify_for_offer_payment(&self.inner, TryInto::<[u8; 32]>::try_into(hmac).expect("trait implementations must return the correct number of bytes"), Clone::clone(&nonce.inner), &expanded_key.inner);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// Parameters for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(uniffi::Object)]
pub struct PaymentRelay {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::PaymentRelay,
}
#[uniffi::export]
impl PaymentRelay {
	/// Constructs a new PaymentRelay given each field
	#[uniffi::constructor]
	pub fn new(cltv_expiry_delta_arg: u16, fee_proportional_millionths_arg: u32, fee_base_msat_arg: u32) -> Self {
		Self { inner: lightning::blinded_path::payment::PaymentRelay {
			cltv_expiry_delta: cltv_expiry_delta_arg,
			fee_proportional_millionths: fee_proportional_millionths_arg,
			fee_base_msat: fee_base_msat_arg,
		} }
	}
	/// Serialize the PaymentRelay object into a byte array which can be read by PaymentRelay::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PaymentRelay from a byte array, created by PaymentRelay::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::PaymentRelay as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaymentRelay { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for this [`BlindedHop`].
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_val = &self.inner.cltv_expiry_delta;
		*inner_val
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for relaying a payment over
	/// this [`BlindedHop`], (i.e., 10,000 is 1%).
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_val = &self.inner.fee_proportional_millionths;
		*inner_val
	}
	/// Base fee charged (in millisatoshi) for relaying a payment over this [`BlindedHop`].
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_val = &self.inner.fee_base_msat;
		*inner_val
	}
}

/// Constraints for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(uniffi::Object)]
pub struct PaymentConstraints {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::PaymentConstraints,
}
#[uniffi::export]
impl PaymentConstraints {
	/// Constructs a new PaymentConstraints given each field
	#[uniffi::constructor]
	pub fn new(max_cltv_expiry_arg: u32, htlc_minimum_msat_arg: u64) -> Self {
		Self { inner: lightning::blinded_path::payment::PaymentConstraints {
			max_cltv_expiry: max_cltv_expiry_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
		} }
	}
	/// Serialize the PaymentConstraints object into a byte array which can be read by PaymentConstraints::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PaymentConstraints from a byte array, created by PaymentConstraints::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::PaymentConstraints as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaymentConstraints { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The maximum total CLTV that is acceptable when relaying a payment over this [`BlindedHop`].
	pub fn get_max_cltv_expiry(&self) -> u32 {
		let inner_val = &self.inner.max_cltv_expiry;
		*inner_val
	}
	/// The minimum value, in msat, that may be accepted by the node corresponding to this
	/// [`BlindedHop`].
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_minimum_msat;
		*inner_val
	}
}

/// The context of an inbound payment, which is included in a [`BlindedPaymentPath`] via
/// [`ReceiveTlvs`] and surfaced in [`PaymentPurpose`].
///
/// [`PaymentPurpose`]: crate::events::PaymentPurpose
#[derive(Clone, uniffi::Enum)]
pub enum PaymentContext {
	/// The payment was made for an invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	Bolt12Offer(std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12OfferContext>),
	/// The payment was made for a static invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	AsyncBolt12Offer(std::sync::Arc<crate::lightning::blinded_path::payment::AsyncBolt12OfferContext>),
	/// The payment was made for an invoice sent for a BOLT 12 [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Bolt12Refund(std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12RefundContext>),
}
impl PaymentContext {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::payment::PaymentContext) -> Self {
		match native {
			lightning::blinded_path::payment::PaymentContext::Bolt12Offer(orig_a, ..) => PaymentContext::Bolt12Offer(std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12OfferContext { inner: Clone::clone(orig_a) })),
			lightning::blinded_path::payment::PaymentContext::AsyncBolt12Offer(orig_a, ..) => PaymentContext::AsyncBolt12Offer(std::sync::Arc::new(crate::lightning::blinded_path::payment::AsyncBolt12OfferContext { inner: Clone::clone(orig_a) })),
			lightning::blinded_path::payment::PaymentContext::Bolt12Refund(orig_a, ..) => PaymentContext::Bolt12Refund(std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12RefundContext { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaymentContext are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::payment::PaymentContext {
		match self {
			PaymentContext::Bolt12Offer(orig_a) => lightning::blinded_path::payment::PaymentContext::Bolt12Offer(Clone::clone(&orig_a.inner)),
			PaymentContext::AsyncBolt12Offer(orig_a) => lightning::blinded_path::payment::PaymentContext::AsyncBolt12Offer(Clone::clone(&orig_a.inner)),
			PaymentContext::Bolt12Refund(orig_a) => lightning::blinded_path::payment::PaymentContext::Bolt12Refund(Clone::clone(&orig_a.inner)),
		}
	}
}

/// The context of a payment made for an invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
pub struct Bolt12OfferContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::Bolt12OfferContext,
}
#[uniffi::export]
impl Bolt12OfferContext {
	/// Constructs a new Bolt12OfferContext given each field
	#[uniffi::constructor]
	pub fn new(offer_id_arg: std::sync::Arc<crate::lightning::offers::offer::OfferId>, invoice_request_arg: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields>) -> Self {
		Self { inner: lightning::blinded_path::payment::Bolt12OfferContext {
			offer_id: Clone::clone(&offer_id_arg.inner),
			invoice_request: Clone::clone(&invoice_request_arg.inner),
		} }
	}
	/// Serialize the Bolt12OfferContext object into a byte array which can be read by Bolt12OfferContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a Bolt12OfferContext from a byte array, created by Bolt12OfferContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::Bolt12OfferContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt12OfferContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The identifier of the [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn get_offer_id(&self) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
		let inner_val = &self.inner.offer_id;
		std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: Clone::clone(inner_val) })
	}
	/// Fields from an [`InvoiceRequest`] sent for a [`Bolt12Invoice`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn get_invoice_request(&self) -> std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields> {
		let inner_val = &self.inner.invoice_request;
		std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequestFields { inner: Clone::clone(inner_val) })
	}
}

/// The context of a payment made for a static invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
pub struct AsyncBolt12OfferContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::AsyncBolt12OfferContext,
}
#[uniffi::export]
impl AsyncBolt12OfferContext {
	/// Constructs a new AsyncBolt12OfferContext given each field
	#[uniffi::constructor]
	pub fn new(offer_nonce_arg: std::sync::Arc<crate::lightning::offers::nonce::Nonce>) -> Self {
		Self { inner: lightning::blinded_path::payment::AsyncBolt12OfferContext {
			offer_nonce: Clone::clone(&offer_nonce_arg.inner),
		} }
	}
	/// Serialize the AsyncBolt12OfferContext object into a byte array which can be read by AsyncBolt12OfferContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a AsyncBolt12OfferContext from a byte array, created by AsyncBolt12OfferContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::AsyncBolt12OfferContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(AsyncBolt12OfferContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The [`Nonce`] used to verify that an inbound [`InvoiceRequest`] corresponds to this static
	/// invoice's offer.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub fn get_offer_nonce(&self) -> std::sync::Arc<crate::lightning::offers::nonce::Nonce> {
		let inner_val = &self.inner.offer_nonce;
		std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: Clone::clone(inner_val) })
	}
}

/// The context of a payment made for an invoice sent for a BOLT 12 [`Refund`].
///
/// [`Refund`]: crate::offers::refund::Refund
#[derive(uniffi::Object)]
pub struct Bolt12RefundContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::payment::Bolt12RefundContext,
}
#[uniffi::export]
impl Bolt12RefundContext {
	/// Serialize the Bolt12RefundContext object into a byte array which can be read by Bolt12RefundContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a Bolt12RefundContext from a byte array, created by Bolt12RefundContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::Bolt12RefundContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt12RefundContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
