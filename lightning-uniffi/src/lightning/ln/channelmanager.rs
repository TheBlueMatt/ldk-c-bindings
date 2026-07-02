// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! The top-level channel management and payment tracking stuff lives here.
//!
//! The [`ChannelManager`] is the main chunk of logic implementing the lightning protocol and is
//! responsible for tracking which channels are open, HTLCs are in flight and reestablishing those
//! upon reconnect to the relevant peer(s).
//!
//! It does not manage routing logic (see [`Router`] for that) nor does it manage constructing
//! on-chain transactions (it only monitors the chain to watch for any force-closes that might
//! imply it needs to fail HTLCs/payments/channels it manages).

/// Information about where a received HTLC('s onion) has indicated the HTLC should go.
#[derive(uniffi::Object)]
pub struct PendingHTLCRouting {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::PendingHTLCRouting,
}
#[uniffi::export]
impl PendingHTLCRouting {
	/// Serialize the PendingHTLCRouting object into a byte array which can be read by PendingHTLCRouting::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PendingHTLCRouting from a byte array, created by PendingHTLCRouting::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PendingHTLCRouting as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PendingHTLCRouting { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Information used to forward or fail this HTLC that is being forwarded within a blinded path.
#[derive(uniffi::Object)]
pub struct BlindedForward {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::BlindedForward,
}
#[uniffi::export]
impl BlindedForward {
	/// Constructs a new BlindedForward given each field
	#[uniffi::constructor]
	pub fn new(inbound_blinding_point_arg: bitcoin::secp256k1::PublicKey, failure_arg: crate::lightning::ln::channelmanager::BlindedFailure, next_blinding_override_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: lightning::ln::channelmanager::BlindedForward {
			inbound_blinding_point: inbound_blinding_point_arg,
			failure: failure_arg.into_native(),
			next_blinding_override: next_blinding_override_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// Serialize the BlindedForward object into a byte array which can be read by BlindedForward::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a BlindedForward from a byte array, created by BlindedForward::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::BlindedForward as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedForward { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The `blinding_point` that was set in the inbound [`msgs::UpdateAddHTLC`], or in the inbound
	/// onion payload if we're the introduction node. Useful for calculating the next hop's
	/// [`msgs::UpdateAddHTLC::blinding_point`].
	pub fn get_inbound_blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.inbound_blinding_point;
		Clone::clone(inner_val)
	}
	/// If needed, this determines how this HTLC should be failed backwards, based on whether we are
	/// the introduction node.
	pub fn get_failure(&self) -> crate::lightning::ln::channelmanager::BlindedFailure {
		let inner_val = &self.inner.failure;
		crate::lightning::ln::channelmanager::BlindedFailure::from_native(inner_val)
	}
	/// Overrides the next hop's [`msgs::UpdateAddHTLC::blinding_point`]. Set if this HTLC is being
	/// forwarded within a [`BlindedPaymentPath`] that was concatenated to another blinded path that
	/// starts at the next hop.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_val = &self.inner.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
}

/// Information about an incoming HTLC, including the [`PendingHTLCRouting`] describing where it
/// should go next.
#[derive(uniffi::Object)]
pub struct PendingHTLCInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::PendingHTLCInfo,
}
#[uniffi::export]
impl PendingHTLCInfo {
	/// Constructs a new PendingHTLCInfo given each field
	#[uniffi::constructor]
	pub fn new(routing_arg: std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCRouting>, incoming_shared_secret_arg: Vec<u8>, payment_hash_arg: lightning_types::payment::PaymentHash, incoming_amt_msat_arg: Option<u64>, outgoing_amt_msat_arg: u64, outgoing_cltv_value_arg: u32, skimmed_fee_msat_arg: Option<u64>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::ln::channelmanager::PendingHTLCInfo {
			routing: Clone::clone(&routing_arg.inner),
			incoming_shared_secret: incoming_shared_secret_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
			payment_hash: payment_hash_arg,
			incoming_amt_msat: incoming_amt_msat_arg.map(|inner_arg| inner_arg),
			outgoing_amt_msat: outgoing_amt_msat_arg,
			outgoing_cltv_value: outgoing_cltv_value_arg,
			skimmed_fee_msat: skimmed_fee_msat_arg.map(|inner_arg| inner_arg),
		} })
	}
	/// Serialize the PendingHTLCInfo object into a byte array which can be read by PendingHTLCInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PendingHTLCInfo from a byte array, created by PendingHTLCInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PendingHTLCInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PendingHTLCInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Further routing details based on whether the HTLC is being forwarded or received.
	pub fn get_routing(&self) -> std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCRouting> {
		let inner_val = &self.inner.routing;
		std::sync::Arc::new(crate::lightning::ln::channelmanager::PendingHTLCRouting { inner: Clone::clone(inner_val) })
	}
	/// The onion shared secret we build with the sender used to decrypt the onion.
	///
	/// This is later used to encrypt failure packets in the event that the HTLC is failed.
	pub fn get_incoming_shared_secret(&self) -> Vec<u8> {
		let inner_val = &self.inner.incoming_shared_secret;
		inner_val.to_vec()
	}
	/// Hash of the payment preimage, to lock the payment until the receiver releases the preimage.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_val = &self.inner.payment_hash;
		Clone::clone(inner_val)
	}
	/// Amount received in the incoming HTLC.
	///
	/// This field was added in LDK 0.0.113 and will be `None` for objects written by prior
	/// versions.
	pub fn get_incoming_amt_msat(&self) -> Option<u64> {
		let inner_val = &self.inner.incoming_amt_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The amount the sender indicated should be forwarded on to the next hop or amount the sender
	/// intended for us to receive for received payments.
	///
	/// If the received amount is less than this for received payments, an intermediary hop has
	/// attempted to steal some of our funds and we should fail the HTLC (the sender should retry
	/// it along another path).
	///
	/// Because nodes can take less than their required fees, and because senders may wish to
	/// improve their own privacy, this amount may be less than [`Self::incoming_amt_msat`] for
	/// received payments. In such cases, recipients must handle this HTLC as if it had received
	/// [`Self::outgoing_amt_msat`].
	pub fn get_outgoing_amt_msat(&self) -> u64 {
		let inner_val = &self.inner.outgoing_amt_msat;
		*inner_val
	}
	/// The CLTV the sender has indicated we should set on the forwarded HTLC (or has indicated
	/// should have been set on the received HTLC for received payments).
	pub fn get_outgoing_cltv_value(&self) -> u32 {
		let inner_val = &self.inner.outgoing_cltv_value;
		*inner_val
	}
	/// The fee taken for this HTLC in addition to the standard protocol HTLC fees.
	///
	/// If this is a payment for forwarding, this is the fee we are taking before forwarding the
	/// HTLC.
	///
	/// If this is a received payment, this is the fee that our counterparty took.
	///
	/// This is used to allow LSPs to take fees as a part of payments, without the sender having to
	/// shoulder them.
	pub fn get_skimmed_fee_msat(&self) -> Option<u64> {
		let inner_val = &self.inner.skimmed_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
}

/// Whether this blinded HTLC is being failed backwards by the introduction node or a blinded node,
/// which determines the failure message that should be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum BlindedFailure {
	/// This HTLC is being failed backwards by the introduction node, and thus should be failed with
	/// [`msgs::UpdateFailHTLC`] and error code [`LocalHTLCFailureReason::InvalidOnionBlinding`].
	FromIntroductionNode,
	/// This HTLC is being failed backwards by a blinded node within the path, and thus should be
	/// failed with [`msgs::UpdateFailMalformedHTLC`] and error code
	/// [`LocalHTLCFailureReason::InvalidOnionBlinding`].
	FromBlindedNode,
}
impl BlindedFailure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channelmanager::BlindedFailure) -> Self {
		match native {
			lightning::ln::channelmanager::BlindedFailure::FromIntroductionNode => BlindedFailure::FromIntroductionNode,
			lightning::ln::channelmanager::BlindedFailure::FromBlindedNode => BlindedFailure::FromBlindedNode,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of BlindedFailure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::channelmanager::BlindedFailure {
		match self {
			BlindedFailure::FromIntroductionNode => lightning::ln::channelmanager::BlindedFailure::FromIntroductionNode,
			BlindedFailure::FromBlindedNode => lightning::ln::channelmanager::BlindedFailure::FromBlindedNode,
		}
	}
}

/// A trait defining behavior for creating and verifing the HMAC for authenticating a given data.
#[uniffi::export(with_foreign)]
pub trait Verification: Send + Sync {
	/// Constructs an HMAC to include in [`OffersContext`] for the data along with the given
	/// [`Nonce`].
	fn hmac_for_offer_payment(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Vec<u8>;
	/// Authenticates the data using an HMAC and a [`Nonce`] taken from an [`OffersContext`].
	fn verify_for_offer_payment(&self, hmac: Vec<u8>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<(), crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of Verification,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct VerificationAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Verification>,
}
impl lightning::ln::channelmanager::Verification for VerificationAdapter {
	fn hmac_for_offer_payment(&self, nonce: lightning::offers::nonce::Nonce, expanded_key: &lightning::ln::inbound_payment::ExpandedKey) -> [u8; 32] {
		let mut ret = self.inner.hmac_for_offer_payment(std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: nonce }), std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: Clone::clone(expanded_key) }));
		TryInto::<[u8; 32]>::try_into(ret).expect("trait implementations must return the correct number of bytes")
	}
	fn verify_for_offer_payment(&self, hmac: [u8; 32], nonce: lightning::offers::nonce::Nonce, expanded_key: &lightning::ln::inbound_payment::ExpandedKey) -> Result<(), ()> {
		let mut ret = self.inner.verify_for_offer_payment(hmac.to_vec(), std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: nonce }), std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: Clone::clone(expanded_key) }));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// Optional arguments to [`ChannelManager::pay_for_offer`]
///and [`ChannelManager::pay_for_offer_from_human_readable_name`]
/// .
///
/// These fields will often not need to be set, and the provided [`Self::default`] can be used.
#[derive(uniffi::Object)]
pub struct OptionalOfferPaymentParams {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::OptionalOfferPaymentParams,
}
#[uniffi::export]
impl OptionalOfferPaymentParams {
	/// Constructs a new OptionalOfferPaymentParams given each field
	#[uniffi::constructor]
	pub fn new(payer_note_arg: Option<String>, route_params_config_arg: std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig>, retry_strategy_arg: crate::lightning::ln::outbound_payment::Retry) -> Self {
		Self { inner: lightning::ln::channelmanager::OptionalOfferPaymentParams {
			payer_note: payer_note_arg.map(|inner_arg| inner_arg),
			route_params_config: Clone::clone(&route_params_config_arg.inner),
			retry_strategy: retry_strategy_arg.into_native(),
		} }
	}
	/// A note that is communicated to the recipient about this payment via
	/// [`InvoiceRequest::payer_note`].
	pub fn get_payer_note(&self) -> Option<String> {
		let inner_val = &self.inner.payer_note;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// Pathfinding options which tweak how the path is constructed to the recipient.
	pub fn get_route_params_config(&self) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		let inner_val = &self.inner.route_params_config;
		std::sync::Arc::new(crate::lightning::routing::router::RouteParametersConfig { inner: Clone::clone(inner_val) })
	}
	/// The number of tries or time during which we'll retry this payment if some paths to the
	/// recipient fail.
	///
	/// Once the retry limit is reached, further path failures will not be retried and the payment
	/// will ultimately fail once all pending paths have failed (generating an
	/// [`Event::PaymentFailed`]).
	pub fn get_retry_strategy(&self) -> crate::lightning::ln::outbound_payment::Retry {
		let inner_val = &self.inner.retry_strategy;
		crate::lightning::ln::outbound_payment::Retry::from_native(inner_val)
	}
}

/// This enum is used to specify which error data to send to peers when failing back an HTLC
/// using [`ChannelManager::fail_htlc_backwards_with_reason`].
///
/// For more info on failure codes, see <https://github.com/lightning/bolts/blob/master/04-onion-routing.md#failure-messages>.
#[derive(uniffi::Object)]
pub struct FailureCode {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::FailureCode,
}

/// Chain-related parameters used to construct a new `ChannelManager`.
///
/// Typically, the block-specific parameters are derived from the best block hash for the network,
/// as a newly constructed `ChannelManager` will not have created any channels yet. These parameters
/// are not needed when deserializing a previously constructed `ChannelManager`.
#[derive(uniffi::Object)]
pub struct ChainParameters {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::ChainParameters,
}
#[uniffi::export]
impl ChainParameters {
	/// Constructs a new ChainParameters given each field
	#[uniffi::constructor]
	pub fn new(network_arg: bitcoin::network::Network, best_block_arg: std::sync::Arc<crate::lightning::chain::BestBlock>) -> Self {
		Self { inner: lightning::ln::channelmanager::ChainParameters {
			network: network_arg,
			best_block: Clone::clone(&best_block_arg.inner),
		} }
	}
	/// The network for determining the `chain_hash` in Lightning messages.
	pub fn get_network(&self) -> bitcoin::network::Network {
		let inner_val = &self.inner.network;
		Clone::clone(inner_val)
	}
	/// The hash and height of the latest block successfully connected.
	///
	/// Used to track on-chain channel funding outputs and send payments with reliable timelocks.
	pub fn get_best_block(&self) -> std::sync::Arc<crate::lightning::chain::BestBlock> {
		let inner_val = &self.inner.best_block;
		std::sync::Arc::new(crate::lightning::chain::BestBlock { inner: Clone::clone(inner_val) })
	}
}

/// Used by [`ChannelManager::list_recent_payments`] to express the status of recent payments.
/// These include payments that have yet to find a successful path, or have unresolved HTLCs.
#[derive(Clone, uniffi::Enum)]
pub enum RecentPaymentDetails {
	/// When an invoice was requested and thus a payment has not yet been sent.
	AwaitingInvoice {
		/// A user-provided identifier in [`ChannelManager::pay_for_offer`] used to uniquely identify a
		/// payment and ensure idempotency in LDK.
		payment_id: lightning::ln::channelmanager::PaymentId,
	},
	/// When a payment is still being sent and awaiting successful delivery.
	Pending {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that is currently being sent but has yet to be fulfilled or
		/// abandoned.
		payment_hash: lightning_types::payment::PaymentHash,
		/// Total amount (in msat, excluding fees) across all paths for this payment,
		/// not just the amount currently inflight.
		total_msat: u64,
	},
	/// When a pending payment is fulfilled, we continue tracking it until all pending HTLCs have
	/// been resolved. Upon receiving [`Event::PaymentSent`], we delay for a few minutes before the
	/// payment is removed from tracking.
	Fulfilled {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that was claimed. `None` for serializations of [`ChannelManager`]
		/// made before LDK version 0.0.104.
		payment_hash: Option<lightning_types::payment::PaymentHash>,
	},
	/// After a payment's retries are exhausted per the provided [`Retry`], or it is explicitly
	/// abandoned via [`ChannelManager::abandon_payment`], it is marked as abandoned until all
	/// pending HTLCs for this payment resolve and an [`Event::PaymentFailed`] is generated.
	Abandoned {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that we have given up trying to send.
		payment_hash: lightning_types::payment::PaymentHash,
	},
}
impl RecentPaymentDetails {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channelmanager::RecentPaymentDetails) -> Self {
		match native {
			lightning::ln::channelmanager::RecentPaymentDetails::AwaitingInvoice { payment_id, .. } => RecentPaymentDetails::AwaitingInvoice {
				payment_id: Clone::clone(payment_id),
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Pending { payment_id, payment_hash, total_msat, .. } => RecentPaymentDetails::Pending {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
				total_msat: *total_msat,
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Fulfilled { payment_id, payment_hash, .. } => RecentPaymentDetails::Fulfilled {
				payment_id: Clone::clone(payment_id),
				payment_hash: payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Abandoned { payment_id, payment_hash, .. } => RecentPaymentDetails::Abandoned {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of RecentPaymentDetails are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::channelmanager::RecentPaymentDetails {
		match self {
			RecentPaymentDetails::AwaitingInvoice { payment_id, } => lightning::ln::channelmanager::RecentPaymentDetails::AwaitingInvoice {
				payment_id: payment_id,
			},
			RecentPaymentDetails::Pending { payment_id, payment_hash, total_msat, } => lightning::ln::channelmanager::RecentPaymentDetails::Pending {
				payment_id: payment_id,
				payment_hash: payment_hash,
				total_msat: total_msat,
			},
			RecentPaymentDetails::Fulfilled { payment_id, payment_hash, } => lightning::ln::channelmanager::RecentPaymentDetails::Fulfilled {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
			},
			RecentPaymentDetails::Abandoned { payment_id, payment_hash, } => lightning::ln::channelmanager::RecentPaymentDetails::Abandoned {
				payment_id: payment_id,
				payment_hash: payment_hash,
			},
		}
	}
}

/// Route hints used in constructing invoices for [phantom node payents].
///
/// [phantom node payments]: crate::sign::PhantomKeysManager
#[derive(uniffi::Object)]
pub struct PhantomRouteHints {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::PhantomRouteHints,
}
#[uniffi::export]
impl PhantomRouteHints {
	/// Constructs a new PhantomRouteHints given each field
	#[uniffi::constructor]
	pub fn new(channels_arg: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, phantom_scid_arg: u64, real_node_pubkey_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: lightning::ln::channelmanager::PhantomRouteHints {
			channels: channels_arg.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect(),
			phantom_scid: phantom_scid_arg,
			real_node_pubkey: real_node_pubkey_arg,
		} }
	}
	/// Serialize the PhantomRouteHints object into a byte array which can be read by PhantomRouteHints::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PhantomRouteHints from a byte array, created by PhantomRouteHints::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PhantomRouteHints as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PhantomRouteHints { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The list of channels to be included in the invoice route hints.
	pub fn get_channels(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>> {
		let inner_val = &self.inner.channels;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: Clone::clone(inner_val) })).collect()
	}
	/// A fake scid used for representing the phantom node's fake channel in generating the invoice
	/// route hints.
	pub fn get_phantom_scid(&self) -> u64 {
		let inner_val = &self.inner.phantom_scid;
		*inner_val
	}
	/// The pubkey of the real backing node that would ultimately receive the payment.
	pub fn get_real_node_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.real_node_pubkey;
		Clone::clone(inner_val)
	}
}

/// Parameters used with [`create_bolt11_invoice`].
///
/// [`create_bolt11_invoice`]: ChannelManager::create_bolt11_invoice
#[derive(uniffi::Object)]
pub struct Bolt11InvoiceParameters {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::channelmanager::Bolt11InvoiceParameters,
}
#[uniffi::export]
impl Bolt11InvoiceParameters {
	/// Constructs a new Bolt11InvoiceParameters given each field
	#[uniffi::constructor]
	pub fn new(amount_msats_arg: Option<u64>, description_arg: crate::lightning_invoice::Bolt11InvoiceDescription, invoice_expiry_delta_secs_arg: Option<u32>, min_final_cltv_expiry_delta_arg: Option<u16>, payment_hash_arg: Option<lightning_types::payment::PaymentHash>) -> Self {
		Self { inner: lightning::ln::channelmanager::Bolt11InvoiceParameters {
			amount_msats: amount_msats_arg.map(|inner_arg| inner_arg),
			description: description_arg.into_native(),
			invoice_expiry_delta_secs: invoice_expiry_delta_secs_arg.map(|inner_arg| inner_arg),
			min_final_cltv_expiry_delta: min_final_cltv_expiry_delta_arg.map(|inner_arg| inner_arg),
			payment_hash: payment_hash_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// The amount for the invoice, if any.
	pub fn get_amount_msats(&self) -> Option<u64> {
		let inner_val = &self.inner.amount_msats;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The description for what the invoice is for, or hash of such description.
	pub fn get_description(&self) -> crate::lightning_invoice::Bolt11InvoiceDescription {
		let inner_val = &self.inner.description;
		crate::lightning_invoice::Bolt11InvoiceDescription::from_native(inner_val)
	}
	/// The invoice expiration relative to its creation time. If not set, the invoice will expire in
	/// [`DEFAULT_EXPIRY_TIME`] by default.
	///
	/// The creation time used is the duration since the Unix epoch for `std` builds. For non-`std`
	/// builds, the highest block timestamp seen is used instead. In the latter case, use a long
	/// enough expiry to account for the average block time.
	pub fn get_invoice_expiry_delta_secs(&self) -> Option<u32> {
		let inner_val = &self.inner.invoice_expiry_delta_secs;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum `cltv_expiry` for the last HTLC in the route. If not set, will use
	/// [`MIN_FINAL_CLTV_EXPIRY_DELTA`].
	///
	/// If set, must be at least [`MIN_FINAL_CLTV_EXPIRY_DELTA`], and a three-block buffer will be
	/// added as well to allow for up to a few new block confirmations during routing.
	pub fn get_min_final_cltv_expiry_delta(&self) -> Option<u16> {
		let inner_val = &self.inner.min_final_cltv_expiry_delta;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The payment hash used in the invoice. If not set, a payment hash will be generated using a
	/// preimage that can be reproduced by [`ChannelManager`] without storing any state.
	///
	/// Uses the payment hash if set. This may be useful if you're building an on-chain swap or
	/// involving another protocol where the payment hash is also involved outside the scope of
	/// lightning.
	pub fn get_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		let inner_val = &self.inner.payment_hash;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
}
