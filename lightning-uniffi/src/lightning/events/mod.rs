// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Events are returned from various bits in the library which indicate some action must be taken
//! by the client.
//!
//! Because we don't have a built-in runtime, it's up to the client to call events at a time in the
//! future, as well as generate and broadcast funding transactions handle payment preimages and a
//! few other things.
pub mod bump_transaction;

/// `FundingInfo` holds information about a channel's funding transaction.
///
/// When LDK is set to manual propagation of the funding transaction
/// (via [`ChannelManager::unsafe_manual_funding_transaction_generated`),
/// LDK does not have the full transaction data. Instead, the `OutPoint`
/// for the funding is provided here.
///
/// [`ChannelManager::unsafe_manual_funding_transaction_generated`]: crate::ln::channelmanager::ChannelManager::unsafe_manual_funding_transaction_generated
#[derive(uniffi::Object)]
pub struct FundingInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::FundingInfo,
}
#[uniffi::export]
impl FundingInfo {
	/// Serialize the FundingInfo object into a byte array which can be read by FundingInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a FundingInfo from a byte array, created by FundingInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::FundingInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(FundingInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Some information provided on receipt of payment depends on whether the payment received is a
/// spontaneous payment or a \"conventional\" lightning payment that's paying an invoice.
#[derive(uniffi::Object)]
pub struct PaymentPurpose {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::PaymentPurpose,
}
#[uniffi::export]
impl PaymentPurpose {
	/// Serialize the PaymentPurpose object into a byte array which can be read by PaymentPurpose::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PaymentPurpose from a byte array, created by PaymentPurpose::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::PaymentPurpose as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaymentPurpose { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the preimage for this payment, if it is known.
	pub fn preimage(&self) -> Option<lightning_types::payment::PaymentPreimage> {
		let mut ret = self.inner.preimage();
		ret.map(|inner_ret| inner_ret)
	}
}

/// Information about an HTLC that is part of a payment that can be claimed.
#[derive(uniffi::Object)]
pub struct ClaimedHTLC {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::ClaimedHTLC,
}
#[uniffi::export]
impl ClaimedHTLC {
	/// Serialize the ClaimedHTLC object into a byte array which can be read by ClaimedHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ClaimedHTLC from a byte array, created by ClaimedHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::ClaimedHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ClaimedHTLC { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The counterparty of the channel.
	///
	/// This value will always be `None` for objects serialized with LDK versions prior to 0.2 and
	/// `Some` otherwise.
	pub fn get_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_val = &self.inner.counterparty_node_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The `channel_id` of the channel over which the HTLC was received.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_val = &self.inner.channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: Clone::clone(inner_val) })
	}
	/// The block height at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_val = &self.inner.cltv_expiry;
		*inner_val
	}
	/// The amount (in msats) of this part of an MPP.
	pub fn get_value_msat(&self) -> u64 {
		let inner_val = &self.inner.value_msat;
		*inner_val
	}
	/// The extra fee our counterparty skimmed off the top of this HTLC, if any.
	///
	/// This value will always be 0 for [`ClaimedHTLC`]s serialized with LDK versions prior to
	/// 0.0.119.
	pub fn get_counterparty_skimmed_fee_msat(&self) -> u64 {
		let inner_val = &self.inner.counterparty_skimmed_fee_msat;
		*inner_val
	}
}

/// When the payment path failure took place and extra details about it. [`PathFailure::OnPath`] may
/// contain a [`NetworkUpdate`] that needs to be applied to the [`NetworkGraph`].
///
/// [`NetworkUpdate`]: crate::routing::gossip::NetworkUpdate
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
#[derive(uniffi::Object)]
pub struct PathFailure {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::PathFailure,
}
#[uniffi::export]
impl PathFailure {
	/// Serialize the PathFailure object into a byte array which can be read by PathFailure::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}

/// The reason the channel was closed. See individual variants for more details.
#[derive(uniffi::Object)]
pub struct ClosureReason {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::ClosureReason,
}
#[uniffi::export]
impl ClosureReason {
	/// Serialize the ClosureReason object into a byte array which can be read by ClosureReason::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}

/// The type of HTLC handling performed in [`Event::HTLCHandlingFailed`].
#[derive(uniffi::Object)]
pub struct HTLCHandlingFailureType {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::HTLCHandlingFailureType,
}
#[uniffi::export]
impl HTLCHandlingFailureType {
	/// Serialize the HTLCHandlingFailureType object into a byte array which can be read by HTLCHandlingFailureType::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}

/// The reason for HTLC failures in [`Event::HTLCHandlingFailed`].
#[derive(uniffi::Object)]
pub struct HTLCHandlingFailureReason {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::HTLCHandlingFailureReason,
}
#[uniffi::export]
impl HTLCHandlingFailureReason {
	/// Serialize the HTLCHandlingFailureReason object into a byte array which can be read by HTLCHandlingFailureReason::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HTLCHandlingFailureReason from a byte array, created by HTLCHandlingFailureReason::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::HTLCHandlingFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HTLCHandlingFailureReason { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// The reason the payment failed. Used in [`Event::PaymentFailed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PaymentFailureReason {
	/// The intended recipient rejected our payment.
	///
	/// Also used for [`UnknownRequiredFeatures`] and [`InvoiceRequestRejected`] when downgrading to
	/// version prior to 0.0.124.
	///
	/// [`UnknownRequiredFeatures`]: Self::UnknownRequiredFeatures
	/// [`InvoiceRequestRejected`]: Self::InvoiceRequestRejected
	RecipientRejected,
	/// The user chose to abandon this payment by calling [`ChannelManager::abandon_payment`].
	///
	/// [`ChannelManager::abandon_payment`]: crate::ln::channelmanager::ChannelManager::abandon_payment
	UserAbandoned,
	///We exhausted all of our retry attempts while trying to send the payment, or we
	///exhausted the [`Retry::Timeout`] if the user set one.
	/// If at any point a retry attempt failed while being forwarded along the path, an [`Event::PaymentPathFailed`] will
	/// have come before this.
	///
	///[`Retry::Timeout`]: crate::ln::channelmanager::Retry::Timeout
	RetriesExhausted,
	/// Either the BOLT 12 invoice was expired by the time we received it or the payment expired while
	/// retrying based on the provided [`PaymentParameters::expiry_time`].
	///
	/// Also used for [`InvoiceRequestExpired`] when downgrading to version prior to 0.0.124.
	///
	/// [`PaymentParameters::expiry_time`]: crate::routing::router::PaymentParameters::expiry_time
	/// [`InvoiceRequestExpired`]: Self::InvoiceRequestExpired
	PaymentExpired,
	/// We failed to find a route while sending or retrying the payment.
	///
	/// Note that this generally indicates that we've exhausted the available set of possible
	/// routes - we tried the payment over a few routes but were not able to find any further
	/// candidate routes beyond those.
	///
	/// Also used for [`BlindedPathCreationFailed`] when downgrading to versions prior to 0.0.124.
	///
	/// [`BlindedPathCreationFailed`]: Self::BlindedPathCreationFailed
	RouteNotFound,
	/// This error should generally never happen. This likely means that there is a problem with
	/// your router.
	UnexpectedError,
	/// An invoice was received that required unknown features.
	UnknownRequiredFeatures,
	/// A [`Bolt12Invoice`] was not received in a reasonable amount of time.
	InvoiceRequestExpired,
	/// An [`InvoiceRequest`] for the payment was rejected by the recipient.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	InvoiceRequestRejected,
	/// Failed to create a blinded path back to ourselves.
	/// We attempted to initiate payment to a static invoice but failed to create a reply path for our
	/// [`HeldHtlcAvailable`] message.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	BlindedPathCreationFailed,
}
impl PaymentFailureReason {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::PaymentFailureReason) -> Self {
		match native {
			lightning::events::PaymentFailureReason::RecipientRejected => PaymentFailureReason::RecipientRejected,
			lightning::events::PaymentFailureReason::UserAbandoned => PaymentFailureReason::UserAbandoned,
			lightning::events::PaymentFailureReason::RetriesExhausted => PaymentFailureReason::RetriesExhausted,
			lightning::events::PaymentFailureReason::PaymentExpired => PaymentFailureReason::PaymentExpired,
			lightning::events::PaymentFailureReason::RouteNotFound => PaymentFailureReason::RouteNotFound,
			lightning::events::PaymentFailureReason::UnexpectedError => PaymentFailureReason::UnexpectedError,
			lightning::events::PaymentFailureReason::UnknownRequiredFeatures => PaymentFailureReason::UnknownRequiredFeatures,
			lightning::events::PaymentFailureReason::InvoiceRequestExpired => PaymentFailureReason::InvoiceRequestExpired,
			lightning::events::PaymentFailureReason::InvoiceRequestRejected => PaymentFailureReason::InvoiceRequestRejected,
			lightning::events::PaymentFailureReason::BlindedPathCreationFailed => PaymentFailureReason::BlindedPathCreationFailed,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaymentFailureReason are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::events::PaymentFailureReason {
		match self {
			PaymentFailureReason::RecipientRejected => lightning::events::PaymentFailureReason::RecipientRejected,
			PaymentFailureReason::UserAbandoned => lightning::events::PaymentFailureReason::UserAbandoned,
			PaymentFailureReason::RetriesExhausted => lightning::events::PaymentFailureReason::RetriesExhausted,
			PaymentFailureReason::PaymentExpired => lightning::events::PaymentFailureReason::PaymentExpired,
			PaymentFailureReason::RouteNotFound => lightning::events::PaymentFailureReason::RouteNotFound,
			PaymentFailureReason::UnexpectedError => lightning::events::PaymentFailureReason::UnexpectedError,
			PaymentFailureReason::UnknownRequiredFeatures => lightning::events::PaymentFailureReason::UnknownRequiredFeatures,
			PaymentFailureReason::InvoiceRequestExpired => lightning::events::PaymentFailureReason::InvoiceRequestExpired,
			PaymentFailureReason::InvoiceRequestRejected => lightning::events::PaymentFailureReason::InvoiceRequestRejected,
			PaymentFailureReason::BlindedPathCreationFailed => lightning::events::PaymentFailureReason::BlindedPathCreationFailed,
		}
	}
}

/// Used to indicate the kind of funding for this channel by the channel acceptor (us).
///
/// Allows the differentiation between a request for a dual-funded and non-dual-funded channel.
#[derive(uniffi::Object)]
pub struct InboundChannelFunds {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::InboundChannelFunds,
}

/// An Event which you should probably take some action in response to.
///
/// Note that while Writeable and Readable are implemented for Event, you probably shouldn't use
/// them directly as they don't round-trip exactly (for example FundingGenerationReady is never
/// written as it makes no sense to respond to it after reconnecting to peers).
#[derive(uniffi::Object)]
pub struct Event {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::Event,
}
#[uniffi::export]
impl Event {
	/// Serialize the Event object into a byte array which can be read by Event::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}

/// An error type that may be returned to LDK in order to safely abort event handling if it can't
/// currently succeed (e.g., due to a persistence failure).
///
/// Depending on the type, LDK may ensure the event is persisted and will eventually be replayed.
/// Please refer to the documentation of each [`Event`] variant for more details.
#[derive(uniffi::Object)]
pub struct ReplayEvent {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::ReplayEvent,
}

/// The BOLT 12 invoice that was paid, surfaced in [`Event::PaymentSent::bolt12_invoice`].
#[derive(uniffi::Object)]
pub struct PaidBolt12Invoice {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::PaidBolt12Invoice,
}
#[uniffi::export]
impl PaidBolt12Invoice {
	/// Serialize the PaidBolt12Invoice object into a byte array which can be read by PaidBolt12Invoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a PaidBolt12Invoice from a byte array, created by PaidBolt12Invoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::PaidBolt12Invoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaidBolt12Invoice { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
