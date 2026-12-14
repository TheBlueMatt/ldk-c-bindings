// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains various types which are used to configure or process outbound payments.

/// Strategies available to retry payment path failures.
#[derive(Clone, uniffi::Enum)]
pub enum Retry {
	/// Max number of attempts to retry payment.
	///
	/// Each attempt may be multiple HTLCs along multiple paths if the router decides to split up a
	/// retry, and may retry multiple failed HTLCs at once if they failed around the same time and
	/// were retried along a route from a single call to [`Router::find_route_with_id`].
	Attempts(u32),
	/// Time elapsed before abandoning retries for a payment. At least one attempt at payment is made;
	/// see [`PaymentParameters::expiry_time`] to avoid any attempt at payment after a specific time.
	///
	/// [`PaymentParameters::expiry_time`]: crate::routing::router::PaymentParameters::expiry_time
	Timeout(std::time::Duration),
}
impl Retry {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::outbound_payment::Retry) -> Self {
		match native {
			lightning::ln::outbound_payment::Retry::Attempts(orig_a, ..) => Retry::Attempts(*orig_a),
			lightning::ln::outbound_payment::Retry::Timeout(orig_a, ..) => Retry::Timeout(*orig_a),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Retry are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::outbound_payment::Retry {
		match self {
			Retry::Attempts(orig_a) => lightning::ln::outbound_payment::Retry::Attempts(orig_a),
			Retry::Timeout(orig_a) => lightning::ln::outbound_payment::Retry::Timeout(orig_a),
		}
	}
}

/// Serialize the Retry into a byte array which can be read by retry_read
#[uniffi::export]
pub fn retry_write(obj: crate::lightning::ln::outbound_payment::Retry) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a Retry from a byte array, created by retry_write
#[uniffi::export]
pub fn retry_read(ser: Vec<u8>) -> Result<crate::lightning::ln::outbound_payment::Retry, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::outbound_payment::Retry as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::ln::outbound_payment::Retry::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Indicates an immediate error on [`ChannelManager::send_payment`]. Further errors may be
/// surfaced later via [`Event::PaymentPathFailed`] and [`Event::PaymentFailed`].
///
/// [`ChannelManager::send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum RetryableSendFailure {
	/// The provided [`PaymentParameters::expiry_time`] indicated that the payment has expired or
	/// the BOLT 12 invoice paid to via [`ChannelManager::send_payment_for_bolt12_invoice`] was
	/// expired.
	///
	///Note that this error is *not* caused by [`Retry::Timeout`].
	///
	/// [`PaymentParameters::expiry_time`]: crate::routing::router::PaymentParameters::expiry_time
	/// [`ChannelManager::send_payment_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::send_payment_for_bolt12_invoice
	PaymentExpired,
	/// We were unable to find a route to the destination.
	RouteNotFound,
	/// Indicates that a payment for the provided [`PaymentId`] is already in-flight and has not
	/// yet completed (i.e. generated an [`Event::PaymentSent`] or [`Event::PaymentFailed`]).
	///
	/// [`PaymentId`]: crate::ln::channelmanager::PaymentId
	/// [`Event::PaymentSent`]: crate::events::Event::PaymentSent
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	DuplicatePayment,
	/// The [`RecipientOnionFields::payment_metadata`], [`RecipientOnionFields::custom_tlvs`], or
	/// [`BlindedPaymentPath`]s provided are too large and caused us to exceed the maximum onion
	/// packet size of 1300 bytes.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	OnionPacketSizeExceeded,
}
impl RetryableSendFailure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::outbound_payment::RetryableSendFailure) -> Self {
		match native {
			lightning::ln::outbound_payment::RetryableSendFailure::PaymentExpired => RetryableSendFailure::PaymentExpired,
			lightning::ln::outbound_payment::RetryableSendFailure::RouteNotFound => RetryableSendFailure::RouteNotFound,
			lightning::ln::outbound_payment::RetryableSendFailure::DuplicatePayment => RetryableSendFailure::DuplicatePayment,
			lightning::ln::outbound_payment::RetryableSendFailure::OnionPacketSizeExceeded => RetryableSendFailure::OnionPacketSizeExceeded,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of RetryableSendFailure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::outbound_payment::RetryableSendFailure {
		match self {
			RetryableSendFailure::PaymentExpired => lightning::ln::outbound_payment::RetryableSendFailure::PaymentExpired,
			RetryableSendFailure::RouteNotFound => lightning::ln::outbound_payment::RetryableSendFailure::RouteNotFound,
			RetryableSendFailure::DuplicatePayment => lightning::ln::outbound_payment::RetryableSendFailure::DuplicatePayment,
			RetryableSendFailure::OnionPacketSizeExceeded => lightning::ln::outbound_payment::RetryableSendFailure::OnionPacketSizeExceeded,
		}
	}
}
impl core::fmt::Display for RetryableSendFailure {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			RetryableSendFailure::PaymentExpired { .. } => "PaymentExpired",
			RetryableSendFailure::RouteNotFound { .. } => "RouteNotFound",
			RetryableSendFailure::DuplicatePayment { .. } => "DuplicatePayment",
			RetryableSendFailure::OnionPacketSizeExceeded { .. } => "OnionPacketSizeExceeded",
		})
	}
}
impl std::error::Error for RetryableSendFailure {}

/// An error when attempting to pay a [`Bolt11Invoice`].
///
/// [`Bolt11Invoice`]: lightning_invoice::Bolt11Invoice
#[derive(Clone, uniffi::Error)]
pub enum Bolt11PaymentError {
	/// Incorrect amount was provided to [`ChannelManager::pay_for_bolt11_invoice`].
	///
	/// This happens when the payment amount (either the [`ChannelManager::pay_for_bolt11_invoice`]
	/// `amount` or [`OptionalBolt11PaymentParams::declared_total_mpp_value_msat_override`]) is less than
	/// [`Bolt11Invoice::amount_milli_satoshis`] or the amount set at
	/// [`OptionalBolt11PaymentParams::declared_total_mpp_value_msat_override`] was lower than the
	/// explicit amount provided to [`ChannelManager::pay_for_bolt11_invoice`].
	///
	/// [`Bolt11Invoice`]: lightning_invoice::Bolt11Invoice
	///
	/// (documentation truncated - see the rust-lightning documentation)
	InvalidAmount,
	/// The invoice is for a network other than the one we are operating on.
	UnsupportedChain,
	/// The invoice was valid for the corresponding [`PaymentId`], but sending the payment failed.
	SendingFailed(crate::lightning::ln::outbound_payment::RetryableSendFailure),
}
impl Bolt11PaymentError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::outbound_payment::Bolt11PaymentError) -> Self {
		match native {
			lightning::ln::outbound_payment::Bolt11PaymentError::InvalidAmount => Bolt11PaymentError::InvalidAmount,
			lightning::ln::outbound_payment::Bolt11PaymentError::UnsupportedChain => Bolt11PaymentError::UnsupportedChain,
			lightning::ln::outbound_payment::Bolt11PaymentError::SendingFailed(orig_a, ..) => Bolt11PaymentError::SendingFailed(crate::lightning::ln::outbound_payment::RetryableSendFailure::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt11PaymentError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::outbound_payment::Bolt11PaymentError {
		match self {
			Bolt11PaymentError::InvalidAmount => lightning::ln::outbound_payment::Bolt11PaymentError::InvalidAmount,
			Bolt11PaymentError::UnsupportedChain => lightning::ln::outbound_payment::Bolt11PaymentError::UnsupportedChain,
			Bolt11PaymentError::SendingFailed(orig_a) => lightning::ln::outbound_payment::Bolt11PaymentError::SendingFailed(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for Bolt11PaymentError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			Bolt11PaymentError::InvalidAmount { .. } => "InvalidAmount",
			Bolt11PaymentError::UnsupportedChain { .. } => "UnsupportedChain",
			Bolt11PaymentError::SendingFailed { .. } => "SendingFailed",
		})
	}
}
impl core::fmt::Debug for Bolt11PaymentError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for Bolt11PaymentError {}

/// An error when attempting to pay a [`Bolt12Invoice`].
#[derive(Clone, uniffi::Error)]
pub enum Bolt12PaymentError {
	/// The invoice was not requested.
	UnexpectedInvoice,
	/// Payment for an invoice with the corresponding [`PaymentId`] was already initiated.
	DuplicateInvoice,
	/// The invoice was valid for the corresponding [`PaymentId`], but required unknown features.
	///
	/// Also returned when the invoice contains TLV records with a type above the experimental
	/// invoice range, which are valid per the spec but unknown to this version of LDK, and are
	/// refused for payment.
	UnknownRequiredFeatures,
	/// Incorrect amount was provided to [`ChannelManager::pay_for_bolt12_invoice`].
	///
	/// This occurs when `amount_msats` is zero, exceeds the invoice amount, or is below the
	/// invoice amount on an invoice that does not advertise [`Bolt12InvoiceFeatures`] support
	/// for basic MPP.
	///
	/// [`ChannelManager::pay_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::pay_for_bolt12_invoice
	InvalidAmount,
	/// The invoice is for a chain other than the one we are operating on.
	UnsupportedChain,
	/// The invoice was valid for the corresponding [`PaymentId`], but sending the payment failed.
	SendingFailed(crate::lightning::ln::outbound_payment::RetryableSendFailure),
	/// Failed to create a blinded path back to ourselves.
	///
	/// We attempted to initiate payment to a [`StaticInvoice`] but failed to create a reply path for
	/// our [`HeldHtlcAvailable`] message.
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	BlindedPathCreationFailed,
}
impl Bolt12PaymentError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::outbound_payment::Bolt12PaymentError) -> Self {
		match native {
			lightning::ln::outbound_payment::Bolt12PaymentError::UnexpectedInvoice => Bolt12PaymentError::UnexpectedInvoice,
			lightning::ln::outbound_payment::Bolt12PaymentError::DuplicateInvoice => Bolt12PaymentError::DuplicateInvoice,
			lightning::ln::outbound_payment::Bolt12PaymentError::UnknownRequiredFeatures => Bolt12PaymentError::UnknownRequiredFeatures,
			lightning::ln::outbound_payment::Bolt12PaymentError::InvalidAmount => Bolt12PaymentError::InvalidAmount,
			lightning::ln::outbound_payment::Bolt12PaymentError::UnsupportedChain => Bolt12PaymentError::UnsupportedChain,
			lightning::ln::outbound_payment::Bolt12PaymentError::SendingFailed(orig_a, ..) => Bolt12PaymentError::SendingFailed(crate::lightning::ln::outbound_payment::RetryableSendFailure::from_native(orig_a)),
			lightning::ln::outbound_payment::Bolt12PaymentError::BlindedPathCreationFailed => Bolt12PaymentError::BlindedPathCreationFailed,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt12PaymentError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::outbound_payment::Bolt12PaymentError {
		match self {
			Bolt12PaymentError::UnexpectedInvoice => lightning::ln::outbound_payment::Bolt12PaymentError::UnexpectedInvoice,
			Bolt12PaymentError::DuplicateInvoice => lightning::ln::outbound_payment::Bolt12PaymentError::DuplicateInvoice,
			Bolt12PaymentError::UnknownRequiredFeatures => lightning::ln::outbound_payment::Bolt12PaymentError::UnknownRequiredFeatures,
			Bolt12PaymentError::InvalidAmount => lightning::ln::outbound_payment::Bolt12PaymentError::InvalidAmount,
			Bolt12PaymentError::UnsupportedChain => lightning::ln::outbound_payment::Bolt12PaymentError::UnsupportedChain,
			Bolt12PaymentError::SendingFailed(orig_a) => lightning::ln::outbound_payment::Bolt12PaymentError::SendingFailed(orig_a.into_native()),
			Bolt12PaymentError::BlindedPathCreationFailed => lightning::ln::outbound_payment::Bolt12PaymentError::BlindedPathCreationFailed,
		}
	}
}
impl core::fmt::Display for Bolt12PaymentError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			Bolt12PaymentError::UnexpectedInvoice { .. } => "UnexpectedInvoice",
			Bolt12PaymentError::DuplicateInvoice { .. } => "DuplicateInvoice",
			Bolt12PaymentError::UnknownRequiredFeatures { .. } => "UnknownRequiredFeatures",
			Bolt12PaymentError::InvalidAmount { .. } => "InvalidAmount",
			Bolt12PaymentError::UnsupportedChain { .. } => "UnsupportedChain",
			Bolt12PaymentError::SendingFailed { .. } => "SendingFailed",
			Bolt12PaymentError::BlindedPathCreationFailed { .. } => "BlindedPathCreationFailed",
		})
	}
}
impl core::fmt::Debug for Bolt12PaymentError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for Bolt12PaymentError {}

/// Indicates that we failed to send a payment probe. Further errors may be surfaced later via
/// [`Event::ProbeFailed`].
///
/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
#[derive(Clone, uniffi::Error)]
pub enum ProbeSendFailure {
	/// We were unable to find a route to the destination.
	RouteNotFound,
	/// A parameter which was passed to [`ChannelManager::send_probe`] was invalid, preventing us from
	/// attempting to send the probe at all.
	///
	/// You can freely resend the probe (with the parameter error fixed).
	///
	/// Because the probe failed outright, no payment tracking is done and no
	/// [`Event::ProbeFailed`] events will be generated.
	///
	/// [`ChannelManager::send_probe`]: crate::ln::channelmanager::ChannelManager::send_probe
	/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
	ParameterError(crate::lightning::util::errors::APIError),
	/// Indicates that a payment for the provided [`PaymentId`] is already in-flight and has not
	/// yet completed (i.e. generated an [`Event::ProbeSuccessful`] or [`Event::ProbeFailed`]).
	///
	/// [`PaymentId`]: crate::ln::channelmanager::PaymentId
	/// [`Event::ProbeSuccessful`]: crate::events::Event::ProbeSuccessful
	/// [`Event::ProbeFailed`]: crate::events::Event::ProbeFailed
	DuplicateProbe,
}
impl ProbeSendFailure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::outbound_payment::ProbeSendFailure) -> Self {
		match native {
			lightning::ln::outbound_payment::ProbeSendFailure::RouteNotFound => ProbeSendFailure::RouteNotFound,
			lightning::ln::outbound_payment::ProbeSendFailure::ParameterError(orig_a, ..) => ProbeSendFailure::ParameterError(crate::lightning::util::errors::APIError::from_native(orig_a)),
			lightning::ln::outbound_payment::ProbeSendFailure::DuplicateProbe => ProbeSendFailure::DuplicateProbe,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ProbeSendFailure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::outbound_payment::ProbeSendFailure {
		match self {
			ProbeSendFailure::RouteNotFound => lightning::ln::outbound_payment::ProbeSendFailure::RouteNotFound,
			ProbeSendFailure::ParameterError(orig_a) => lightning::ln::outbound_payment::ProbeSendFailure::ParameterError(orig_a.into_native()),
			ProbeSendFailure::DuplicateProbe => lightning::ln::outbound_payment::ProbeSendFailure::DuplicateProbe,
		}
	}
}
impl core::fmt::Display for ProbeSendFailure {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			ProbeSendFailure::RouteNotFound { .. } => "RouteNotFound",
			ProbeSendFailure::ParameterError { .. } => "ParameterError",
			ProbeSendFailure::DuplicateProbe { .. } => "DuplicateProbe",
		})
	}
}
impl core::fmt::Debug for ProbeSendFailure {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for ProbeSendFailure {}

/// A validated, sorted set of custom TLVs for payment recipient onion fields.
#[derive(uniffi::Object)]
pub struct RecipientCustomTlvs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::outbound_payment::RecipientCustomTlvs>,
}
#[uniffi::export]
impl RecipientCustomTlvs {
	/// Creates a copy of this RecipientCustomTlvs: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Each TLV is provided as a `(u64, Vec<u8>)` for the type number and
	/// serialized value respectively. TLV type numbers must be unique and
	/// within the range reserved for custom types, i.e. >= 2^16, otherwise
	/// this method will return `Err(())`.
	///
	/// This method will also error for TLV types in the experimental range
	/// which have since been standardized within the protocol. This currently
	/// includes 5482373484 (keysend) and 77_777 (invoice requests for async
	/// payments).
	#[uniffi::constructor]
	pub fn new(tlvs: Vec<crate::tuples::TupleU64Bytes>) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::ln::outbound_payment::RecipientCustomTlvs>::new(tlvs.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b) }).collect());
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Borrow the inner TLV list.
	pub fn as_slice(&self) -> Vec<crate::tuples::TupleU64Bytes> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_slice();
		ret.iter().map(|inner_val| crate::tuples::TupleU64Bytes { a: *(&(inner_val).0), b: (&(inner_val).1).clone(), }).collect()
	}
}

/// Information which is provided, encrypted, to the payment recipient when sending HTLCs.
///
/// This should generally be constructed with data communicated to us from the recipient (via a
/// BOLT11 or BOLT12 invoice).
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct RecipientOnionFields {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::outbound_payment::RecipientOnionFields>,
}
impl core::fmt::Debug for RecipientOnionFields {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RecipientOnionFields {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl RecipientOnionFields {
	/// Serialize the RecipientOnionFields object into a byte array which can be read by RecipientOnionFields::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RecipientOnionFields from a byte array, created by RecipientOnionFields::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: u64) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = arg_a;
		match <lightning::ln::outbound_payment::RecipientOnionFields as lightning::util::ser::ReadableArgs<u64>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The [`PaymentSecret`] is an arbitrary 32 bytes provided by the recipient for us to repeat
	/// in the onion. It is unrelated to `payment_hash` (or [`PaymentPreimage`]) and exists to
	/// authenticate the sender to the recipient and prevent payment-probing (deanonymization)
	/// attacks.
	///
	/// If you do not have one, the [`Route`] you pay over must not contain multiple paths as
	/// multi-path payments require a recipient-provided secret.
	///
	/// Some implementations may reject spontaneous payments with payment secrets, so you may only
	/// want to provide a secret for a spontaneous payment if MPP is needed and you know your
	/// recipient will not reject it.
	pub fn get_payment_secret(&self) -> Option<lightning_types::payment::PaymentSecret> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_secret;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The [`PaymentSecret`] is an arbitrary 32 bytes provided by the recipient for us to repeat
	/// in the onion. It is unrelated to `payment_hash` (or [`PaymentPreimage`]) and exists to
	/// authenticate the sender to the recipient and prevent payment-probing (deanonymization)
	/// attacks.
	///
	/// If you do not have one, the [`Route`] you pay over must not contain multiple paths as
	/// multi-path payments require a recipient-provided secret.
	///
	/// Some implementations may reject spontaneous payments with payment secrets, so you may only
	/// want to provide a secret for a spontaneous payment if MPP is needed and you know your
	/// recipient will not reject it.
	pub fn set_payment_secret(&self, val: Option<lightning_types::payment::PaymentSecret>) {
		self.inner.write().unwrap().payment_secret = val.map(|inner_arg| inner_arg);
	}
	/// The payment metadata serves a similar purpose as [`Self::payment_secret`] but is of
	/// arbitrary length. This gives recipients substantially more flexibility to receive
	/// additional data.
	///
	/// In LDK, while the [`Self::payment_secret`] is fixed based on an internal authentication
	/// scheme to authenticate received payments against expected payments and invoices, this field
	/// is not used in LDK for received payments, and can be used to store arbitrary data in
	/// invoices which will be received with the payment.
	///
	/// Note that this field was added to the lightning specification more recently than
	/// [`Self::payment_secret`] and while nearly all lightning senders support secrets, metadata
	/// may not be supported as universally.
	pub fn get_payment_metadata(&self) -> Option<Vec<u8>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_metadata;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// The payment metadata serves a similar purpose as [`Self::payment_secret`] but is of
	/// arbitrary length. This gives recipients substantially more flexibility to receive
	/// additional data.
	///
	/// In LDK, while the [`Self::payment_secret`] is fixed based on an internal authentication
	/// scheme to authenticate received payments against expected payments and invoices, this field
	/// is not used in LDK for received payments, and can be used to store arbitrary data in
	/// invoices which will be received with the payment.
	///
	/// Note that this field was added to the lightning specification more recently than
	/// [`Self::payment_secret`] and while nearly all lightning senders support secrets, metadata
	/// may not be supported as universally.
	pub fn set_payment_metadata(&self, val: Option<Vec<u8>>) {
		self.inner.write().unwrap().payment_metadata = val.map(|inner_arg| inner_arg);
	}
	/// The total payment amount which is being sent.
	///
	/// This is communicated to the recipient as an indication that they should delay claiming the
	/// payment until they've received multiple payment parts totaling at least this amount.
	///
	/// Note that in order to properly communicate this, the recipient must either be paid using
	/// blinded paths or a [`Self::payment_secret`] must be set.
	pub fn get_total_mpp_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).total_mpp_amount_msat;
		*inner_val
	}
	/// The total payment amount which is being sent.
	///
	/// This is communicated to the recipient as an indication that they should delay claiming the
	/// payment until they've received multiple payment parts totaling at least this amount.
	///
	/// Note that in order to properly communicate this, the recipient must either be paid using
	/// blinded paths or a [`Self::payment_secret`] must be set.
	pub fn set_total_mpp_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().total_mpp_amount_msat = val;
	}
	/// Creates a copy of this RecipientOnionFields: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a [`RecipientOnionFields`] from only a [`PaymentSecret`] and total MPP amount. This
	/// is the most common set of onion fields for today's BOLT11 invoices - most nodes require a
	/// [`PaymentSecret`] but do not require or provide any further data.
	#[uniffi::constructor]
	pub fn secret_only(payment_secret: lightning_types::payment::PaymentSecret, total_mpp_amount_msat: u64) -> Self {
		let mut ret = <lightning::ln::outbound_payment::RecipientOnionFields>::secret_only(payment_secret, total_mpp_amount_msat);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates a new [`RecipientOnionFields`] with no fields but the total MPP amount. This is
	/// useful when paying a blinded path, where the `payment_secret` and `payment_metadata` are
	/// not provided but rather stored transparently in the blinded path itself.
	///
	/// Otherwise, this generally does not create payable HTLCs except for single-path spontaneous
	/// payments, i.e. those for calls to [`ChannelManager::send_spontaneous_payment`].
	///
	/// Note that due to protocol limitations, in non-blinded-path cases, you cannot make an MPP
	/// payment without a `payment_secret`. Thus, in such cases `total_mpp_amount_msat` is ignored.
	/// If you intend to send a spontaneous MPP you may instead want to use
	/// [`RecipientOnionFields::secret_only`].
	///
	/// [`ChannelManager::send_spontaneous_payment`]: super::channelmanager::ChannelManager::send_spontaneous_payment
	/// [`RecipientOnionFields::secret_only`]: RecipientOnionFields::secret_only
	#[uniffi::constructor]
	pub fn spontaneous_empty(total_mpp_amount_msat: u64) -> Self {
		let mut ret = <lightning::ln::outbound_payment::RecipientOnionFields>::spontaneous_empty(total_mpp_amount_msat);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates a new [`RecipientOnionFields`] from an existing one, adding validated custom TLVs.
	///
	/// See [`Self::custom_tlvs`] for more info.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_custom_tlvs(self: std::sync::Arc<Self>, custom_tlvs: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientCustomTlvs>) -> std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_custom_tlvs({ let inner_lock = custom_tlvs.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			*this_guard = ret;
		}
		self
	}
	/// Gets the custom TLVs that will be sent or have been received.
	///
	/// Custom TLVs allow sending extra application-specific data with a payment. They provide
	/// additional flexibility on top of payment metadata, as while other implementations may
	/// require `payment_metadata` to reflect metadata provided in an invoice, custom TLVs
	/// do not have this restriction.
	///
	/// Note that if this field is non-empty, it will contain strictly increasing TLVs, each
	/// represented by a `(u64, Vec<u8>)` for its type number and serialized value respectively.
	/// This is validated when setting this field using [`Self::with_custom_tlvs`].
	pub fn custom_tlvs(&self) -> Vec<crate::tuples::TupleU64Bytes> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.custom_tlvs();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU64Bytes { a: orig_a, b: orig_b, } }).collect()
	}
}
