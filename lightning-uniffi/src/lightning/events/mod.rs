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
#[derive(Clone, uniffi::Enum)]
pub enum FundingInfo {
	/// The full funding `Transaction`.
	Tx {
		/// The funding transaction
		transaction: bitcoin::transaction::Transaction,
	},
	/// The `OutPoint` of the funding.
	///
	/// (Natively the `OutPoint` variant: exported as `OutPointVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	OutPointVariant {
		/// The outpoint of the funding
		outpoint: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>,
	},
	/// The contributions used for a dual funding or splice funding transaction.
	Contribution {
		/// UTXOs spent as inputs contributed to the funding transaction.
		inputs: Vec<bitcoin::transaction::OutPoint>,
		/// Output scripts contributed to the funding transaction.
		outputs: Vec<bitcoin::script::ScriptBuf>,
	},
}
impl FundingInfo {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::FundingInfo) -> Self {
		match native {
			lightning::events::FundingInfo::Tx { transaction, .. } => FundingInfo::Tx {
				transaction: Clone::clone(transaction),
			},
			lightning::events::FundingInfo::OutPoint { outpoint, .. } => FundingInfo::OutPointVariant {
				outpoint: std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(outpoint)) }),
			},
			lightning::events::FundingInfo::Contribution { inputs, outputs, .. } => FundingInfo::Contribution {
				inputs: inputs.iter().map(|inner_val| Clone::clone(inner_val)).collect(),
				outputs: outputs.iter().map(|inner_val| Clone::clone(inner_val)).collect(),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of FundingInfo are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::FundingInfo {
		match self {
			FundingInfo::Tx { transaction, } => lightning::events::FundingInfo::Tx {
				transaction: transaction,
			},
			FundingInfo::OutPointVariant { outpoint, } => lightning::events::FundingInfo::OutPoint {
				outpoint: { let inner_lock = outpoint.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			FundingInfo::Contribution { inputs, outputs, } => lightning::events::FundingInfo::Contribution {
				inputs: inputs.into_iter().map(|inner_arg| inner_arg).collect(),
				outputs: outputs.into_iter().map(|inner_arg| inner_arg).collect(),
			},
		}
	}
}

/// Serialize the FundingInfo into a byte array which can be read by funding_info_read
#[uniffi::export]
pub fn funding_info_write(obj: crate::lightning::events::FundingInfo) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a FundingInfo from a byte array, created by funding_info_write
#[uniffi::export]
pub fn funding_info_read(ser: Vec<u8>) -> Result<crate::lightning::events::FundingInfo, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::FundingInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::FundingInfo::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The funding contribution from a failed splice negotiation round, see
/// [`Event::SpliceNegotiationFailed`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct FailedSpliceContribution {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::FailedSpliceContribution>,
}
impl core::fmt::Debug for FailedSpliceContribution {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FailedSpliceContribution {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl FailedSpliceContribution {
	/// Creates a copy of this FailedSpliceContribution: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The funding contribution from the failed negotiation round. This can be fed back to
	/// [`ChannelManager::funding_contributed`] to retry with the same parameters. Alternatively,
	/// call [`ChannelManager::splice_channel`] to obtain a fresh [`FundingTemplate`] and build a
	/// new contribution.
	///
	/// The [`Event::DiscardFunding`] for the failure releases the inputs and outputs this
	/// contribution reserved for itself, [`FundingContribution::reserved_inputs`] and
	/// [`FundingContribution::reserved_outputs`]. Anything else it holds was inherited from a
	/// splice attempt that remains pending and stays reserved by that attempt. Before retrying,
	/// reserve the released ones again, confirming they are still free:
	/// [`ChannelManager::funding_contributed`] requires everything a contribution holds to be
	/// reserved for it alone, other than what it inherited. If the channel has since closed,
	/// retrying is refused and the same inputs and outputs are released again.
	///
	/// Check [`NegotiationFailureReason::is_retriable`] before retrying; it is `false` for
	/// [`NegotiationFailureReason::ChannelClosing`]. If the counterparty had already signed the
	/// splice transaction when the channel closed, it may still confirm. No
	/// [`Event::DiscardFunding`] is emitted for it until the closing transaction confirms, and a
	/// refused retry would release its inputs and outputs before then.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	///
	/// The returned value is a copy: changing it does not change this FailedSpliceContribution.
	pub fn contribution(&self) -> std::sync::Arc<crate::lightning::ln::funding::FundingContribution> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.contribution();
		std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Consumes this, returning the funding contribution from the failed negotiation round, see
	/// [`Self::contribution`].
	pub fn into_contribution(&self) -> std::sync::Arc<crate::lightning::ln::funding::FundingContribution> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_contribution();
		std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(ret) })
	}
}

/// The reason a funding negotiation round failed.
///
/// Each negotiation attempt (initial or RBF) resolves to either success or failure. This enum
/// indicates what caused the failure. It is reported through [`Event::SpliceNegotiationFailed`],
/// or through [`SpliceContributionError::NegotiationFailed`] when
/// [`ChannelManager::funding_contributed`] refuses the contribution outright. Use
/// [`is_retriable`] to determine whether the splice can be reattempted on this channel by calling
/// [`ChannelManager::splice_channel`].
///
/// [`is_retriable`]: Self::is_retriable
/// [`SpliceContributionError::NegotiationFailed`]: crate::ln::channelmanager::SpliceContributionError::NegotiationFailed
/// [`ChannelManager::funding_contributed`]: crate::ln::channelmanager::ChannelManager::funding_contributed
/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
#[derive(Clone, uniffi::Enum)]
pub enum NegotiationFailureReason {
	/// The reason was not available (e.g., from an older serialization).
	Unknown,
	/// The peer disconnected during negotiation. Wait for the peer to reconnect, then retry.
	PeerDisconnected,
	/// The counterparty explicitly aborted the negotiation by sending `tx_abort`. Retrying with
	/// the same parameters is unlikely to succeed — consider adjusting the contribution or
	/// waiting for the counterparty to initiate.
	CounterpartyAborted {
		/// The counterparty's abort message.
		///
		/// This is counterparty-provided data. Use `Display` on [`UntrustedString`] for safe
		/// logging.
		msg: std::sync::Arc<crate::lightning_types::string::UntrustedString>,
	},
	/// An error occurred during interactive transaction negotiation (e.g., the counterparty sent
	/// an invalid message). The negotiation was aborted.
	NegotiationError {
		/// A developer-readable error message.
		msg: String,
	},
	/// The funding contribution was invalid (e.g., insufficient balance for the splice amount).
	/// Call [`ChannelManager::splice_channel`] for a fresh [`FundingTemplate`] and build a new
	/// contribution with adjusted parameters.
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	/// [`FundingTemplate`]: crate::ln::funding::FundingTemplate
	ContributionInvalid,
	/// The negotiation was locally canceled via [`ChannelManager::cancel_funding_contributed`].
	///
	/// [`ChannelManager::cancel_funding_contributed`]: crate::ln::channelmanager::ChannelManager::cancel_funding_contributed
	LocallyCanceled,
	/// The channel is closing, so the negotiation cannot continue. See [`Event::ChannelClosed`]
	/// for the closure reason.
	ChannelClosing,
	/// The contribution's feerate was too low for RBF. Call [`ChannelManager::splice_channel`]
	/// for a fresh [`FundingTemplate`] (which includes the updated minimum feerate) and build a
	/// new contribution with a higher feerate.
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	/// [`FundingTemplate`]: crate::ln::funding::FundingTemplate
	FeeRateTooLow,
	/// An RBF attempt could not be initiated (e.g., a prior splice transaction already
	/// confirmed). The channel remains operational — start a new splice with
	/// [`ChannelManager::splice_channel`] if further changes are needed.
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	CannotInitiateRbf,
}
impl NegotiationFailureReason {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::NegotiationFailureReason) -> Self {
		match native {
			lightning::events::NegotiationFailureReason::Unknown => NegotiationFailureReason::Unknown,
			lightning::events::NegotiationFailureReason::PeerDisconnected => NegotiationFailureReason::PeerDisconnected,
			lightning::events::NegotiationFailureReason::CounterpartyAborted { msg, .. } => NegotiationFailureReason::CounterpartyAborted {
				msg: std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::events::NegotiationFailureReason::NegotiationError { msg, .. } => NegotiationFailureReason::NegotiationError {
				msg: msg.clone(),
			},
			lightning::events::NegotiationFailureReason::ContributionInvalid => NegotiationFailureReason::ContributionInvalid,
			lightning::events::NegotiationFailureReason::LocallyCanceled => NegotiationFailureReason::LocallyCanceled,
			lightning::events::NegotiationFailureReason::ChannelClosing => NegotiationFailureReason::ChannelClosing,
			lightning::events::NegotiationFailureReason::FeeRateTooLow => NegotiationFailureReason::FeeRateTooLow,
			lightning::events::NegotiationFailureReason::CannotInitiateRbf => NegotiationFailureReason::CannotInitiateRbf,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NegotiationFailureReason are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::NegotiationFailureReason {
		match self {
			NegotiationFailureReason::Unknown => lightning::events::NegotiationFailureReason::Unknown,
			NegotiationFailureReason::PeerDisconnected => lightning::events::NegotiationFailureReason::PeerDisconnected,
			NegotiationFailureReason::CounterpartyAborted { msg, } => lightning::events::NegotiationFailureReason::CounterpartyAborted {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			NegotiationFailureReason::NegotiationError { msg, } => lightning::events::NegotiationFailureReason::NegotiationError {
				msg: msg,
			},
			NegotiationFailureReason::ContributionInvalid => lightning::events::NegotiationFailureReason::ContributionInvalid,
			NegotiationFailureReason::LocallyCanceled => lightning::events::NegotiationFailureReason::LocallyCanceled,
			NegotiationFailureReason::ChannelClosing => lightning::events::NegotiationFailureReason::ChannelClosing,
			NegotiationFailureReason::FeeRateTooLow => lightning::events::NegotiationFailureReason::FeeRateTooLow,
			NegotiationFailureReason::CannotInitiateRbf => lightning::events::NegotiationFailureReason::CannotInitiateRbf,
		}
	}
}

/// Serialize the NegotiationFailureReason into a byte array which can be read by negotiation_failure_reason_read
#[uniffi::export]
pub fn negotiation_failure_reason_write(obj: crate::lightning::events::NegotiationFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a NegotiationFailureReason from a byte array, created by negotiation_failure_reason_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn negotiation_failure_reason_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::NegotiationFailureReason>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::NegotiationFailureReason as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::NegotiationFailureReason::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Get the string representation of a NegotiationFailureReason
#[uniffi::export]
pub fn negotiation_failure_reason_to_str(obj: crate::lightning::events::NegotiationFailureReason) -> String {
	format!("{}", obj.into_native())
}

/// Whether the splice negotiation is likely to succeed if retried on this channel. When `true`,
/// call [`ChannelManager::splice_channel`] to obtain a fresh [`FundingTemplate`] and retry.
///
/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
/// [`FundingTemplate`]: crate::ln::funding::FundingTemplate
#[uniffi::export]
pub fn negotiation_failure_reason_is_retriable(this: crate::lightning::events::NegotiationFailureReason) -> bool {
	let this_native = this.into_native();
	let mut ret = lightning::events::NegotiationFailureReason::is_retriable(&this_native);
	ret
}

/// Some information provided on receipt of payment depends on whether the payment received is a
/// spontaneous payment or a \"conventional\" lightning payment that's paying an invoice.
#[derive(Clone, uniffi::Enum)]
pub enum PaymentPurpose {
	/// A payment for a BOLT 11 invoice.
	Bolt11InvoicePayment {
		/// The preimage to the payment_hash, if the payment hash (and secret) were fetched via
		/// [`ChannelManager::create_inbound_payment`]. When handling [`Event::PaymentClaimable`],
		/// this can be passed directly to [`ChannelManager::claim_funds`] to claim the payment. No
		/// action is needed when seen in [`Event::PaymentClaimed`].
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_preimage: Option<lightning_types::payment::PaymentPreimage>,
		/// The \"payment secret\". This authenticates the sender to the recipient, preventing a
		/// number of deanonymization attacks during the routing process.
		/// It is provided here for your reference, however its accuracy is enforced directly by
		/// [`ChannelManager`] using the values you previously provided to
		/// [`ChannelManager::create_inbound_payment`] or
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_secret: lightning_types::payment::PaymentSecret,
	},
	/// A payment for a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	Bolt12OfferPayment {
		/// The preimage to the payment hash. When handling [`Event::PaymentClaimable`], this can be
		/// passed directly to [`ChannelManager::claim_funds`], if provided. No action is needed
		/// when seen in [`Event::PaymentClaimed`].
		///
		/// [`ChannelManager::claim_funds`]: crate::ln::channelmanager::ChannelManager::claim_funds
		payment_preimage: Option<lightning_types::payment::PaymentPreimage>,
		/// The secret used to authenticate the sender to the recipient, preventing a number of
		/// de-anonymization attacks while routing a payment.
		///
		/// See [`PaymentPurpose::Bolt11InvoicePayment::payment_secret`] for further details.
		payment_secret: lightning_types::payment::PaymentSecret,
		/// The context of the payment such as information about the corresponding [`Offer`] and
		/// [`InvoiceRequest`].
		///
		/// This includes the Human Readable Name which the sender indicated they were paying to,
		/// for possible recipient disambiguation if you're using a single wildcard DNS entry to
		/// resolve to many recipients.
		///
		/// [`Offer`]: crate::offers::offer::Offer
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_context: std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12OfferContext>,
	},
	/// A payment for a BOLT 12 [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Bolt12RefundPayment {
		/// The preimage to the payment hash. When handling [`Event::PaymentClaimable`], this can be
		/// passed directly to [`ChannelManager::claim_funds`], if provided. No action is needed
		/// when seen in [`Event::PaymentClaimed`].
		///
		/// [`ChannelManager::claim_funds`]: crate::ln::channelmanager::ChannelManager::claim_funds
		payment_preimage: Option<lightning_types::payment::PaymentPreimage>,
		/// The secret used to authenticate the sender to the recipient, preventing a number of
		/// de-anonymization attacks while routing a payment.
		///
		/// See [`PaymentPurpose::Bolt11InvoicePayment::payment_secret`] for further details.
		payment_secret: lightning_types::payment::PaymentSecret,
		/// The context of the payment such as information about the corresponding [`Refund`].
		///
		/// [`Refund`]: crate::offers::refund::Refund
		payment_context: std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12RefundContext>,
	},
	/// Because this is a spontaneous payment, the payer generated their own preimage rather than us
	/// (the payee) providing a preimage.
	SpontaneousPayment(lightning_types::payment::PaymentPreimage),
}
impl PaymentPurpose {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::PaymentPurpose) -> Self {
		match native {
			lightning::events::PaymentPurpose::Bolt11InvoicePayment { payment_preimage, payment_secret, .. } => PaymentPurpose::Bolt11InvoicePayment {
				payment_preimage: payment_preimage.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_secret: Clone::clone(payment_secret),
			},
			lightning::events::PaymentPurpose::Bolt12OfferPayment { payment_preimage, payment_secret, payment_context, .. } => PaymentPurpose::Bolt12OfferPayment {
				payment_preimage: payment_preimage.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_secret: Clone::clone(payment_secret),
				payment_context: std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12OfferContext { inner: std::sync::RwLock::new(Clone::clone(payment_context)) }),
			},
			lightning::events::PaymentPurpose::Bolt12RefundPayment { payment_preimage, payment_secret, payment_context, .. } => PaymentPurpose::Bolt12RefundPayment {
				payment_preimage: payment_preimage.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_secret: Clone::clone(payment_secret),
				payment_context: std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12RefundContext { inner: std::sync::RwLock::new(Clone::clone(payment_context)) }),
			},
			lightning::events::PaymentPurpose::SpontaneousPayment(orig_a, ..) => PaymentPurpose::SpontaneousPayment(Clone::clone(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaymentPurpose are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::PaymentPurpose {
		match self {
			PaymentPurpose::Bolt11InvoicePayment { payment_preimage, payment_secret, } => lightning::events::PaymentPurpose::Bolt11InvoicePayment {
				payment_preimage: payment_preimage.map(|inner_arg| inner_arg),
				payment_secret: payment_secret,
			},
			PaymentPurpose::Bolt12OfferPayment { payment_preimage, payment_secret, payment_context, } => lightning::events::PaymentPurpose::Bolt12OfferPayment {
				payment_preimage: payment_preimage.map(|inner_arg| inner_arg),
				payment_secret: payment_secret,
				payment_context: { let inner_lock = payment_context.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			PaymentPurpose::Bolt12RefundPayment { payment_preimage, payment_secret, payment_context, } => lightning::events::PaymentPurpose::Bolt12RefundPayment {
				payment_preimage: payment_preimage.map(|inner_arg| inner_arg),
				payment_secret: payment_secret,
				payment_context: { let inner_lock = payment_context.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			PaymentPurpose::SpontaneousPayment(orig_a) => lightning::events::PaymentPurpose::SpontaneousPayment(orig_a),
		}
	}
}

/// Serialize the PaymentPurpose into a byte array which can be read by payment_purpose_read
#[uniffi::export]
pub fn payment_purpose_write(obj: crate::lightning::events::PaymentPurpose) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaymentPurpose from a byte array, created by payment_purpose_write
#[uniffi::export]
pub fn payment_purpose_read(ser: Vec<u8>) -> Result<crate::lightning::events::PaymentPurpose, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::PaymentPurpose as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::PaymentPurpose::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Returns the preimage for this payment, if it is known.
#[uniffi::export]
pub fn payment_purpose_preimage(this: crate::lightning::events::PaymentPurpose) -> Option<lightning_types::payment::PaymentPreimage> {
	let this_native = this.into_native();
	let mut ret = lightning::events::PaymentPurpose::preimage(&this_native);
	ret.map(|inner_ret| inner_ret)
}

/// Information about an HTLC that is part of a payment that can be claimed.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ClaimedHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::ClaimedHTLC>,
}
impl core::fmt::Debug for ClaimedHTLC {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ClaimedHTLC {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ClaimedHTLC {
	/// Constructs a new ClaimedHTLC given each field
	#[uniffi::constructor]
	pub fn new(counterparty_node_id_arg: Option<bitcoin::secp256k1::PublicKey>, channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, user_channel_id_arg: u128, cltv_expiry_arg: u32, value_msat_arg: u64, counterparty_skimmed_fee_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::ClaimedHTLC {
			counterparty_node_id: counterparty_node_id_arg.map(|inner_arg| inner_arg),
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			user_channel_id: user_channel_id_arg,
			cltv_expiry: cltv_expiry_arg,
			value_msat: value_msat_arg,
			counterparty_skimmed_fee_msat: counterparty_skimmed_fee_msat_arg,
		}) }
	}
	/// Serialize the ClaimedHTLC object into a byte array which can be read by ClaimedHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ClaimedHTLC from a byte array, created by ClaimedHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::events::ClaimedHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The counterparty of the channel.
	///
	/// This value will always be `None` for objects serialized with LDK versions prior to 0.2 and
	/// `Some` otherwise.
	pub fn get_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_node_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The counterparty of the channel.
	///
	/// This value will always be `None` for objects serialized with LDK versions prior to 0.2 and
	/// `Some` otherwise.
	pub fn set_counterparty_node_id(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().counterparty_node_id = val.map(|inner_arg| inner_arg);
	}
	/// The `channel_id` of the channel over which the HTLC was received.
	///
	/// The returned value is a copy: changing it does not change this ClaimedHTLC. To change this
	/// ClaimedHTLC, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The `channel_id` of the channel over which the HTLC was received.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ClaimedHTLC.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The `user_channel_id` of the channel over which the HTLC was received. This is the value
	/// passed in to [`ChannelManager::create_channel`] for outbound channels, or to
	/// [`ChannelManager::accept_inbound_channel`] for inbound channels.
	///
	/// This field will be zero for a payment that was serialized prior to LDK version 0.0.117. (This
	/// should only happen in the case that a payment was claimable prior to LDK version 0.0.117, but
	/// was not actually claimed until after upgrading.)
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	pub fn get_user_channel_id(&self) -> u128 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).user_channel_id;
		*inner_val
	}
	/// The `user_channel_id` of the channel over which the HTLC was received. This is the value
	/// passed in to [`ChannelManager::create_channel`] for outbound channels, or to
	/// [`ChannelManager::accept_inbound_channel`] for inbound channels.
	///
	/// This field will be zero for a payment that was serialized prior to LDK version 0.0.117. (This
	/// should only happen in the case that a payment was claimable prior to LDK version 0.0.117, but
	/// was not actually claimed until after upgrading.)
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	pub fn set_user_channel_id(&self, val: u128) {
		self.inner.write().unwrap().user_channel_id = val;
	}
	/// The block height at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry;
		*inner_val
	}
	/// The block height at which this HTLC expires.
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The amount (in msats) of this part of an MPP.
	pub fn get_value_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).value_msat;
		*inner_val
	}
	/// The amount (in msats) of this part of an MPP.
	pub fn set_value_msat(&self, val: u64) {
		self.inner.write().unwrap().value_msat = val;
	}
	/// The extra fee our counterparty skimmed off the top of this HTLC, if any.
	///
	/// This value will always be 0 for [`ClaimedHTLC`]s serialized with LDK versions prior to
	/// 0.0.119.
	pub fn get_counterparty_skimmed_fee_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_skimmed_fee_msat;
		*inner_val
	}
	/// The extra fee our counterparty skimmed off the top of this HTLC, if any.
	///
	/// This value will always be 0 for [`ClaimedHTLC`]s serialized with LDK versions prior to
	/// 0.0.119.
	pub fn set_counterparty_skimmed_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().counterparty_skimmed_fee_msat = val;
	}
	/// Creates a copy of this ClaimedHTLC: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// When the payment path failure took place and extra details about it. [`PathFailure::OnPath`] may
/// contain a [`NetworkUpdate`] that needs to be applied to the [`NetworkGraph`].
///
/// [`NetworkUpdate`]: crate::routing::gossip::NetworkUpdate
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
#[derive(Clone, uniffi::Enum)]
pub enum PathFailure {
	/// We failed to initially send the payment and no HTLC was committed to. Contains the relevant
	/// error.
	InitialSend {
		/// The error surfaced from initial send.
		err: crate::lightning::util::errors::APIError,
	},
	/// A hop on the path failed to forward our payment.
	OnPath {
		/// If present, this [`NetworkUpdate`] should be applied to the [`NetworkGraph`] so that routing
		/// decisions can take into account the update.
		///
		/// [`NetworkUpdate`]: crate::routing::gossip::NetworkUpdate
		/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
		network_update: Option<crate::lightning::routing::gossip::NetworkUpdate>,
	},
}
impl PathFailure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::PathFailure) -> Self {
		match native {
			lightning::events::PathFailure::InitialSend { err, .. } => PathFailure::InitialSend {
				err: crate::lightning::util::errors::APIError::from_native(err),
			},
			lightning::events::PathFailure::OnPath { network_update, .. } => PathFailure::OnPath {
				network_update: network_update.as_ref().map(|inner_val| crate::lightning::routing::gossip::NetworkUpdate::from_native(inner_val)),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PathFailure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::PathFailure {
		match self {
			PathFailure::InitialSend { err, } => lightning::events::PathFailure::InitialSend {
				err: err.into_native(),
			},
			PathFailure::OnPath { network_update, } => lightning::events::PathFailure::OnPath {
				network_update: network_update.map(|inner_arg| inner_arg.into_native()),
			},
		}
	}
}

/// Serialize the PathFailure into a byte array which can be read by path_failure_read
#[uniffi::export]
pub fn path_failure_write(obj: crate::lightning::events::PathFailure) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PathFailure from a byte array, created by path_failure_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn path_failure_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::PathFailure>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::PathFailure as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::PathFailure::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The reason the channel was closed. See individual variants for more details.
#[derive(Clone, uniffi::Enum)]
pub enum ClosureReason {
	/// Closure generated from receiving a peer error message.
	///
	/// Our counterparty may have broadcasted their latest commitment state, and we have
	/// as well.
	CounterpartyForceClosed {
		/// The error which the peer sent us.
		///
		/// Be careful about printing the peer_msg, a well-crafted message could exploit
		/// a security vulnerability in the terminal emulator or the logging subsystem.
		/// To be safe, use `Display` on `UntrustedString`
		///
		/// [`UntrustedString`]: crate::types::string::UntrustedString
		peer_msg: std::sync::Arc<crate::lightning_types::string::UntrustedString>,
	},
	/// Closure generated from [`ChannelManager::force_close_broadcasting_latest_txn`] or
	/// [`ChannelManager::force_close_all_channels_broadcasting_latest_txn`], called by the user.
	///
	/// [`ChannelManager::force_close_broadcasting_latest_txn`]: crate::ln::channelmanager::ChannelManager::force_close_broadcasting_latest_txn
	/// [`ChannelManager::force_close_all_channels_broadcasting_latest_txn`]: crate::ln::channelmanager::ChannelManager::force_close_all_channels_broadcasting_latest_txn
	HolderForceClosed {
		/// Whether or not the latest transaction was broadcasted when the channel was force
		/// closed.
		///
		/// This will be set to `Some(true)` for any channels closed after their funding
		/// transaction was (or might have been) broadcasted, and `Some(false)` for any channels
		/// closed prior to their funding transaction being broadcasted.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		broadcasted_latest_txn: Option<bool>,
		/// The error message provided to [`ChannelManager::force_close_broadcasting_latest_txn`] or
		/// [`ChannelManager::force_close_all_channels_broadcasting_latest_txn`].
		///
		/// This will be the empty string for objects generated or written by LDK 0.1 and earlier.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		message: String,
	},
	/// The channel was closed after negotiating a cooperative close and we've now broadcasted
	/// the cooperative close transaction. Note the shutdown may have been initiated by us.
	///
	/// This was only set in versions of LDK prior to 0.0.122.
	LegacyCooperativeClosure,
	/// The channel was closed after negotiating a cooperative close and we've now broadcasted
	/// the cooperative close transaction. This indicates that the shutdown was initiated by our
	/// counterparty.
	///
	/// In rare cases where we initiated closure immediately prior to shutting down without
	/// persisting, this value may be provided for channels we initiated closure for.
	CounterpartyInitiatedCooperativeClosure,
	/// The channel was closed after negotiating a cooperative close and we've now broadcasted
	/// the cooperative close transaction. This indicates that the shutdown was initiated by us.
	LocallyInitiatedCooperativeClosure,
	/// A commitment transaction was confirmed on chain, closing the channel. Most likely this
	/// commitment transaction came from our counterparty, but it may also have come from
	/// a copy of our own `ChannelMonitor`.
	CommitmentTxConfirmed,
	/// The funding transaction failed to confirm in a timely manner on an inbound channel or the
	/// counterparty failed to fund the channel in a timely manner.
	FundingTimedOut,
	/// Closure generated from processing an event, likely a HTLC forward/relay/reception.
	ProcessingError {
		/// A developer-readable error message which we generated.
		err: String,
	},
	/// The peer disconnected prior to funding completing. In this case the spec mandates that we
	/// forget the channel entirely - we can attempt again if the peer reconnects.
	///
	/// This includes cases where we restarted prior to funding completion, including prior to the
	/// initial [`ChannelMonitor`] persistence completing.
	///
	/// In LDK versions prior to 0.0.107 this could also occur if we were unable to connect to the
	/// peer because of mutual incompatibility between us and our channel counterparty.
	///
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	DisconnectedPeer,
	/// Closure generated from `ChannelManager::read` if the [`ChannelMonitor`] is newer than
	/// the [`ChannelManager`] deserialized.
	///
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
	OutdatedChannelManager,
	/// The counterparty requested a cooperative close of a channel that had not been funded yet.
	/// The channel has been immediately closed.
	CounterpartyCoopClosedUnfundedChannel,
	/// We requested a cooperative close of a channel that had not been funded yet.
	/// The channel has been immediately closed.
	///
	/// Note that events containing this variant will be lost on downgrade to a version of LDK
	/// prior to 0.2.
	LocallyCoopClosedUnfundedChannel,
	/// Another channel in the same funding batch closed before the funding transaction
	/// was ready to be broadcast.
	FundingBatchClosure,
	/// One of our HTLCs timed out in a channel, causing us to force close the channel.
	HTLCsTimedOut {
		/// The payment hash of an HTLC that timed out.
		///
		/// Will be `None` for any event serialized by LDK prior to 0.2.
		payment_hash: Option<lightning_types::payment::PaymentHash>,
	},
	/// Our peer provided a feerate which violated our required minimum (fetched from our
	/// [`FeeEstimator`] either as [`ConfirmationTarget::MinAllowedAnchorChannelRemoteFee`] or
	/// [`ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee`]).
	///
	/// [`FeeEstimator`]: crate::chain::chaininterface::FeeEstimator
	/// [`ConfirmationTarget::MinAllowedAnchorChannelRemoteFee`]: crate::chain::chaininterface::ConfirmationTarget::MinAllowedAnchorChannelRemoteFee
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PeerFeerateTooLow {
		/// The feerate on our channel set by our peer.
		peer_feerate_sat_per_kw: u32,
		/// The required feerate we enforce, from our [`FeeEstimator`].
		///
		/// [`FeeEstimator`]: crate::chain::chaininterface::FeeEstimator
		required_feerate_sat_per_kw: u32,
	},
}
impl ClosureReason {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::ClosureReason) -> Self {
		match native {
			lightning::events::ClosureReason::CounterpartyForceClosed { peer_msg, .. } => ClosureReason::CounterpartyForceClosed {
				peer_msg: std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(Clone::clone(peer_msg)) }),
			},
			lightning::events::ClosureReason::HolderForceClosed { broadcasted_latest_txn, message, .. } => ClosureReason::HolderForceClosed {
				broadcasted_latest_txn: broadcasted_latest_txn.as_ref().map(|inner_val| *inner_val),
				message: message.clone(),
			},
			lightning::events::ClosureReason::LegacyCooperativeClosure => ClosureReason::LegacyCooperativeClosure,
			lightning::events::ClosureReason::CounterpartyInitiatedCooperativeClosure => ClosureReason::CounterpartyInitiatedCooperativeClosure,
			lightning::events::ClosureReason::LocallyInitiatedCooperativeClosure => ClosureReason::LocallyInitiatedCooperativeClosure,
			lightning::events::ClosureReason::CommitmentTxConfirmed => ClosureReason::CommitmentTxConfirmed,
			lightning::events::ClosureReason::FundingTimedOut => ClosureReason::FundingTimedOut,
			lightning::events::ClosureReason::ProcessingError { err, .. } => ClosureReason::ProcessingError {
				err: err.clone(),
			},
			lightning::events::ClosureReason::DisconnectedPeer => ClosureReason::DisconnectedPeer,
			lightning::events::ClosureReason::OutdatedChannelManager => ClosureReason::OutdatedChannelManager,
			lightning::events::ClosureReason::CounterpartyCoopClosedUnfundedChannel => ClosureReason::CounterpartyCoopClosedUnfundedChannel,
			lightning::events::ClosureReason::LocallyCoopClosedUnfundedChannel => ClosureReason::LocallyCoopClosedUnfundedChannel,
			lightning::events::ClosureReason::FundingBatchClosure => ClosureReason::FundingBatchClosure,
			lightning::events::ClosureReason::HTLCsTimedOut { payment_hash, .. } => ClosureReason::HTLCsTimedOut {
				payment_hash: payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::events::ClosureReason::PeerFeerateTooLow { peer_feerate_sat_per_kw, required_feerate_sat_per_kw, .. } => ClosureReason::PeerFeerateTooLow {
				peer_feerate_sat_per_kw: *peer_feerate_sat_per_kw,
				required_feerate_sat_per_kw: *required_feerate_sat_per_kw,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ClosureReason are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::ClosureReason {
		match self {
			ClosureReason::CounterpartyForceClosed { peer_msg, } => lightning::events::ClosureReason::CounterpartyForceClosed {
				peer_msg: { let inner_lock = peer_msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			ClosureReason::HolderForceClosed { broadcasted_latest_txn, message, } => lightning::events::ClosureReason::HolderForceClosed {
				broadcasted_latest_txn: broadcasted_latest_txn.map(|inner_arg| inner_arg),
				message: message,
			},
			ClosureReason::LegacyCooperativeClosure => lightning::events::ClosureReason::LegacyCooperativeClosure,
			ClosureReason::CounterpartyInitiatedCooperativeClosure => lightning::events::ClosureReason::CounterpartyInitiatedCooperativeClosure,
			ClosureReason::LocallyInitiatedCooperativeClosure => lightning::events::ClosureReason::LocallyInitiatedCooperativeClosure,
			ClosureReason::CommitmentTxConfirmed => lightning::events::ClosureReason::CommitmentTxConfirmed,
			ClosureReason::FundingTimedOut => lightning::events::ClosureReason::FundingTimedOut,
			ClosureReason::ProcessingError { err, } => lightning::events::ClosureReason::ProcessingError {
				err: err,
			},
			ClosureReason::DisconnectedPeer => lightning::events::ClosureReason::DisconnectedPeer,
			ClosureReason::OutdatedChannelManager => lightning::events::ClosureReason::OutdatedChannelManager,
			ClosureReason::CounterpartyCoopClosedUnfundedChannel => lightning::events::ClosureReason::CounterpartyCoopClosedUnfundedChannel,
			ClosureReason::LocallyCoopClosedUnfundedChannel => lightning::events::ClosureReason::LocallyCoopClosedUnfundedChannel,
			ClosureReason::FundingBatchClosure => lightning::events::ClosureReason::FundingBatchClosure,
			ClosureReason::HTLCsTimedOut { payment_hash, } => lightning::events::ClosureReason::HTLCsTimedOut {
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
			},
			ClosureReason::PeerFeerateTooLow { peer_feerate_sat_per_kw, required_feerate_sat_per_kw, } => lightning::events::ClosureReason::PeerFeerateTooLow {
				peer_feerate_sat_per_kw: peer_feerate_sat_per_kw,
				required_feerate_sat_per_kw: required_feerate_sat_per_kw,
			},
		}
	}
}

/// Serialize the ClosureReason into a byte array which can be read by closure_reason_read
#[uniffi::export]
pub fn closure_reason_write(obj: crate::lightning::events::ClosureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a ClosureReason from a byte array, created by closure_reason_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn closure_reason_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::ClosureReason>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::ClosureReason as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::ClosureReason::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Get the string representation of a ClosureReason
#[uniffi::export]
pub fn closure_reason_to_str(obj: crate::lightning::events::ClosureReason) -> String {
	format!("{}", obj.into_native())
}

/// The type of HTLC handling performed in [`Event::HTLCHandlingFailed`].
#[derive(Clone, uniffi::Enum)]
pub enum HTLCHandlingFailureType {
	/// We tried forwarding to a channel but failed to do so. An example of such an instance is when
	/// there is insufficient capacity in our outbound channel.
	Forward {
		/// The `node_id` of the next node. For backwards compatibility, this field is
		/// marked as optional, versions prior to 0.0.110 may not always be able to provide
		/// counterparty node information.
		node_id: Option<bitcoin::secp256k1::PublicKey>,
		/// The outgoing `channel_id` between us and the next node.
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	},
	/// Scenario where we are unsure of the next node to forward the HTLC to.
	///
	/// Deprecated: will only be used in versions before LDK v0.2.0. Downgrades will result in
	/// this type being represented as [`Self::InvalidForward`].
	UnknownNextHop {
		/// Short channel id we are requesting to forward an HTLC to.
		requested_forward_scid: u64,
	},
	/// We couldn't forward to the outgoing scid. An example would be attempting to send a duplicate
	/// intercept HTLC.
	///
	/// In LDK v0.2.0 and greater, this variant replaces [`Self::UnknownNextHop`].
	InvalidForward {
		/// Short channel id we are requesting to forward an HTLC to.
		requested_forward_scid: u64,
	},
	/// We couldn't decode the incoming onion to obtain the forwarding details.
	InvalidOnion,
	/// Failure scenario where an HTLC may have been forwarded to be intended for us,
	/// but is invalid for some reason, so we reject it.
	///
	/// Some of the reasons may include:
	/// * HTLC Timeouts
	/// * Excess HTLCs for a payment that we have already fully received, over-paying for the
	///   payment,
	/// * The counterparty node modified the HTLC in transit,
	/// * A probing attack where an intermediary node is trying to detect if we are the ultimate
	///   recipient for a payment.
	Receive {
		/// The payment hash of the payment we attempted to process.
		payment_hash: lightning_types::payment::PaymentHash,
	},
	/// We were responsible for pathfinding and forwarding of a trampoline payment, but failed to
	/// do so. An example of such an instance is when we can't find a route to the specified
	/// trampoline destination.
	TrampolineForward,
}
impl HTLCHandlingFailureType {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::HTLCHandlingFailureType) -> Self {
		match native {
			lightning::events::HTLCHandlingFailureType::Forward { node_id, channel_id, .. } => HTLCHandlingFailureType::Forward {
				node_id: node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
			},
			lightning::events::HTLCHandlingFailureType::UnknownNextHop { requested_forward_scid, .. } => HTLCHandlingFailureType::UnknownNextHop {
				requested_forward_scid: *requested_forward_scid,
			},
			lightning::events::HTLCHandlingFailureType::InvalidForward { requested_forward_scid, .. } => HTLCHandlingFailureType::InvalidForward {
				requested_forward_scid: *requested_forward_scid,
			},
			lightning::events::HTLCHandlingFailureType::InvalidOnion => HTLCHandlingFailureType::InvalidOnion,
			lightning::events::HTLCHandlingFailureType::Receive { payment_hash, .. } => HTLCHandlingFailureType::Receive {
				payment_hash: Clone::clone(payment_hash),
			},
			lightning::events::HTLCHandlingFailureType::TrampolineForward { .. } => HTLCHandlingFailureType::TrampolineForward,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of HTLCHandlingFailureType are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::HTLCHandlingFailureType {
		match self {
			HTLCHandlingFailureType::Forward { node_id, channel_id, } => lightning::events::HTLCHandlingFailureType::Forward {
				node_id: node_id.map(|inner_arg| inner_arg),
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			HTLCHandlingFailureType::UnknownNextHop { requested_forward_scid, } => lightning::events::HTLCHandlingFailureType::UnknownNextHop {
				requested_forward_scid: requested_forward_scid,
			},
			HTLCHandlingFailureType::InvalidForward { requested_forward_scid, } => lightning::events::HTLCHandlingFailureType::InvalidForward {
				requested_forward_scid: requested_forward_scid,
			},
			HTLCHandlingFailureType::InvalidOnion => lightning::events::HTLCHandlingFailureType::InvalidOnion,
			HTLCHandlingFailureType::Receive { payment_hash, } => lightning::events::HTLCHandlingFailureType::Receive {
				payment_hash: payment_hash,
			},
			HTLCHandlingFailureType::TrampolineForward => lightning::events::HTLCHandlingFailureType::TrampolineForward { 			},
		}
	}
}

/// Serialize the HTLCHandlingFailureType into a byte array which can be read by htlc_handling_failure_type_read
#[uniffi::export]
pub fn htlc_handling_failure_type_write(obj: crate::lightning::events::HTLCHandlingFailureType) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a HTLCHandlingFailureType from a byte array, created by htlc_handling_failure_type_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn htlc_handling_failure_type_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::HTLCHandlingFailureType>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::HTLCHandlingFailureType as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::HTLCHandlingFailureType::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The reason for HTLC failures in [`Event::HTLCHandlingFailed`].
#[derive(Clone, uniffi::Enum)]
pub enum HTLCHandlingFailureReason {
	/// The forwarded HTLC was failed back by the downstream node with an encrypted error reason.
	Downstream,
	/// The HTLC was failed locally by our node.
	Local {
		/// The reason that our node chose to fail the HTLC.
		reason: crate::lightning::ln::onion_utils::LocalHTLCFailureReason,
	},
}
impl HTLCHandlingFailureReason {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::HTLCHandlingFailureReason) -> Self {
		match native {
			lightning::events::HTLCHandlingFailureReason::Downstream => HTLCHandlingFailureReason::Downstream,
			lightning::events::HTLCHandlingFailureReason::Local { reason, .. } => HTLCHandlingFailureReason::Local {
				reason: crate::lightning::ln::onion_utils::LocalHTLCFailureReason::from_native(reason),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of HTLCHandlingFailureReason are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::HTLCHandlingFailureReason {
		match self {
			HTLCHandlingFailureReason::Downstream => lightning::events::HTLCHandlingFailureReason::Downstream,
			HTLCHandlingFailureReason::Local { reason, } => lightning::events::HTLCHandlingFailureReason::Local {
				reason: reason.into_native(),
			},
		}
	}
}

/// Serialize the HTLCHandlingFailureReason into a byte array which can be read by htlc_handling_failure_reason_read
#[uniffi::export]
pub fn htlc_handling_failure_reason_write(obj: crate::lightning::events::HTLCHandlingFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a HTLCHandlingFailureReason from a byte array, created by htlc_handling_failure_reason_write
#[uniffi::export]
pub fn htlc_handling_failure_reason_read(ser: Vec<u8>) -> Result<crate::lightning::events::HTLCHandlingFailureReason, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::HTLCHandlingFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::HTLCHandlingFailureReason::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Constructs a HTLCHandlingFailureReason from a LocalHTLCFailureReason
#[uniffi::export]
pub fn htlc_handling_failure_reason_from_local_htlc_failure_reason(value: crate::lightning::ln::onion_utils::LocalHTLCFailureReason) -> crate::lightning::events::HTLCHandlingFailureReason {
	crate::lightning::events::HTLCHandlingFailureReason::from_native(&lightning::events::HTLCHandlingFailureReason::from(value.into_native()))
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
	///[`Retry::Timeout`]: crate::ln::outbound_payment::Retry::Timeout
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
	///
	/// Also used when an invoice contains TLV records with a type above the experimental invoice
	/// range, which are valid per the spec but unknown to this version of LDK, and are refused
	/// for payment.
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

/// Serialize the PaymentFailureReason into a byte array which can be read by payment_failure_reason_read
#[uniffi::export]
pub fn payment_failure_reason_write(obj: crate::lightning::events::PaymentFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaymentFailureReason from a byte array, created by payment_failure_reason_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn payment_failure_reason_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::PaymentFailureReason>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::PaymentFailureReason as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::PaymentFailureReason::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Used to indicate the kind of funding for this channel by the channel acceptor (us).
///
/// Allows the differentiation between a request for a dual-funded and non-dual-funded channel.
#[derive(Clone, uniffi::Enum)]
pub enum InboundChannelFunds {
	/// For a non-dual-funded channel, the `push_msat` value from the channel initiator to us.
	PushMsat(u64),
	/// Indicates the open request is for a dual funded channel.
	///
	/// Note that these channels do not support starting with initial funds pushed from the counterparty,
	/// who is the channel opener in this case.
	DualFunded,
}
impl InboundChannelFunds {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::InboundChannelFunds) -> Self {
		match native {
			lightning::events::InboundChannelFunds::PushMsat(orig_a, ..) => InboundChannelFunds::PushMsat(*orig_a),
			lightning::events::InboundChannelFunds::DualFunded => InboundChannelFunds::DualFunded,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InboundChannelFunds are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::InboundChannelFunds {
		match self {
			InboundChannelFunds::PushMsat(orig_a) => lightning::events::InboundChannelFunds::PushMsat(orig_a),
			InboundChannelFunds::DualFunded => lightning::events::InboundChannelFunds::DualFunded,
		}
	}
}

/// Identifies the channel and specific HTLC for the inbound edge of a forwarded payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct InboundHTLCLocator {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::InboundHTLCLocator>,
}
impl core::fmt::Debug for InboundHTLCLocator {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InboundHTLCLocator {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl InboundHTLCLocator {
	/// Constructs a new InboundHTLCLocator given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, htlc_id_arg: Option<u64>, amount_msat_arg: Option<u64>, user_channel_id_arg: Option<u128>, node_id_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::InboundHTLCLocator {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			htlc_id: htlc_id_arg.map(|inner_arg| inner_arg),
			amount_msat: amount_msat_arg.map(|inner_arg| inner_arg),
			user_channel_id: user_channel_id_arg.map(|inner_arg| inner_arg),
			node_id: node_id_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the InboundHTLCLocator object into a byte array which can be read by InboundHTLCLocator::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InboundHTLCLocator from a byte array, created by InboundHTLCLocator::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::events::InboundHTLCLocator as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel that the HTLC was received on.
	///
	/// The returned value is a copy: changing it does not change this InboundHTLCLocator. To change this
	/// InboundHTLCLocator, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel that the HTLC was received on.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this InboundHTLCLocator.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The HTLC ID within the channel `channel_id`.
	///
	/// This is only `None` for events serialized by versions prior to 0.3.
	pub fn get_htlc_id(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The HTLC ID within the channel `channel_id`.
	///
	/// This is only `None` for events serialized by versions prior to 0.3.
	pub fn set_htlc_id(&self, val: Option<u64>) {
		self.inner.write().unwrap().htlc_id = val.map(|inner_arg| inner_arg);
	}
	/// The amount, in milli-satoshis, of the HTLC that was received, if known.
	pub fn get_amount_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The amount, in milli-satoshis, of the HTLC that was received, if known.
	pub fn set_amount_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().amount_msat = val.map(|inner_arg| inner_arg);
	}
	/// The `user_channel_id` for `channel_id`.
	///
	/// This will be `None` if the payment was settled via an on-chain transaction. It will also
	/// be `None` for events serialized by versions prior to 0.0.122.
	pub fn get_user_channel_id(&self) -> Option<u128> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).user_channel_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The `user_channel_id` for `channel_id`.
	///
	/// This will be `None` if the payment was settled via an on-chain transaction. It will also
	/// be `None` for events serialized by versions prior to 0.0.122.
	pub fn set_user_channel_id(&self, val: Option<u128>) {
		self.inner.write().unwrap().user_channel_id = val.map(|inner_arg| inner_arg);
	}
	/// The public key identity of the node that the HTLC was received from.
	///
	/// This is only `None` for HTLCs received prior to 0.1 or for events serialized by versions
	/// prior to 0.1.
	pub fn get_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The public key identity of the node that the HTLC was received from.
	///
	/// This is only `None` for HTLCs received prior to 0.1 or for events serialized by versions
	/// prior to 0.1.
	pub fn set_node_id(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().node_id = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this InboundHTLCLocator: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Identifies the channel and HTLC for the outbound edge of a forwarded payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct OutboundHTLCLocator {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::OutboundHTLCLocator>,
}
impl core::fmt::Debug for OutboundHTLCLocator {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OutboundHTLCLocator {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl OutboundHTLCLocator {
	/// Constructs a new OutboundHTLCLocator given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, amount_msat_arg: Option<u64>, user_channel_id_arg: Option<u128>, node_id_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::OutboundHTLCLocator {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			amount_msat: amount_msat_arg.map(|inner_arg| inner_arg),
			user_channel_id: user_channel_id_arg.map(|inner_arg| inner_arg),
			node_id: node_id_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the OutboundHTLCLocator object into a byte array which can be read by OutboundHTLCLocator::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OutboundHTLCLocator from a byte array, created by OutboundHTLCLocator::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::events::OutboundHTLCLocator as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel that the HTLC was sent on.
	///
	/// The returned value is a copy: changing it does not change this OutboundHTLCLocator. To change this
	/// OutboundHTLCLocator, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel that the HTLC was sent on.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OutboundHTLCLocator.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The amount, in milli-satoshis, of the HTLC that was sent, if known.
	pub fn get_amount_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The amount, in milli-satoshis, of the HTLC that was sent, if known.
	pub fn set_amount_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().amount_msat = val.map(|inner_arg| inner_arg);
	}
	/// The `user_channel_id` for `channel_id`.
	///
	/// This will be `None` if the payment was settled via an on-chain transaction. It will also
	/// be `None` for events serialized by versions prior to 0.0.122.
	pub fn get_user_channel_id(&self) -> Option<u128> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).user_channel_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The `user_channel_id` for `channel_id`.
	///
	/// This will be `None` if the payment was settled via an on-chain transaction. It will also
	/// be `None` for events serialized by versions prior to 0.0.122.
	pub fn set_user_channel_id(&self, val: Option<u128>) {
		self.inner.write().unwrap().user_channel_id = val.map(|inner_arg| inner_arg);
	}
	/// The public key identity of the node that the HTLC was sent to.
	///
	/// This is only `None` for events serialized by versions prior to 0.1.
	pub fn get_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The public key identity of the node that the HTLC was sent to.
	///
	/// This is only `None` for events serialized by versions prior to 0.1.
	pub fn set_node_id(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().node_id = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this OutboundHTLCLocator: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An Event which you should probably take some action in response to.
///
/// Note that while Writeable and Readable are implemented for Event, you probably shouldn't use
/// them directly as they don't round-trip exactly (for example FundingGenerationReady is never
/// written as it makes no sense to respond to it after reconnecting to peers).
#[derive(Clone, uniffi::Enum)]
pub enum Event {
	/// Used to indicate that the client should generate a funding transaction with the given
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FundingGenerationReady {
		temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		channel_value_satoshis: u64,
		output_script: bitcoin::script::ScriptBuf,
		user_channel_id: u128,
	},
	/// Used to indicate that the counterparty node has provided the signature(s) required to
	/// recover our funds in case they go offline.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FundingTxBroadcastSafe {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		funding_txo: bitcoin::transaction::OutPoint,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		former_temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	},
	/// Indicates that we've been offered a payment and it needs to be claimed via calling
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentClaimable {
		receiver_node_id: Option<bitcoin::secp256k1::PublicKey>,
		payment_hash: lightning_types::payment::PaymentHash,
		onion_fields: Option<std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>>,
		amount_msat: u64,
		counterparty_skimmed_fee_msat: u64,
		purpose: crate::lightning::events::PaymentPurpose,
		receiving_channel_ids: Vec<crate::tuples::TupleChannelIdOptionU128>,
		claim_deadline: Option<u32>,
		payment_id: Option<lightning::ln::channelmanager::PaymentId>,
	},
	/// Indicates a payment has been claimed and we've received money!
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentClaimed {
		receiver_node_id: Option<bitcoin::secp256k1::PublicKey>,
		payment_hash: lightning_types::payment::PaymentHash,
		amount_msat: u64,
		purpose: crate::lightning::events::PaymentPurpose,
		htlcs: Vec<std::sync::Arc<crate::lightning::events::ClaimedHTLC>>,
		sender_intended_total_msat: Option<u64>,
		onion_fields: Option<std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>>,
		payment_id: Option<lightning::ln::channelmanager::PaymentId>,
	},
	/// Indicates that a peer connection with a node is needed in order to send an [`OnionMessage`].
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ConnectionNeeded {
		node_id: bitcoin::secp256k1::PublicKey,
		addresses: Vec<crate::lightning::ln::msgs::SocketAddress>,
	},
	/// Indicates a [`Bolt12Invoice`] in response to an [`InvoiceRequest`] or a [`Refund`] was
	/// received.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	InvoiceReceived {
		payment_id: lightning::ln::channelmanager::PaymentId,
		invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>,
		context: Option<crate::lightning::blinded_path::message::OffersContext>,
		responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>,
	},
	/// Indicates an outbound payment we made succeeded (i.e. it made it all the way to its target
	/// and we got back the payment preimage for it).
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentSent {
		payment_id: Option<lightning::ln::channelmanager::PaymentId>,
		payment_preimage: lightning_types::payment::PaymentPreimage,
		payment_hash: lightning_types::payment::PaymentHash,
		amount_msat: Option<u64>,
		fee_paid_msat: Option<u64>,
		bolt12_invoice: Option<crate::lightning::offers::payer_proof::PaidBolt12Invoice>,
	},
	/// Indicates an outbound payment failed. Individual [`Event::PaymentPathFailed`] events
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentFailed {
		payment_id: lightning::ln::channelmanager::PaymentId,
		payment_hash: Option<lightning_types::payment::PaymentHash>,
		reason: Option<crate::lightning::events::PaymentFailureReason>,
	},
	/// Indicates that a path for an outbound payment was successful.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentPathSuccessful {
		payment_id: lightning::ln::channelmanager::PaymentId,
		payment_hash: Option<lightning_types::payment::PaymentHash>,
		path: std::sync::Arc<crate::lightning::routing::router::Path>,
		hold_times: Vec<u32>,
	},
	/// Indicates an outbound HTLC we sent failed, likely due to an intermediary node being unable to
	/// handle the HTLC.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentPathFailed {
		payment_id: Option<lightning::ln::channelmanager::PaymentId>,
		payment_hash: lightning_types::payment::PaymentHash,
		payment_failed_permanently: bool,
		failure: crate::lightning::events::PathFailure,
		path: std::sync::Arc<crate::lightning::routing::router::Path>,
		short_channel_id: Option<u64>,
		hold_times: Vec<u32>,
	},
	/// Indicates that a probe payment we sent returned successful, i.e., only failed at the destination.
	///
	/// # Failure Behavior and Persistence
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ProbeSuccessful {
		payment_id: lightning::ln::channelmanager::PaymentId,
		payment_hash: lightning_types::payment::PaymentHash,
		path: std::sync::Arc<crate::lightning::routing::router::Path>,
	},
	/// Indicates that a probe payment we sent failed at an intermediary node on the path.
	///
	/// # Failure Behavior and Persistence
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ProbeFailed {
		payment_id: lightning::ln::channelmanager::PaymentId,
		payment_hash: lightning_types::payment::PaymentHash,
		path: std::sync::Arc<crate::lightning::routing::router::Path>,
		short_channel_id: Option<u64>,
	},
	/// Used to indicate that we've intercepted an HTLC forward. This event will only be generated if
	///
	/// (documentation truncated - see the rust-lightning documentation)
	HTLCIntercepted {
		intercept_id: lightning::ln::channelmanager::InterceptId,
		requested_next_hop_scid: u64,
		payment_hash: lightning_types::payment::PaymentHash,
		inbound_amount_msat: u64,
		expected_outbound_amount_msat: u64,
		outgoing_htlc_expiry_block_height: Option<u32>,
	},
	/// Used to indicate that an output which you should know how to spend was confirmed on chain
	/// and is now spendable.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SpendableOutputs {
		outputs: Vec<crate::lightning::sign::SpendableOutputDescriptor>,
		channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
		counterparty_node_id: Option<bitcoin::secp256k1::PublicKey>,
	},
	/// This event is generated when a payment has been successfully forwarded through us and a
	/// forwarding fee earned.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentForwarded {
		prev_htlcs: Vec<std::sync::Arc<crate::lightning::events::InboundHTLCLocator>>,
		next_htlcs: Vec<std::sync::Arc<crate::lightning::events::OutboundHTLCLocator>>,
		total_fee_earned_msat: Option<u64>,
		skimmed_fee_msat: Option<u64>,
		claim_from_onchain_tx: bool,
		outbound_amount_forwarded_msat: u64,
	},
	/// Used to indicate that a channel with the given `channel_id` is being opened and pending
	/// confirmation on-chain.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ChannelPending {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		former_temporary_channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		funding_txo: bitcoin::transaction::OutPoint,
		channel_type: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>,
		funding_redeem_script: Option<bitcoin::script::ScriptBuf>,
	},
	/// Used to indicate that a channel with the given `channel_id` is ready to be used. This event
	/// is emitted when
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ChannelReady {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		funding_txo: Option<bitcoin::transaction::OutPoint>,
		channel_type: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>,
	},
	/// Used to indicate that a channel that got past the initial handshake with the given `channel_id` is in the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ChannelClosed {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		reason: crate::lightning::events::ClosureReason,
		counterparty_node_id: Option<bitcoin::secp256k1::PublicKey>,
		channel_capacity_sats: Option<u64>,
		channel_funding_txo: Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>,
		last_local_balance_msat: Option<u64>,
	},
	/// Used to indicate that a splice for the given `channel_id` has been negotiated, its
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SpliceNegotiated {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		new_funding_txo: bitcoin::transaction::OutPoint,
		channel_type: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>,
		new_funding_redeem_script: bitcoin::script::ScriptBuf,
	},
	/// Used to indicate that a splice negotiation round for the given `channel_id` has failed.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SpliceNegotiationFailed {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		reason: crate::lightning::events::NegotiationFailureReason,
		contribution: Option<std::sync::Arc<crate::lightning::events::FailedSpliceContribution>>,
	},
	/// Used to indicate to the user that they can abandon the funding transaction and recycle the
	/// inputs for another purpose.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	DiscardFunding {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		funding_info: crate::lightning::events::FundingInfo,
	},
	/// Indicates a request to open a new channel by a peer.
	///
	/// This event is triggered for all inbound requests to open a new channel.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OpenChannelRequest {
		temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		inbound_channel_request_counter: u64,
		funding_satoshis: u64,
		channel_negotiation_type: crate::lightning::events::InboundChannelFunds,
		channel_type: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>,
		is_announced: bool,
		params: std::sync::Arc<crate::lightning::ln::msgs::ChannelParameters>,
	},
	/// Indicates that the HTLC was accepted, but could not be processed when or after attempting to
	/// forward it.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	HTLCHandlingFailed {
		prev_channel_ids: Vec<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
		failure_type: crate::lightning::events::HTLCHandlingFailureType,
		failure_reason: Option<crate::lightning::events::HTLCHandlingFailureReason>,
	},
	/// Indicates that a transaction originating from LDK needs to have its fee bumped. This event
	///
	/// (documentation truncated - see the rust-lightning documentation)
	BumpTransaction(crate::lightning::events::bump_transaction::BumpTransactionEvent),
	/// We received an onion message that is intended to be forwarded to a peer
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OnionMessageIntercepted {
		prev_hop: Option<bitcoin::secp256k1::PublicKey>,
		next_hop: crate::lightning::blinded_path::message::NextMessageHop,
		message: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>,
	},
	/// Indicates that an onion message supporting peer has come online and any messages previously
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OnionMessagePeerConnected {
		peer_node_id: bitcoin::secp256k1::PublicKey,
	},
	/// As a static invoice server, we received a [`StaticInvoice`] from an async recipient that wants
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PersistStaticInvoice {
		invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>,
		invoice_request_path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>,
		invoice_slot: u16,
		recipient_id: Vec<u8>,
		invoice_persisted_path: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>,
	},
	/// As a static invoice server, we received an [`InvoiceRequest`] on behalf of an often-offline
	///
	/// (documentation truncated - see the rust-lightning documentation)
	StaticInvoiceRequested {
		recipient_id: Vec<u8>,
		invoice_slot: u16,
		reply_path: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>,
		invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>,
	},
	/// Indicates that a channel funding transaction constructed interactively is ready to be
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FundingTransactionReadyForSigning {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		user_channel_id: u128,
		unsigned_transaction: bitcoin::transaction::Transaction,
	},
}
impl Event {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::Event) -> Self {
		match native {
			lightning::events::Event::FundingGenerationReady { temporary_channel_id, counterparty_node_id, channel_value_satoshis, output_script, user_channel_id, .. } => Event::FundingGenerationReady {
				temporary_channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(temporary_channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				channel_value_satoshis: *channel_value_satoshis,
				output_script: Clone::clone(output_script),
				user_channel_id: *user_channel_id,
			},
			lightning::events::Event::FundingTxBroadcastSafe { channel_id, user_channel_id, funding_txo, counterparty_node_id, former_temporary_channel_id, .. } => Event::FundingTxBroadcastSafe {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				funding_txo: Clone::clone(funding_txo),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				former_temporary_channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(former_temporary_channel_id)) }),
			},
			lightning::events::Event::PaymentClaimable { receiver_node_id, payment_hash, onion_fields, amount_msat, counterparty_skimmed_fee_msat, purpose, receiving_channel_ids, claim_deadline, payment_id, .. } => Event::PaymentClaimable {
				receiver_node_id: receiver_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_hash: Clone::clone(payment_hash),
				onion_fields: onion_fields.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::outbound_payment::RecipientOnionFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				amount_msat: *amount_msat,
				counterparty_skimmed_fee_msat: *counterparty_skimmed_fee_msat,
				purpose: crate::lightning::events::PaymentPurpose::from_native(purpose),
				receiving_channel_ids: receiving_channel_ids.iter().map(|inner_val| crate::tuples::TupleChannelIdOptionU128 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone((&(inner_val).0))) }), b: (&(inner_val).1).as_ref().map(|inner_val| *inner_val), }).collect(),
				claim_deadline: claim_deadline.as_ref().map(|inner_val| *inner_val),
				payment_id: payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::events::Event::PaymentClaimed { receiver_node_id, payment_hash, amount_msat, purpose, htlcs, sender_intended_total_msat, onion_fields, payment_id, .. } => Event::PaymentClaimed {
				receiver_node_id: receiver_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_hash: Clone::clone(payment_hash),
				amount_msat: *amount_msat,
				purpose: crate::lightning::events::PaymentPurpose::from_native(purpose),
				htlcs: htlcs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::ClaimedHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				sender_intended_total_msat: sender_intended_total_msat.as_ref().map(|inner_val| *inner_val),
				onion_fields: onion_fields.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::outbound_payment::RecipientOnionFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				payment_id: payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::events::Event::ConnectionNeeded { node_id, addresses, .. } => Event::ConnectionNeeded {
				node_id: Clone::clone(node_id),
				addresses: addresses.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect(),
			},
			lightning::events::Event::InvoiceReceived { payment_id, invoice, context, responder, .. } => Event::InvoiceReceived {
				payment_id: Clone::clone(payment_id),
				invoice: std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }),
				context: context.as_ref().map(|inner_val| crate::lightning::blinded_path::message::OffersContext::from_native(inner_val)),
				responder: responder.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::events::Event::PaymentSent { payment_id, payment_preimage, payment_hash, amount_msat, fee_paid_msat, bolt12_invoice, .. } => Event::PaymentSent {
				payment_id: payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_preimage: Clone::clone(payment_preimage),
				payment_hash: Clone::clone(payment_hash),
				amount_msat: amount_msat.as_ref().map(|inner_val| *inner_val),
				fee_paid_msat: fee_paid_msat.as_ref().map(|inner_val| *inner_val),
				bolt12_invoice: bolt12_invoice.as_ref().map(|inner_val| crate::lightning::offers::payer_proof::PaidBolt12Invoice::from_native(inner_val)),
			},
			lightning::events::Event::PaymentFailed { payment_id, payment_hash, reason, .. } => Event::PaymentFailed {
				payment_id: Clone::clone(payment_id),
				payment_hash: payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)),
				reason: reason.as_ref().map(|inner_val| crate::lightning::events::PaymentFailureReason::from_native(inner_val)),
			},
			lightning::events::Event::PaymentPathSuccessful { payment_id, payment_hash, path, hold_times, .. } => Event::PaymentPathSuccessful {
				payment_id: Clone::clone(payment_id),
				payment_hash: payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)),
				path: std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }),
				hold_times: hold_times.iter().map(|inner_val| *inner_val).collect(),
			},
			lightning::events::Event::PaymentPathFailed { payment_id, payment_hash, payment_failed_permanently, failure, path, short_channel_id, hold_times, .. } => Event::PaymentPathFailed {
				payment_id: payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				payment_hash: Clone::clone(payment_hash),
				payment_failed_permanently: *payment_failed_permanently,
				failure: crate::lightning::events::PathFailure::from_native(failure),
				path: std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }),
				short_channel_id: short_channel_id.as_ref().map(|inner_val| *inner_val),
				hold_times: hold_times.iter().map(|inner_val| *inner_val).collect(),
			},
			lightning::events::Event::ProbeSuccessful { payment_id, payment_hash, path, .. } => Event::ProbeSuccessful {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
				path: std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }),
			},
			lightning::events::Event::ProbeFailed { payment_id, payment_hash, path, short_channel_id, .. } => Event::ProbeFailed {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
				path: std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }),
				short_channel_id: short_channel_id.as_ref().map(|inner_val| *inner_val),
			},
			lightning::events::Event::HTLCIntercepted { intercept_id, requested_next_hop_scid, payment_hash, inbound_amount_msat, expected_outbound_amount_msat, outgoing_htlc_expiry_block_height, .. } => Event::HTLCIntercepted {
				intercept_id: Clone::clone(intercept_id),
				requested_next_hop_scid: *requested_next_hop_scid,
				payment_hash: Clone::clone(payment_hash),
				inbound_amount_msat: *inbound_amount_msat,
				expected_outbound_amount_msat: *expected_outbound_amount_msat,
				outgoing_htlc_expiry_block_height: outgoing_htlc_expiry_block_height.as_ref().map(|inner_val| *inner_val),
			},
			lightning::events::Event::SpendableOutputs { outputs, channel_id, counterparty_node_id, .. } => Event::SpendableOutputs {
				outputs: outputs.iter().map(|inner_val| crate::lightning::sign::SpendableOutputDescriptor::from_native(inner_val)).collect(),
				channel_id: channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				counterparty_node_id: counterparty_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::events::Event::PaymentForwarded { prev_htlcs, next_htlcs, total_fee_earned_msat, skimmed_fee_msat, claim_from_onchain_tx, outbound_amount_forwarded_msat, .. } => Event::PaymentForwarded {
				prev_htlcs: prev_htlcs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::InboundHTLCLocator { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				next_htlcs: next_htlcs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::OutboundHTLCLocator { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				total_fee_earned_msat: total_fee_earned_msat.as_ref().map(|inner_val| *inner_val),
				skimmed_fee_msat: skimmed_fee_msat.as_ref().map(|inner_val| *inner_val),
				claim_from_onchain_tx: *claim_from_onchain_tx,
				outbound_amount_forwarded_msat: *outbound_amount_forwarded_msat,
			},
			lightning::events::Event::ChannelPending { channel_id, user_channel_id, former_temporary_channel_id, counterparty_node_id, funding_txo, channel_type, funding_redeem_script, .. } => Event::ChannelPending {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				former_temporary_channel_id: former_temporary_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				funding_txo: Clone::clone(funding_txo),
				channel_type: channel_type.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				funding_redeem_script: funding_redeem_script.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::events::Event::ChannelReady { channel_id, user_channel_id, counterparty_node_id, funding_txo, channel_type, .. } => Event::ChannelReady {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				counterparty_node_id: Clone::clone(counterparty_node_id),
				funding_txo: funding_txo.as_ref().map(|inner_val| Clone::clone(inner_val)),
				channel_type: std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(channel_type)) }),
			},
			lightning::events::Event::ChannelClosed { channel_id, user_channel_id, reason, counterparty_node_id, channel_capacity_sats, channel_funding_txo, last_local_balance_msat, .. } => Event::ChannelClosed {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				reason: crate::lightning::events::ClosureReason::from_native(reason),
				counterparty_node_id: counterparty_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				channel_capacity_sats: channel_capacity_sats.as_ref().map(|inner_val| *inner_val),
				channel_funding_txo: channel_funding_txo.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				last_local_balance_msat: last_local_balance_msat.as_ref().map(|inner_val| *inner_val),
			},
			lightning::events::Event::SpliceNegotiated { channel_id, user_channel_id, counterparty_node_id, new_funding_txo, channel_type, new_funding_redeem_script, .. } => Event::SpliceNegotiated {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				counterparty_node_id: Clone::clone(counterparty_node_id),
				new_funding_txo: Clone::clone(new_funding_txo),
				channel_type: std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(channel_type)) }),
				new_funding_redeem_script: Clone::clone(new_funding_redeem_script),
			},
			lightning::events::Event::SpliceNegotiationFailed { channel_id, user_channel_id, counterparty_node_id, reason, contribution, .. } => Event::SpliceNegotiationFailed {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				counterparty_node_id: Clone::clone(counterparty_node_id),
				reason: crate::lightning::events::NegotiationFailureReason::from_native(reason),
				contribution: contribution.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::events::FailedSpliceContribution { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::events::Event::DiscardFunding { channel_id, funding_info, .. } => Event::DiscardFunding {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				funding_info: crate::lightning::events::FundingInfo::from_native(funding_info),
			},
			lightning::events::Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, inbound_channel_request_counter, funding_satoshis, channel_negotiation_type, channel_type, is_announced, params, .. } => Event::OpenChannelRequest {
				temporary_channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(temporary_channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				inbound_channel_request_counter: *inbound_channel_request_counter,
				funding_satoshis: *funding_satoshis,
				channel_negotiation_type: crate::lightning::events::InboundChannelFunds::from_native(channel_negotiation_type),
				channel_type: std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(channel_type)) }),
				is_announced: *is_announced,
				params: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelParameters { inner: std::sync::RwLock::new(Clone::clone(params)) }),
			},
			lightning::events::Event::HTLCHandlingFailed { prev_channel_ids, failure_type, failure_reason, .. } => Event::HTLCHandlingFailed {
				prev_channel_ids: prev_channel_ids.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				failure_type: crate::lightning::events::HTLCHandlingFailureType::from_native(failure_type),
				failure_reason: failure_reason.as_ref().map(|inner_val| crate::lightning::events::HTLCHandlingFailureReason::from_native(inner_val)),
			},
			lightning::events::Event::BumpTransaction(orig_a, ..) => Event::BumpTransaction(crate::lightning::events::bump_transaction::BumpTransactionEvent::from_native(orig_a)),
			lightning::events::Event::OnionMessageIntercepted { prev_hop, next_hop, message, .. } => Event::OnionMessageIntercepted {
				prev_hop: prev_hop.as_ref().map(|inner_val| Clone::clone(inner_val)),
				next_hop: crate::lightning::blinded_path::message::NextMessageHop::from_native(next_hop),
				message: std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(Clone::clone(message)) }),
			},
			lightning::events::Event::OnionMessagePeerConnected { peer_node_id, .. } => Event::OnionMessagePeerConnected {
				peer_node_id: Clone::clone(peer_node_id),
			},
			lightning::events::Event::PersistStaticInvoice { invoice, invoice_request_path, invoice_slot, recipient_id, invoice_persisted_path, .. } => Event::PersistStaticInvoice {
				invoice: std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }),
				invoice_request_path: std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(invoice_request_path)) }),
				invoice_slot: *invoice_slot,
				recipient_id: recipient_id.clone(),
				invoice_persisted_path: std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(invoice_persisted_path)) }),
			},
			lightning::events::Event::StaticInvoiceRequested { recipient_id, invoice_slot, reply_path, invoice_request, .. } => Event::StaticInvoiceRequested {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				reply_path: std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(reply_path)) }),
				invoice_request: std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(invoice_request))) }),
			},
			lightning::events::Event::FundingTransactionReadyForSigning { channel_id, counterparty_node_id, user_channel_id, unsigned_transaction, .. } => Event::FundingTransactionReadyForSigning {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				user_channel_id: *user_channel_id,
				unsigned_transaction: Clone::clone(unsigned_transaction),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Event are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::Event {
		match self {
			Event::FundingGenerationReady { temporary_channel_id, counterparty_node_id, channel_value_satoshis, output_script, user_channel_id, } => lightning::events::Event::FundingGenerationReady {
				temporary_channel_id: { let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				channel_value_satoshis: channel_value_satoshis,
				output_script: output_script,
				user_channel_id: user_channel_id,
			},
			Event::FundingTxBroadcastSafe { channel_id, user_channel_id, funding_txo, counterparty_node_id, former_temporary_channel_id, } => lightning::events::Event::FundingTxBroadcastSafe {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				funding_txo: funding_txo,
				counterparty_node_id: counterparty_node_id,
				former_temporary_channel_id: { let inner_lock = former_temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::PaymentClaimable { receiver_node_id, payment_hash, onion_fields, amount_msat, counterparty_skimmed_fee_msat, purpose, receiving_channel_ids, claim_deadline, payment_id, } => lightning::events::Event::PaymentClaimable {
				receiver_node_id: receiver_node_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				onion_fields: onion_fields.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				amount_msat: amount_msat,
				counterparty_skimmed_fee_msat: counterparty_skimmed_fee_msat,
				purpose: purpose.into_native(),
				receiving_channel_ids: receiving_channel_ids.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, tuple_conv_val.b.map(|inner_arg| inner_arg)) }).collect(),
				claim_deadline: claim_deadline.map(|inner_arg| inner_arg),
				payment_id: payment_id.map(|inner_arg| inner_arg),
			},
			Event::PaymentClaimed { receiver_node_id, payment_hash, amount_msat, purpose, htlcs, sender_intended_total_msat, onion_fields, payment_id, } => lightning::events::Event::PaymentClaimed {
				receiver_node_id: receiver_node_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				amount_msat: amount_msat,
				purpose: purpose.into_native(),
				htlcs: htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				sender_intended_total_msat: sender_intended_total_msat.map(|inner_arg| inner_arg),
				onion_fields: onion_fields.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				payment_id: payment_id.map(|inner_arg| inner_arg),
			},
			Event::ConnectionNeeded { node_id, addresses, } => lightning::events::Event::ConnectionNeeded {
				node_id: node_id,
				addresses: addresses.into_iter().map(|inner_arg| inner_arg.into_native()).collect(),
			},
			Event::InvoiceReceived { payment_id, invoice, context, responder, } => lightning::events::Event::InvoiceReceived {
				payment_id: payment_id,
				invoice: { let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				context: context.map(|inner_arg| inner_arg.into_native()),
				responder: responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			Event::PaymentSent { payment_id, payment_preimage, payment_hash, amount_msat, fee_paid_msat, bolt12_invoice, } => lightning::events::Event::PaymentSent {
				payment_id: payment_id.map(|inner_arg| inner_arg),
				payment_preimage: payment_preimage,
				payment_hash: payment_hash,
				amount_msat: amount_msat.map(|inner_arg| inner_arg),
				fee_paid_msat: fee_paid_msat.map(|inner_arg| inner_arg),
				bolt12_invoice: bolt12_invoice.map(|inner_arg| inner_arg.into_native()),
			},
			Event::PaymentFailed { payment_id, payment_hash, reason, } => lightning::events::Event::PaymentFailed {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
				reason: reason.map(|inner_arg| inner_arg.into_native()),
			},
			Event::PaymentPathSuccessful { payment_id, payment_hash, path, hold_times, } => lightning::events::Event::PaymentPathSuccessful {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				hold_times: hold_times.into_iter().map(|inner_arg| inner_arg).collect(),
			},
			Event::PaymentPathFailed { payment_id, payment_hash, payment_failed_permanently, failure, path, short_channel_id, hold_times, } => lightning::events::Event::PaymentPathFailed {
				payment_id: payment_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				payment_failed_permanently: payment_failed_permanently,
				failure: failure.into_native(),
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				short_channel_id: short_channel_id.map(|inner_arg| inner_arg),
				hold_times: hold_times.into_iter().map(|inner_arg| inner_arg).collect(),
			},
			Event::ProbeSuccessful { payment_id, payment_hash, path, } => lightning::events::Event::ProbeSuccessful {
				payment_id: payment_id,
				payment_hash: payment_hash,
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::ProbeFailed { payment_id, payment_hash, path, short_channel_id, } => lightning::events::Event::ProbeFailed {
				payment_id: payment_id,
				payment_hash: payment_hash,
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				short_channel_id: short_channel_id.map(|inner_arg| inner_arg),
			},
			Event::HTLCIntercepted { intercept_id, requested_next_hop_scid, payment_hash, inbound_amount_msat, expected_outbound_amount_msat, outgoing_htlc_expiry_block_height, } => lightning::events::Event::HTLCIntercepted {
				intercept_id: intercept_id,
				requested_next_hop_scid: requested_next_hop_scid,
				payment_hash: payment_hash,
				inbound_amount_msat: inbound_amount_msat,
				expected_outbound_amount_msat: expected_outbound_amount_msat,
				outgoing_htlc_expiry_block_height: outgoing_htlc_expiry_block_height.map(|inner_arg| inner_arg),
			},
			Event::SpendableOutputs { outputs, channel_id, counterparty_node_id, } => lightning::events::Event::SpendableOutputs {
				outputs: outputs.into_iter().map(|inner_arg| inner_arg.into_native()).collect(),
				channel_id: channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				counterparty_node_id: counterparty_node_id.map(|inner_arg| inner_arg),
			},
			Event::PaymentForwarded { prev_htlcs, next_htlcs, total_fee_earned_msat, skimmed_fee_msat, claim_from_onchain_tx, outbound_amount_forwarded_msat, } => lightning::events::Event::PaymentForwarded {
				prev_htlcs: prev_htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				next_htlcs: next_htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				total_fee_earned_msat: total_fee_earned_msat.map(|inner_arg| inner_arg),
				skimmed_fee_msat: skimmed_fee_msat.map(|inner_arg| inner_arg),
				claim_from_onchain_tx: claim_from_onchain_tx,
				outbound_amount_forwarded_msat: outbound_amount_forwarded_msat,
			},
			Event::ChannelPending { channel_id, user_channel_id, former_temporary_channel_id, counterparty_node_id, funding_txo, channel_type, funding_redeem_script, } => lightning::events::Event::ChannelPending {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				former_temporary_channel_id: former_temporary_channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				counterparty_node_id: counterparty_node_id,
				funding_txo: funding_txo,
				channel_type: channel_type.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				funding_redeem_script: funding_redeem_script.map(|inner_arg| inner_arg),
			},
			Event::ChannelReady { channel_id, user_channel_id, counterparty_node_id, funding_txo, channel_type, } => lightning::events::Event::ChannelReady {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				funding_txo: funding_txo.map(|inner_arg| inner_arg),
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::ChannelClosed { channel_id, user_channel_id, reason, counterparty_node_id, channel_capacity_sats, channel_funding_txo, last_local_balance_msat, } => lightning::events::Event::ChannelClosed {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				reason: reason.into_native(),
				counterparty_node_id: counterparty_node_id.map(|inner_arg| inner_arg),
				channel_capacity_sats: channel_capacity_sats.map(|inner_arg| inner_arg),
				channel_funding_txo: channel_funding_txo.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				last_local_balance_msat: last_local_balance_msat.map(|inner_arg| inner_arg),
			},
			Event::SpliceNegotiated { channel_id, user_channel_id, counterparty_node_id, new_funding_txo, channel_type, new_funding_redeem_script, } => lightning::events::Event::SpliceNegotiated {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				new_funding_txo: new_funding_txo,
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				new_funding_redeem_script: new_funding_redeem_script,
			},
			Event::SpliceNegotiationFailed { channel_id, user_channel_id, counterparty_node_id, reason, contribution, } => lightning::events::Event::SpliceNegotiationFailed {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				reason: reason.into_native(),
				contribution: contribution.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			Event::DiscardFunding { channel_id, funding_info, } => lightning::events::Event::DiscardFunding {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				funding_info: funding_info.into_native(),
			},
			Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, inbound_channel_request_counter, funding_satoshis, channel_negotiation_type, channel_type, is_announced, params, } => lightning::events::Event::OpenChannelRequest {
				temporary_channel_id: { let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				inbound_channel_request_counter: inbound_channel_request_counter,
				funding_satoshis: funding_satoshis,
				channel_negotiation_type: channel_negotiation_type.into_native(),
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				is_announced: is_announced,
				params: { let inner_lock = params.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::HTLCHandlingFailed { prev_channel_ids, failure_type, failure_reason, } => lightning::events::Event::HTLCHandlingFailed {
				prev_channel_ids: prev_channel_ids.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				failure_type: failure_type.into_native(),
				failure_reason: failure_reason.map(|inner_arg| inner_arg.into_native()),
			},
			Event::BumpTransaction(orig_a) => lightning::events::Event::BumpTransaction(orig_a.into_native()),
			Event::OnionMessageIntercepted { prev_hop, next_hop, message, } => lightning::events::Event::OnionMessageIntercepted {
				prev_hop: prev_hop.map(|inner_arg| inner_arg),
				next_hop: next_hop.into_native(),
				message: { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::OnionMessagePeerConnected { peer_node_id, } => lightning::events::Event::OnionMessagePeerConnected {
				peer_node_id: peer_node_id,
			},
			Event::PersistStaticInvoice { invoice, invoice_request_path, invoice_slot, recipient_id, invoice_persisted_path, } => lightning::events::Event::PersistStaticInvoice {
				invoice: { let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_request_path: { let inner_lock = invoice_request_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_slot: invoice_slot,
				recipient_id: recipient_id,
				invoice_persisted_path: { let inner_lock = invoice_persisted_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			Event::StaticInvoiceRequested { recipient_id, invoice_slot, reply_path, invoice_request, } => lightning::events::Event::StaticInvoiceRequested {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				reply_path: { let inner_lock = reply_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_request: { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&**inner_lock) },
			},
			Event::FundingTransactionReadyForSigning { channel_id, counterparty_node_id, user_channel_id, unsigned_transaction, } => lightning::events::Event::FundingTransactionReadyForSigning {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				user_channel_id: user_channel_id,
				unsigned_transaction: unsigned_transaction,
			},
		}
	}
}

/// Serialize the Event into a byte array which can be read by event_read
#[uniffi::export]
pub fn event_write(obj: crate::lightning::events::Event) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a Event from a byte array, created by event_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn event_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::Event>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::events::Event as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::Event::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The implementation of EventsProvider an [`AnyEventsProvider`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away).
/// This is what native code generic over a EventsProvider is instantiated with (through the [`AnyEventsProvider`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum EventsProviderImpl {
	/// A [`crate::lightning::chain::chainmonitor::ChainMonitor`]
	ChainMonitor(std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>),
	/// A [`crate::lightning::ln::channelmanager::ChannelManager`]
	ChannelManager(std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>),
	/// A [`crate::lightning::onion_message::messenger::OnionMessenger`]
	OnionMessenger(std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessenger>),
}
impl lightning::events::EventsProvider for EventsProviderImpl {
	#[inline]
	fn process_pending_events<H: core::ops::Deref>(&self, handler: H) where H::Target: lightning::events::EventHandler {
		match self {
			EventsProviderImpl::ChainMonitor(this_impl) => lightning::events::EventsProvider::process_pending_events(&*this_impl.inner, handler),
			EventsProviderImpl::ChannelManager(this_impl) => lightning::events::EventsProvider::process_pending_events(&*this_impl.inner, handler),
			EventsProviderImpl::OnionMessenger(this_impl) => lightning::events::EventsProvider::process_pending_events(&*this_impl.inner, handler),
		}
	}
}

/// Some implementation of EventsProvider: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChainMonitor`], [`ChannelManager`], [`OnionMessenger`]) return this from
/// their `as_events_provider` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyEventsProvider` keeps the object it came from alive, and so does whatever it is passed
/// to, for as long as that holds it. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyEventsProvider {
	/// The implementation held
	pub(crate) inner: EventsProviderImpl,
}
impl core::ops::Deref for AnyEventsProvider {
	type Target = EventsProviderImpl;
	fn deref(&self) -> &EventsProviderImpl { &self.inner }
}
impl lightning::events::EventsProvider for AnyEventsProvider {
	#[inline]
	fn process_pending_events<H: core::ops::Deref>(&self, handler: H) where H::Target: lightning::events::EventHandler {
		lightning::events::EventsProvider::process_pending_events(&self.inner, handler)
	}
}
#[uniffi::export]
impl AnyEventsProvider {
	/// Processes any events generated since the last call using the given event handler.
	///
	/// See the trait-level documentation for requirements.
	pub fn process_pending_events(&self, handler: std::sync::Arc<crate::lightning::events::AnyEventHandler>) {
		let mut ret = lightning::events::EventsProvider::process_pending_events(&self.inner, Clone::clone(&*handler));
		ret
	}
}

/// An error type that may be returned to LDK in order to safely abort event handling if it can't
/// currently succeed (e.g., due to a persistence failure).
///
/// Depending on the type, LDK may ensure the event is persisted and will eventually be replayed.
/// Please refer to the documentation of each [`Event`] variant for more details.
///
/// (Natively a struct, mapped as a single-variant error enum - named after the struct, its
/// fields those of the variant `Struct` - so that trait implementations can raise it.)
#[derive(Clone, uniffi::Error)]
pub enum ReplayEvent {
	/// The ReplayEvent (which is a struct natively: this variant has no native name)
	Struct,
}
impl ReplayEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::ReplayEvent) -> Self {
		let _ = native;
		ReplayEvent::Struct
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::ReplayEvent {
		lightning::events::ReplayEvent()
	}
}
impl core::fmt::Display for ReplayEvent {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("ReplayEvent")
	}
}
impl core::fmt::Debug for ReplayEvent {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for ReplayEvent {}

/// A trait implemented for objects handling events from [`EventsProvider`].
///
/// An async variation also exists for implementations of [`EventsProvider`] that support async
/// event handling. The async event handler should satisfy the generic bounds: `F:
/// core::future::Future<Output = Result<(), ReplayEvent>>, H: Fn(Event) -> F`.
///
/// (This is the interface implementations of EventHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyEventHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyEventHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait EventHandler: Send + Sync {
	/// Handles the given [`Event`].
	///
	/// See [`EventsProvider`] for details that must be considered when implementing this method.
	fn handle_event(&self, event: crate::lightning::events::Event) -> Result<(), crate::lightning::events::ReplayEvent>;
}

/// A holder for a (possibly foreign-language) implementation of EventHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct EventHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn EventHandler>,
}
impl lightning::events::EventHandler for EventHandlerAdapter {
	fn handle_event(&self, event: lightning::events::Event) -> Result<(), lightning::events::ReplayEvent> {
		let mut ret = self.inner.handle_event(crate::lightning::events::Event::from_native(&event));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
}

/// The implementation of EventHandler an [`AnyEventHandler`] holds: a (possibly foreign-language) implementation
/// of the [`EventHandler`] trait, called through its adapter.
/// This is what native code generic over a EventHandler is instantiated with (through the [`AnyEventHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum EventHandlerImpl {
	/// A (possibly foreign-language) implementation of [`EventHandler`]
	Foreign(EventHandlerAdapter),
}
impl lightning::events::EventHandler for EventHandlerImpl {
	#[inline]
	fn handle_event(&self, event: lightning::events::Event) -> Result<(), lightning::events::ReplayEvent> {
		match self {
			EventHandlerImpl::Foreign(this_impl) => lightning::events::EventHandler::handle_event(this_impl, event),
		}
	}
}

/// Some implementation of EventHandler: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`EventHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyEventHandler` keeps the implementation it holds alive, and so does whatever it is passed
/// to, for as long as that holds it: the application may release the `AnyEventHandler` itself right
/// after passing it on. An implementation must not store an `AnyEventHandler` of itself, nor
/// anything else which holds it - directly or through other objects: neither would ever be freed.
/// Make the `AnyEventHandler` where it is passed instead. An implementation which needs an object
/// it was given to holds a weak reference (of its language) to the very object the application
/// keeps, or releases its reference at shutdown. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyEventHandler {
	/// The implementation held
	pub(crate) inner: EventHandlerImpl,
}
impl core::ops::Deref for AnyEventHandler {
	type Target = EventHandlerImpl;
	fn deref(&self) -> &EventHandlerImpl { &self.inner }
}
impl lightning::events::EventHandler for AnyEventHandler {
	#[inline]
	fn handle_event(&self, event: lightning::events::Event) -> Result<(), lightning::events::ReplayEvent> {
		lightning::events::EventHandler::handle_event(&self.inner, event)
	}
}
#[uniffi::export]
impl AnyEventHandler {
	/// Wraps an implementation of the [`EventHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyEventHandler` keeps `implementation` alive, and so does whatever it is passed
	/// to, for as long as that holds it. Do not store it in `implementation` itself, which would then
	/// never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn EventHandler>) -> Self {
		Self { inner: EventHandlerImpl::Foreign(EventHandlerAdapter { inner: implementation }) }
	}
	/// Handles the given [`Event`].
	///
	/// See [`EventsProvider`] for details that must be considered when implementing this method.
	pub fn handle_event(&self, event: crate::lightning::events::Event) -> Result<(), crate::lightning::events::ReplayEvent> {
		let mut ret = lightning::events::EventHandler::handle_event(&self.inner, event.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::events::ReplayEvent::from_native(&e)),
		}
	}
}
