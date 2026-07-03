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
	OutPoint {
		/// The outpoint of the funding
		outpoint: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>,
	},
}
impl FundingInfo {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::FundingInfo) -> Self {
		match native {
			lightning::events::FundingInfo::Tx { transaction, .. } => FundingInfo::Tx {
				transaction: Clone::clone(transaction),
			},
			lightning::events::FundingInfo::OutPoint { outpoint, .. } => FundingInfo::OutPoint {
				outpoint: std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(outpoint)) }),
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
			FundingInfo::OutPoint { outpoint, } => lightning::events::FundingInfo::OutPoint {
				outpoint: { let inner_lock = outpoint.inner.read().unwrap(); Clone::clone(&*inner_lock) },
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
pub fn funding_info_read(ser: Vec<u8>) -> Result<crate::lightning::events::FundingInfo, crate::LdkError> {
	match <lightning::events::FundingInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::FundingInfo::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
	}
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
pub fn payment_purpose_read(ser: Vec<u8>) -> Result<crate::lightning::events::PaymentPurpose, crate::LdkError> {
	match <lightning::events::PaymentPurpose as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::PaymentPurpose::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
pub struct ClaimedHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::ClaimedHTLC>,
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
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::ClaimedHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ClaimedHTLC { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The counterparty of the channel.
	///
	/// This value will always be `None` for objects serialized with LDK versions prior to 0.2 and
	/// `Some` otherwise.
	pub fn get_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.counterparty_node_id;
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
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The `channel_id` of the channel over which the HTLC was received.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The `user_channel_id` of the channel over which the HTLC was received. This is the value
	/// passed in to [`ChannelManager::create_channel`] for outbound channels, or to
	/// [`ChannelManager::accept_inbound_channel`] for inbound channels if
	/// [`UserConfig::manually_accept_inbound_channels`] config flag is set to true. Otherwise
	/// `user_channel_id` will be randomized for an inbound channel.
	///
	/// This field will be zero for a payment that was serialized prior to LDK version 0.0.117. (This
	/// should only happen in the case that a payment was claimable prior to LDK version 0.0.117, but
	/// was not actually claimed until after upgrading.)
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_user_channel_id(&self) -> u128 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.user_channel_id;
		*inner_val
	}
	/// The `user_channel_id` of the channel over which the HTLC was received. This is the value
	/// passed in to [`ChannelManager::create_channel`] for outbound channels, or to
	/// [`ChannelManager::accept_inbound_channel`] for inbound channels if
	/// [`UserConfig::manually_accept_inbound_channels`] config flag is set to true. Otherwise
	/// `user_channel_id` will be randomized for an inbound channel.
	///
	/// This field will be zero for a payment that was serialized prior to LDK version 0.0.117. (This
	/// should only happen in the case that a payment was claimable prior to LDK version 0.0.117, but
	/// was not actually claimed until after upgrading.)
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_user_channel_id(&self, val: u128) {
		self.inner.write().unwrap().user_channel_id = val;
	}
	/// The block height at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.cltv_expiry;
		*inner_val
	}
	/// The block height at which this HTLC expires.
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The amount (in msats) of this part of an MPP.
	pub fn get_value_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.value_msat;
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
		let inner_val = &inner_lock.counterparty_skimmed_fee_msat;
		*inner_val
	}
	/// The extra fee our counterparty skimmed off the top of this HTLC, if any.
	///
	/// This value will always be 0 for [`ClaimedHTLC`]s serialized with LDK versions prior to
	/// 0.0.119.
	pub fn set_counterparty_skimmed_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().counterparty_skimmed_fee_msat = val;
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
		}
	}
}

/// Serialize the HTLCHandlingFailureType into a byte array which can be read by h_t_l_c_handling_failure_type_read
#[uniffi::export]
pub fn h_t_l_c_handling_failure_type_write(obj: crate::lightning::events::HTLCHandlingFailureType) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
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

/// Serialize the HTLCHandlingFailureReason into a byte array which can be read by h_t_l_c_handling_failure_reason_read
#[uniffi::export]
pub fn h_t_l_c_handling_failure_reason_write(obj: crate::lightning::events::HTLCHandlingFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a HTLCHandlingFailureReason from a byte array, created by h_t_l_c_handling_failure_reason_write
#[uniffi::export]
pub fn h_t_l_c_handling_failure_reason_read(ser: Vec<u8>) -> Result<crate::lightning::events::HTLCHandlingFailureReason, crate::LdkError> {
	match <lightning::events::HTLCHandlingFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::HTLCHandlingFailureReason::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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

/// An Event which you should probably take some action in response to.
///
/// Note that while Writeable and Readable are implemented for Event, you probably shouldn't use
/// them directly as they don't round-trip exactly (for example FundingGenerationReady is never
/// written as it makes no sense to respond to it after reconnecting to peers).
#[derive(uniffi::Object)]
pub struct Event {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::Event>,
}
#[uniffi::export]
impl Event {
	/// Serialize the Event object into a byte array which can be read by Event::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::events::Event::FundingGenerationReady { .. } => "FundingGenerationReady".to_owned(),
			lightning::events::Event::FundingTxBroadcastSafe { .. } => "FundingTxBroadcastSafe".to_owned(),
			lightning::events::Event::PaymentClaimable { .. } => "PaymentClaimable".to_owned(),
			lightning::events::Event::PaymentClaimed { .. } => "PaymentClaimed".to_owned(),
			lightning::events::Event::ConnectionNeeded { .. } => "ConnectionNeeded".to_owned(),
			lightning::events::Event::InvoiceReceived { .. } => "InvoiceReceived".to_owned(),
			lightning::events::Event::PaymentSent { .. } => "PaymentSent".to_owned(),
			lightning::events::Event::PaymentFailed { .. } => "PaymentFailed".to_owned(),
			lightning::events::Event::PaymentPathSuccessful { .. } => "PaymentPathSuccessful".to_owned(),
			lightning::events::Event::PaymentPathFailed { .. } => "PaymentPathFailed".to_owned(),
			lightning::events::Event::ProbeSuccessful { .. } => "ProbeSuccessful".to_owned(),
			lightning::events::Event::ProbeFailed { .. } => "ProbeFailed".to_owned(),
			lightning::events::Event::HTLCIntercepted { .. } => "HTLCIntercepted".to_owned(),
			lightning::events::Event::SpendableOutputs { .. } => "SpendableOutputs".to_owned(),
			lightning::events::Event::PaymentForwarded { .. } => "PaymentForwarded".to_owned(),
			lightning::events::Event::ChannelPending { .. } => "ChannelPending".to_owned(),
			lightning::events::Event::ChannelReady { .. } => "ChannelReady".to_owned(),
			lightning::events::Event::ChannelClosed { .. } => "ChannelClosed".to_owned(),
			lightning::events::Event::SplicePending { .. } => "SplicePending".to_owned(),
			lightning::events::Event::SpliceFailed { .. } => "SpliceFailed".to_owned(),
			lightning::events::Event::DiscardFunding { .. } => "DiscardFunding".to_owned(),
			lightning::events::Event::OpenChannelRequest { .. } => "OpenChannelRequest".to_owned(),
			lightning::events::Event::HTLCHandlingFailed { .. } => "HTLCHandlingFailed".to_owned(),
			lightning::events::Event::BumpTransaction(..) => "BumpTransaction".to_owned(),
			lightning::events::Event::OnionMessageIntercepted { .. } => "OnionMessageIntercepted".to_owned(),
			lightning::events::Event::OnionMessagePeerConnected { .. } => "OnionMessagePeerConnected".to_owned(),
			lightning::events::Event::PersistStaticInvoice { .. } => "PersistStaticInvoice".to_owned(),
			lightning::events::Event::StaticInvoiceRequested { .. } => "StaticInvoiceRequested".to_owned(),
			lightning::events::Event::FundingTransactionReadyForSigning { .. } => "FundingTransactionReadyForSigning".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the temporary_channel_id of a FundingGenerationReady, or None for other variants
	pub fn funding_generation_ready_temporary_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::FundingGenerationReady { temporary_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(temporary_channel_id)) }))
		} else { None }
	}
	/// Returns the counterparty_node_id of a FundingGenerationReady, or None for other variants
	pub fn funding_generation_ready_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::FundingGenerationReady { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the channel_value_satoshis of a FundingGenerationReady, or None for other variants
	pub fn funding_generation_ready_channel_value_satoshis(&self) -> Option<u64> {
		if let lightning::events::Event::FundingGenerationReady { channel_value_satoshis, .. } = &*self.inner.read().unwrap() {
			Some(*channel_value_satoshis)
		} else { None }
	}
	/// Returns the output_script of a FundingGenerationReady, or None for other variants
	pub fn funding_generation_ready_output_script(&self) -> Option<bitcoin::script::ScriptBuf> {
		if let lightning::events::Event::FundingGenerationReady { output_script, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(output_script))
		} else { None }
	}
	/// Returns the user_channel_id of a FundingGenerationReady, or None for other variants
	pub fn funding_generation_ready_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::FundingGenerationReady { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the channel_id of a FundingTxBroadcastSafe, or None for other variants
	pub fn funding_tx_broadcast_safe_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::FundingTxBroadcastSafe { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a FundingTxBroadcastSafe, or None for other variants
	pub fn funding_tx_broadcast_safe_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::FundingTxBroadcastSafe { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the funding_txo of a FundingTxBroadcastSafe, or None for other variants
	pub fn funding_tx_broadcast_safe_funding_txo(&self) -> Option<bitcoin::transaction::OutPoint> {
		if let lightning::events::Event::FundingTxBroadcastSafe { funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(funding_txo))
		} else { None }
	}
	/// Returns the counterparty_node_id of a FundingTxBroadcastSafe, or None for other variants
	pub fn funding_tx_broadcast_safe_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::FundingTxBroadcastSafe { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the former_temporary_channel_id of a FundingTxBroadcastSafe, or None for other variants
	pub fn funding_tx_broadcast_safe_former_temporary_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::FundingTxBroadcastSafe { former_temporary_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(former_temporary_channel_id)) }))
		} else { None }
	}
	/// Returns the receiver_node_id of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_receiver_node_id(&self) -> Option<Option<bitcoin::secp256k1::PublicKey>> {
		if let lightning::events::Event::PaymentClaimable { receiver_node_id, .. } = &*self.inner.read().unwrap() {
			Some(receiver_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::PaymentClaimable { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the onion_fields of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_onion_fields(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>>> {
		if let lightning::events::Event::PaymentClaimable { onion_fields, .. } = &*self.inner.read().unwrap() {
			Some(onion_fields.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::outbound_payment::RecipientOnionFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the amount_msat of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_amount_msat(&self) -> Option<u64> {
		if let lightning::events::Event::PaymentClaimable { amount_msat, .. } = &*self.inner.read().unwrap() {
			Some(*amount_msat)
		} else { None }
	}
	/// Returns the counterparty_skimmed_fee_msat of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_counterparty_skimmed_fee_msat(&self) -> Option<u64> {
		if let lightning::events::Event::PaymentClaimable { counterparty_skimmed_fee_msat, .. } = &*self.inner.read().unwrap() {
			Some(*counterparty_skimmed_fee_msat)
		} else { None }
	}
	/// Returns the purpose of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_purpose(&self) -> Option<crate::lightning::events::PaymentPurpose> {
		if let lightning::events::Event::PaymentClaimable { purpose, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::PaymentPurpose::from_native(purpose))
		} else { None }
	}
	/// Returns the receiving_channel_ids of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_receiving_channel_ids(&self) -> Option<Vec<crate::tuples::TupleChannelIdOptionU128>> {
		if let lightning::events::Event::PaymentClaimable { receiving_channel_ids, .. } = &*self.inner.read().unwrap() {
			Some(receiving_channel_ids.iter().map(|inner_val| crate::tuples::TupleChannelIdOptionU128 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone((&(inner_val).0))) }), b: (&(inner_val).1).as_ref().map(|inner_val| *inner_val), }).collect())
		} else { None }
	}
	/// Returns the claim_deadline of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_claim_deadline(&self) -> Option<Option<u32>> {
		if let lightning::events::Event::PaymentClaimable { claim_deadline, .. } = &*self.inner.read().unwrap() {
			Some(claim_deadline.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the payment_id of a PaymentClaimable, or None for other variants
	pub fn payment_claimable_payment_id(&self) -> Option<Option<lightning::ln::channelmanager::PaymentId>> {
		if let lightning::events::Event::PaymentClaimable { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the receiver_node_id of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_receiver_node_id(&self) -> Option<Option<bitcoin::secp256k1::PublicKey>> {
		if let lightning::events::Event::PaymentClaimed { receiver_node_id, .. } = &*self.inner.read().unwrap() {
			Some(receiver_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::PaymentClaimed { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the amount_msat of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_amount_msat(&self) -> Option<u64> {
		if let lightning::events::Event::PaymentClaimed { amount_msat, .. } = &*self.inner.read().unwrap() {
			Some(*amount_msat)
		} else { None }
	}
	/// Returns the purpose of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_purpose(&self) -> Option<crate::lightning::events::PaymentPurpose> {
		if let lightning::events::Event::PaymentClaimed { purpose, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::PaymentPurpose::from_native(purpose))
		} else { None }
	}
	/// Returns the htlcs of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_htlcs(&self) -> Option<Vec<std::sync::Arc<crate::lightning::events::ClaimedHTLC>>> {
		if let lightning::events::Event::PaymentClaimed { htlcs, .. } = &*self.inner.read().unwrap() {
			Some(htlcs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::ClaimedHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect())
		} else { None }
	}
	/// Returns the sender_intended_total_msat of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_sender_intended_total_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentClaimed { sender_intended_total_msat, .. } = &*self.inner.read().unwrap() {
			Some(sender_intended_total_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the onion_fields of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_onion_fields(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>>> {
		if let lightning::events::Event::PaymentClaimed { onion_fields, .. } = &*self.inner.read().unwrap() {
			Some(onion_fields.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::outbound_payment::RecipientOnionFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the payment_id of a PaymentClaimed, or None for other variants
	pub fn payment_claimed_payment_id(&self) -> Option<Option<lightning::ln::channelmanager::PaymentId>> {
		if let lightning::events::Event::PaymentClaimed { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the node_id of a ConnectionNeeded, or None for other variants
	pub fn connection_needed_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::ConnectionNeeded { node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(node_id))
		} else { None }
	}
	/// Returns the addresses of a ConnectionNeeded, or None for other variants
	pub fn connection_needed_addresses(&self) -> Option<Vec<crate::lightning::ln::msgs::SocketAddress>> {
		if let lightning::events::Event::ConnectionNeeded { addresses, .. } = &*self.inner.read().unwrap() {
			Some(addresses.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect())
		} else { None }
	}
	/// Returns the payment_id of a InvoiceReceived, or None for other variants
	pub fn invoice_received_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		if let lightning::events::Event::InvoiceReceived { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_id))
		} else { None }
	}
	/// Returns the invoice of a InvoiceReceived, or None for other variants
	pub fn invoice_received_invoice(&self) -> Option<std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>> {
		if let lightning::events::Event::InvoiceReceived { invoice, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }))
		} else { None }
	}
	/// Returns the context of a InvoiceReceived, or None for other variants
	pub fn invoice_received_context(&self) -> Option<Option<crate::lightning::blinded_path::message::OffersContext>> {
		if let lightning::events::Event::InvoiceReceived { context, .. } = &*self.inner.read().unwrap() {
			Some(context.as_ref().map(|inner_val| crate::lightning::blinded_path::message::OffersContext::from_native(inner_val)))
		} else { None }
	}
	/// Returns the responder of a InvoiceReceived, or None for other variants
	pub fn invoice_received_responder(&self) -> Option<Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>> {
		if let lightning::events::Event::InvoiceReceived { responder, .. } = &*self.inner.read().unwrap() {
			Some(responder.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the payment_id of a PaymentSent, or None for other variants
	pub fn payment_sent_payment_id(&self) -> Option<Option<lightning::ln::channelmanager::PaymentId>> {
		if let lightning::events::Event::PaymentSent { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the payment_preimage of a PaymentSent, or None for other variants
	pub fn payment_sent_payment_preimage(&self) -> Option<lightning_types::payment::PaymentPreimage> {
		if let lightning::events::Event::PaymentSent { payment_preimage, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_preimage))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentSent, or None for other variants
	pub fn payment_sent_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::PaymentSent { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the amount_msat of a PaymentSent, or None for other variants
	pub fn payment_sent_amount_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentSent { amount_msat, .. } = &*self.inner.read().unwrap() {
			Some(amount_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the fee_paid_msat of a PaymentSent, or None for other variants
	pub fn payment_sent_fee_paid_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentSent { fee_paid_msat, .. } = &*self.inner.read().unwrap() {
			Some(fee_paid_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the bolt12_invoice of a PaymentSent, or None for other variants
	pub fn payment_sent_bolt12_invoice(&self) -> Option<Option<crate::lightning::events::PaidBolt12Invoice>> {
		if let lightning::events::Event::PaymentSent { bolt12_invoice, .. } = &*self.inner.read().unwrap() {
			Some(bolt12_invoice.as_ref().map(|inner_val| crate::lightning::events::PaidBolt12Invoice::from_native(inner_val)))
		} else { None }
	}
	/// Returns the payment_id of a PaymentFailed, or None for other variants
	pub fn payment_failed_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		if let lightning::events::Event::PaymentFailed { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_id))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentFailed, or None for other variants
	pub fn payment_failed_payment_hash(&self) -> Option<Option<lightning_types::payment::PaymentHash>> {
		if let lightning::events::Event::PaymentFailed { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the reason of a PaymentFailed, or None for other variants
	pub fn payment_failed_reason(&self) -> Option<Option<crate::lightning::events::PaymentFailureReason>> {
		if let lightning::events::Event::PaymentFailed { reason, .. } = &*self.inner.read().unwrap() {
			Some(reason.as_ref().map(|inner_val| crate::lightning::events::PaymentFailureReason::from_native(inner_val)))
		} else { None }
	}
	/// Returns the payment_id of a PaymentPathSuccessful, or None for other variants
	pub fn payment_path_successful_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		if let lightning::events::Event::PaymentPathSuccessful { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_id))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentPathSuccessful, or None for other variants
	pub fn payment_path_successful_payment_hash(&self) -> Option<Option<lightning_types::payment::PaymentHash>> {
		if let lightning::events::Event::PaymentPathSuccessful { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the path of a PaymentPathSuccessful, or None for other variants
	pub fn payment_path_successful_path(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::Path>> {
		if let lightning::events::Event::PaymentPathSuccessful { path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }))
		} else { None }
	}
	/// Returns the hold_times of a PaymentPathSuccessful, or None for other variants
	pub fn payment_path_successful_hold_times(&self) -> Option<Vec<u32>> {
		if let lightning::events::Event::PaymentPathSuccessful { hold_times, .. } = &*self.inner.read().unwrap() {
			Some(hold_times.iter().map(|inner_val| *inner_val).collect())
		} else { None }
	}
	/// Returns the payment_id of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_payment_id(&self) -> Option<Option<lightning::ln::channelmanager::PaymentId>> {
		if let lightning::events::Event::PaymentPathFailed { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(payment_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the payment_hash of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::PaymentPathFailed { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the payment_failed_permanently of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_payment_failed_permanently(&self) -> Option<bool> {
		if let lightning::events::Event::PaymentPathFailed { payment_failed_permanently, .. } = &*self.inner.read().unwrap() {
			Some(*payment_failed_permanently)
		} else { None }
	}
	/// Returns the failure of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_failure(&self) -> Option<crate::lightning::events::PathFailure> {
		if let lightning::events::Event::PaymentPathFailed { failure, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::PathFailure::from_native(failure))
		} else { None }
	}
	/// Returns the path of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_path(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::Path>> {
		if let lightning::events::Event::PaymentPathFailed { path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }))
		} else { None }
	}
	/// Returns the short_channel_id of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_short_channel_id(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentPathFailed { short_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(short_channel_id.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the hold_times of a PaymentPathFailed, or None for other variants
	pub fn payment_path_failed_hold_times(&self) -> Option<Vec<u32>> {
		if let lightning::events::Event::PaymentPathFailed { hold_times, .. } = &*self.inner.read().unwrap() {
			Some(hold_times.iter().map(|inner_val| *inner_val).collect())
		} else { None }
	}
	/// Returns the payment_id of a ProbeSuccessful, or None for other variants
	pub fn probe_successful_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		if let lightning::events::Event::ProbeSuccessful { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_id))
		} else { None }
	}
	/// Returns the payment_hash of a ProbeSuccessful, or None for other variants
	pub fn probe_successful_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::ProbeSuccessful { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the path of a ProbeSuccessful, or None for other variants
	pub fn probe_successful_path(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::Path>> {
		if let lightning::events::Event::ProbeSuccessful { path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }))
		} else { None }
	}
	/// Returns the payment_id of a ProbeFailed, or None for other variants
	pub fn probe_failed_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		if let lightning::events::Event::ProbeFailed { payment_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_id))
		} else { None }
	}
	/// Returns the payment_hash of a ProbeFailed, or None for other variants
	pub fn probe_failed_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::ProbeFailed { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the path of a ProbeFailed, or None for other variants
	pub fn probe_failed_path(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::Path>> {
		if let lightning::events::Event::ProbeFailed { path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }))
		} else { None }
	}
	/// Returns the short_channel_id of a ProbeFailed, or None for other variants
	pub fn probe_failed_short_channel_id(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::ProbeFailed { short_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(short_channel_id.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the intercept_id of a HTLCIntercepted, or None for other variants
	pub fn h_t_l_c_intercepted_intercept_id(&self) -> Option<lightning::ln::channelmanager::InterceptId> {
		if let lightning::events::Event::HTLCIntercepted { intercept_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(intercept_id))
		} else { None }
	}
	/// Returns the requested_next_hop_scid of a HTLCIntercepted, or None for other variants
	pub fn h_t_l_c_intercepted_requested_next_hop_scid(&self) -> Option<u64> {
		if let lightning::events::Event::HTLCIntercepted { requested_next_hop_scid, .. } = &*self.inner.read().unwrap() {
			Some(*requested_next_hop_scid)
		} else { None }
	}
	/// Returns the payment_hash of a HTLCIntercepted, or None for other variants
	pub fn h_t_l_c_intercepted_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		if let lightning::events::Event::HTLCIntercepted { payment_hash, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_hash))
		} else { None }
	}
	/// Returns the inbound_amount_msat of a HTLCIntercepted, or None for other variants
	pub fn h_t_l_c_intercepted_inbound_amount_msat(&self) -> Option<u64> {
		if let lightning::events::Event::HTLCIntercepted { inbound_amount_msat, .. } = &*self.inner.read().unwrap() {
			Some(*inbound_amount_msat)
		} else { None }
	}
	/// Returns the expected_outbound_amount_msat of a HTLCIntercepted, or None for other variants
	pub fn h_t_l_c_intercepted_expected_outbound_amount_msat(&self) -> Option<u64> {
		if let lightning::events::Event::HTLCIntercepted { expected_outbound_amount_msat, .. } = &*self.inner.read().unwrap() {
			Some(*expected_outbound_amount_msat)
		} else { None }
	}
	/// Returns the outputs of a SpendableOutputs, or None for other variants
	pub fn spendable_outputs_outputs(&self) -> Option<Vec<crate::lightning::sign::SpendableOutputDescriptor>> {
		if let lightning::events::Event::SpendableOutputs { outputs, .. } = &*self.inner.read().unwrap() {
			Some(outputs.iter().map(|inner_val| crate::lightning::sign::SpendableOutputDescriptor::from_native(inner_val)).collect())
		} else { None }
	}
	/// Returns the channel_id of a SpendableOutputs, or None for other variants
	pub fn spendable_outputs_channel_id(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>> {
		if let lightning::events::Event::SpendableOutputs { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the prev_channel_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_prev_channel_id(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>> {
		if let lightning::events::Event::PaymentForwarded { prev_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(prev_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the next_channel_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_next_channel_id(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>> {
		if let lightning::events::Event::PaymentForwarded { next_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(next_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the prev_user_channel_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_prev_user_channel_id(&self) -> Option<Option<u128>> {
		if let lightning::events::Event::PaymentForwarded { prev_user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(prev_user_channel_id.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the next_user_channel_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_next_user_channel_id(&self) -> Option<Option<u128>> {
		if let lightning::events::Event::PaymentForwarded { next_user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(next_user_channel_id.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the prev_node_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_prev_node_id(&self) -> Option<Option<bitcoin::secp256k1::PublicKey>> {
		if let lightning::events::Event::PaymentForwarded { prev_node_id, .. } = &*self.inner.read().unwrap() {
			Some(prev_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the next_node_id of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_next_node_id(&self) -> Option<Option<bitcoin::secp256k1::PublicKey>> {
		if let lightning::events::Event::PaymentForwarded { next_node_id, .. } = &*self.inner.read().unwrap() {
			Some(next_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the total_fee_earned_msat of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_total_fee_earned_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentForwarded { total_fee_earned_msat, .. } = &*self.inner.read().unwrap() {
			Some(total_fee_earned_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the skimmed_fee_msat of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_skimmed_fee_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentForwarded { skimmed_fee_msat, .. } = &*self.inner.read().unwrap() {
			Some(skimmed_fee_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the claim_from_onchain_tx of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_claim_from_onchain_tx(&self) -> Option<bool> {
		if let lightning::events::Event::PaymentForwarded { claim_from_onchain_tx, .. } = &*self.inner.read().unwrap() {
			Some(*claim_from_onchain_tx)
		} else { None }
	}
	/// Returns the outbound_amount_forwarded_msat of a PaymentForwarded, or None for other variants
	pub fn payment_forwarded_outbound_amount_forwarded_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::PaymentForwarded { outbound_amount_forwarded_msat, .. } = &*self.inner.read().unwrap() {
			Some(outbound_amount_forwarded_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the channel_id of a ChannelPending, or None for other variants
	pub fn channel_pending_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::ChannelPending { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a ChannelPending, or None for other variants
	pub fn channel_pending_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::ChannelPending { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the former_temporary_channel_id of a ChannelPending, or None for other variants
	pub fn channel_pending_former_temporary_channel_id(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>> {
		if let lightning::events::Event::ChannelPending { former_temporary_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(former_temporary_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the counterparty_node_id of a ChannelPending, or None for other variants
	pub fn channel_pending_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::ChannelPending { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the funding_txo of a ChannelPending, or None for other variants
	pub fn channel_pending_funding_txo(&self) -> Option<bitcoin::transaction::OutPoint> {
		if let lightning::events::Event::ChannelPending { funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(funding_txo))
		} else { None }
	}
	/// Returns the funding_redeem_script of a ChannelPending, or None for other variants
	pub fn channel_pending_funding_redeem_script(&self) -> Option<Option<bitcoin::script::ScriptBuf>> {
		if let lightning::events::Event::ChannelPending { funding_redeem_script, .. } = &*self.inner.read().unwrap() {
			Some(funding_redeem_script.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the channel_id of a ChannelReady, or None for other variants
	pub fn channel_ready_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::ChannelReady { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a ChannelReady, or None for other variants
	pub fn channel_ready_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::ChannelReady { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the counterparty_node_id of a ChannelReady, or None for other variants
	pub fn channel_ready_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::ChannelReady { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the funding_txo of a ChannelReady, or None for other variants
	pub fn channel_ready_funding_txo(&self) -> Option<Option<bitcoin::transaction::OutPoint>> {
		if let lightning::events::Event::ChannelReady { funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(funding_txo.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the channel_id of a ChannelClosed, or None for other variants
	pub fn channel_closed_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::ChannelClosed { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a ChannelClosed, or None for other variants
	pub fn channel_closed_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::ChannelClosed { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the reason of a ChannelClosed, or None for other variants
	pub fn channel_closed_reason(&self) -> Option<crate::lightning::events::ClosureReason> {
		if let lightning::events::Event::ChannelClosed { reason, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::ClosureReason::from_native(reason))
		} else { None }
	}
	/// Returns the counterparty_node_id of a ChannelClosed, or None for other variants
	pub fn channel_closed_counterparty_node_id(&self) -> Option<Option<bitcoin::secp256k1::PublicKey>> {
		if let lightning::events::Event::ChannelClosed { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(counterparty_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the channel_capacity_sats of a ChannelClosed, or None for other variants
	pub fn channel_closed_channel_capacity_sats(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::ChannelClosed { channel_capacity_sats, .. } = &*self.inner.read().unwrap() {
			Some(channel_capacity_sats.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the channel_funding_txo of a ChannelClosed, or None for other variants
	pub fn channel_closed_channel_funding_txo(&self) -> Option<Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>> {
		if let lightning::events::Event::ChannelClosed { channel_funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(channel_funding_txo.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the last_local_balance_msat of a ChannelClosed, or None for other variants
	pub fn channel_closed_last_local_balance_msat(&self) -> Option<Option<u64>> {
		if let lightning::events::Event::ChannelClosed { last_local_balance_msat, .. } = &*self.inner.read().unwrap() {
			Some(last_local_balance_msat.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the channel_id of a SplicePending, or None for other variants
	pub fn splice_pending_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::SplicePending { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a SplicePending, or None for other variants
	pub fn splice_pending_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::SplicePending { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the counterparty_node_id of a SplicePending, or None for other variants
	pub fn splice_pending_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::SplicePending { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the new_funding_txo of a SplicePending, or None for other variants
	pub fn splice_pending_new_funding_txo(&self) -> Option<bitcoin::transaction::OutPoint> {
		if let lightning::events::Event::SplicePending { new_funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(new_funding_txo))
		} else { None }
	}
	/// Returns the new_funding_redeem_script of a SplicePending, or None for other variants
	pub fn splice_pending_new_funding_redeem_script(&self) -> Option<bitcoin::script::ScriptBuf> {
		if let lightning::events::Event::SplicePending { new_funding_redeem_script, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(new_funding_redeem_script))
		} else { None }
	}
	/// Returns the channel_id of a SpliceFailed, or None for other variants
	pub fn splice_failed_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::SpliceFailed { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the user_channel_id of a SpliceFailed, or None for other variants
	pub fn splice_failed_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::SpliceFailed { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the counterparty_node_id of a SpliceFailed, or None for other variants
	pub fn splice_failed_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::SpliceFailed { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the abandoned_funding_txo of a SpliceFailed, or None for other variants
	pub fn splice_failed_abandoned_funding_txo(&self) -> Option<Option<bitcoin::transaction::OutPoint>> {
		if let lightning::events::Event::SpliceFailed { abandoned_funding_txo, .. } = &*self.inner.read().unwrap() {
			Some(abandoned_funding_txo.as_ref().map(|inner_val| Clone::clone(inner_val)))
		} else { None }
	}
	/// Returns the contributed_inputs of a SpliceFailed, or None for other variants
	pub fn splice_failed_contributed_inputs(&self) -> Option<Vec<bitcoin::transaction::OutPoint>> {
		if let lightning::events::Event::SpliceFailed { contributed_inputs, .. } = &*self.inner.read().unwrap() {
			Some(contributed_inputs.iter().map(|inner_val| Clone::clone(inner_val)).collect())
		} else { None }
	}
	/// Returns the contributed_outputs of a SpliceFailed, or None for other variants
	pub fn splice_failed_contributed_outputs(&self) -> Option<Vec<bitcoin::transaction::TxOut>> {
		if let lightning::events::Event::SpliceFailed { contributed_outputs, .. } = &*self.inner.read().unwrap() {
			Some(contributed_outputs.iter().map(|inner_val| Clone::clone(inner_val)).collect())
		} else { None }
	}
	/// Returns the channel_id of a DiscardFunding, or None for other variants
	pub fn discard_funding_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::DiscardFunding { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the funding_info of a DiscardFunding, or None for other variants
	pub fn discard_funding_funding_info(&self) -> Option<crate::lightning::events::FundingInfo> {
		if let lightning::events::Event::DiscardFunding { funding_info, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::FundingInfo::from_native(funding_info))
		} else { None }
	}
	/// Returns the temporary_channel_id of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_temporary_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::OpenChannelRequest { temporary_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(temporary_channel_id)) }))
		} else { None }
	}
	/// Returns the counterparty_node_id of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::OpenChannelRequest { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the funding_satoshis of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_funding_satoshis(&self) -> Option<u64> {
		if let lightning::events::Event::OpenChannelRequest { funding_satoshis, .. } = &*self.inner.read().unwrap() {
			Some(*funding_satoshis)
		} else { None }
	}
	/// Returns the channel_negotiation_type of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_channel_negotiation_type(&self) -> Option<crate::lightning::events::InboundChannelFunds> {
		if let lightning::events::Event::OpenChannelRequest { channel_negotiation_type, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::InboundChannelFunds::from_native(channel_negotiation_type))
		} else { None }
	}
	/// Returns the is_announced of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_is_announced(&self) -> Option<bool> {
		if let lightning::events::Event::OpenChannelRequest { is_announced, .. } = &*self.inner.read().unwrap() {
			Some(*is_announced)
		} else { None }
	}
	/// Returns the params of a OpenChannelRequest, or None for other variants
	pub fn open_channel_request_params(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelParameters>> {
		if let lightning::events::Event::OpenChannelRequest { params, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::msgs::ChannelParameters { inner: std::sync::RwLock::new(Clone::clone(params)) }))
		} else { None }
	}
	/// Returns the prev_channel_id of a HTLCHandlingFailed, or None for other variants
	pub fn h_t_l_c_handling_failed_prev_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::HTLCHandlingFailed { prev_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(prev_channel_id)) }))
		} else { None }
	}
	/// Returns the failure_type of a HTLCHandlingFailed, or None for other variants
	pub fn h_t_l_c_handling_failed_failure_type(&self) -> Option<crate::lightning::events::HTLCHandlingFailureType> {
		if let lightning::events::Event::HTLCHandlingFailed { failure_type, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::HTLCHandlingFailureType::from_native(failure_type))
		} else { None }
	}
	/// Returns the failure_reason of a HTLCHandlingFailed, or None for other variants
	pub fn h_t_l_c_handling_failed_failure_reason(&self) -> Option<Option<crate::lightning::events::HTLCHandlingFailureReason>> {
		if let lightning::events::Event::HTLCHandlingFailed { failure_reason, .. } = &*self.inner.read().unwrap() {
			Some(failure_reason.as_ref().map(|inner_val| crate::lightning::events::HTLCHandlingFailureReason::from_native(inner_val)))
		} else { None }
	}
	/// Returns the a of a BumpTransaction, or None for other variants
	pub fn bump_transaction_a(&self) -> Option<crate::lightning::events::bump_transaction::BumpTransactionEvent> {
		if let lightning::events::Event::BumpTransaction(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::lightning::events::bump_transaction::BumpTransactionEvent::from_native(a))
		} else { None }
	}
	/// Returns the peer_node_id of a OnionMessageIntercepted, or None for other variants
	pub fn onion_message_intercepted_peer_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::OnionMessageIntercepted { peer_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(peer_node_id))
		} else { None }
	}
	/// Returns the message of a OnionMessageIntercepted, or None for other variants
	pub fn onion_message_intercepted_message(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>> {
		if let lightning::events::Event::OnionMessageIntercepted { message, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(Clone::clone(message)) }))
		} else { None }
	}
	/// Returns the peer_node_id of a OnionMessagePeerConnected, or None for other variants
	pub fn onion_message_peer_connected_peer_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::OnionMessagePeerConnected { peer_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(peer_node_id))
		} else { None }
	}
	/// Returns the invoice of a PersistStaticInvoice, or None for other variants
	pub fn persist_static_invoice_invoice(&self) -> Option<std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>> {
		if let lightning::events::Event::PersistStaticInvoice { invoice, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }))
		} else { None }
	}
	/// Returns the invoice_request_path of a PersistStaticInvoice, or None for other variants
	pub fn persist_static_invoice_invoice_request_path(&self) -> Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		if let lightning::events::Event::PersistStaticInvoice { invoice_request_path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(invoice_request_path)) }))
		} else { None }
	}
	/// Returns the invoice_slot of a PersistStaticInvoice, or None for other variants
	pub fn persist_static_invoice_invoice_slot(&self) -> Option<u16> {
		if let lightning::events::Event::PersistStaticInvoice { invoice_slot, .. } = &*self.inner.read().unwrap() {
			Some(*invoice_slot)
		} else { None }
	}
	/// Returns the recipient_id of a PersistStaticInvoice, or None for other variants
	pub fn persist_static_invoice_recipient_id(&self) -> Option<Vec<u8>> {
		if let lightning::events::Event::PersistStaticInvoice { recipient_id, .. } = &*self.inner.read().unwrap() {
			Some(recipient_id.clone())
		} else { None }
	}
	/// Returns the invoice_persisted_path of a PersistStaticInvoice, or None for other variants
	pub fn persist_static_invoice_invoice_persisted_path(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>> {
		if let lightning::events::Event::PersistStaticInvoice { invoice_persisted_path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(invoice_persisted_path)) }))
		} else { None }
	}
	/// Returns the recipient_id of a StaticInvoiceRequested, or None for other variants
	pub fn static_invoice_requested_recipient_id(&self) -> Option<Vec<u8>> {
		if let lightning::events::Event::StaticInvoiceRequested { recipient_id, .. } = &*self.inner.read().unwrap() {
			Some(recipient_id.clone())
		} else { None }
	}
	/// Returns the invoice_slot of a StaticInvoiceRequested, or None for other variants
	pub fn static_invoice_requested_invoice_slot(&self) -> Option<u16> {
		if let lightning::events::Event::StaticInvoiceRequested { invoice_slot, .. } = &*self.inner.read().unwrap() {
			Some(*invoice_slot)
		} else { None }
	}
	/// Returns the reply_path of a StaticInvoiceRequested, or None for other variants
	pub fn static_invoice_requested_reply_path(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>> {
		if let lightning::events::Event::StaticInvoiceRequested { reply_path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(Clone::clone(reply_path)) }))
		} else { None }
	}
	/// Returns the invoice_request of a StaticInvoiceRequested, or None for other variants
	pub fn static_invoice_requested_invoice_request(&self) -> Option<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>> {
		if let lightning::events::Event::StaticInvoiceRequested { invoice_request, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(invoice_request)) }))
		} else { None }
	}
	/// Returns the channel_id of a FundingTransactionReadyForSigning, or None for other variants
	pub fn funding_transaction_ready_for_signing_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		if let lightning::events::Event::FundingTransactionReadyForSigning { channel_id, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }))
		} else { None }
	}
	/// Returns the counterparty_node_id of a FundingTransactionReadyForSigning, or None for other variants
	pub fn funding_transaction_ready_for_signing_counterparty_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::events::Event::FundingTransactionReadyForSigning { counterparty_node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(counterparty_node_id))
		} else { None }
	}
	/// Returns the user_channel_id of a FundingTransactionReadyForSigning, or None for other variants
	pub fn funding_transaction_ready_for_signing_user_channel_id(&self) -> Option<u128> {
		if let lightning::events::Event::FundingTransactionReadyForSigning { user_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*user_channel_id)
		} else { None }
	}
	/// Returns the unsigned_transaction of a FundingTransactionReadyForSigning, or None for other variants
	pub fn funding_transaction_ready_for_signing_unsigned_transaction(&self) -> Option<bitcoin::transaction::Transaction> {
		if let lightning::events::Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(unsigned_transaction))
		} else { None }
	}
}

/// A trait indicating an object may generate events.
///
/// Events are processed by passing an [`EventHandler`] to [`process_pending_events`].
///
/// Implementations of this trait may also feature an async version of event handling, as shown with
/// [`ChannelManager::process_pending_events_async`] and
/// [`ChainMonitor::process_pending_events_async`].
///
/// # Requirements
///
/// When using this trait, [`process_pending_events`] will call [`handle_event`] for each pending
/// event since the last invocation.
///
/// In order to ensure no [`Event`]s are lost, implementors of this trait will persist [`Event`]s
/// and replay any unhandled events on startup. An [`Event`] is considered handled when
/// [`process_pending_events`] returns `Ok(())`, thus handlers MUST fully handle [`Event`]s and
/// persist any relevant changes to disk *before* returning `Ok(())`. In case of an error (e.g.,
/// persistence failure) implementors should return `Err(ReplayEvent())`, signalling to the
/// [`EventsProvider`] to replay unhandled events on the next invocation (generally immediately).
/// Note that some events might not be replayed, please refer to the documentation for
/// the individual [`Event`] variants for more detail.
///
/// Further, because an application may crash between an [`Event`] being handled and the
/// implementor of this trait being re-serialized, [`Event`] handling must be idempotent - in
/// effect, [`Event`]s may be replayed.
///
/// Note, handlers may call back into the provider and thus deadlocking must be avoided. Be sure to
/// consult the provider's documentation on the implication of processing events and how a handler
/// may safely use the provider (e.g., see [`ChannelManager::process_pending_events`] and
/// [`ChainMonitor::process_pending_events`]).
///
/// (C-not implementable) As there is likely no reason for a user to implement this trait on their
/// own type(s).
///
/// [`process_pending_events`]: Self::process_pending_events
/// [`handle_event`]: EventHandler::handle_event
/// [`ChannelManager::process_pending_events`]: crate::ln::channelmanager::ChannelManager#method.process_pending_events
/// [`ChainMonitor::process_pending_events`]: crate::chain::chainmonitor::ChainMonitor#method.process_pending_events
/// [`ChannelManager::process_pending_events_async`]: crate::ln::channelmanager::ChannelManager::process_pending_events_async
/// [`ChainMonitor::process_pending_events_async`]: crate::chain::chainmonitor::ChainMonitor::process_pending_events_async
#[uniffi::export]
pub trait EventsProvider: Send + Sync {
	/// Processes any events generated since the last call using the given event handler.
	///
	/// See the trait-level documentation for requirements.
	fn process_pending_events(&self, handler: std::sync::Arc<dyn crate::lightning::events::EventHandler>);
}

/// An error type that may be returned to LDK in order to safely abort event handling if it can't
/// currently succeed (e.g., due to a persistence failure).
///
/// Depending on the type, LDK may ensure the event is persisted and will eventually be replayed.
/// Please refer to the documentation of each [`Event`] variant for more details.
#[derive(uniffi::Object)]
pub struct ReplayEvent {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::ReplayEvent>,
}
#[uniffi::export]
impl ReplayEvent {
	/// Constructs a new ReplayEvent given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::ReplayEvent(
		)) }
	}
}

/// A trait implemented for objects handling events from [`EventsProvider`].
///
/// An async variation also exists for implementations of [`EventsProvider`] that support async
/// event handling. The async event handler should satisfy the generic bounds: `F:
/// core::future::Future<Output = Result<(), ReplayEvent>>, H: Fn(Event) -> F`.
#[uniffi::export(with_foreign)]
pub trait EventHandler: Send + Sync {
	/// Handles the given [`Event`].
	///
	/// See [`EventsProvider`] for details that must be considered when implementing this method.
	fn handle_event(&self, event: std::sync::Arc<crate::lightning::events::Event>) -> Result<(), crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of EventHandler,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct EventHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn EventHandler>,
}
impl lightning::events::EventHandler for EventHandlerAdapter {
	fn handle_event(&self, event: lightning::events::Event) -> Result<(), lightning::events::ReplayEvent> {
		let mut ret = self.inner.handle_event(std::sync::Arc::new(crate::lightning::events::Event { inner: std::sync::RwLock::new(event) }));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(lightning::events::ReplayEvent()),
		}
	}
}

/// The BOLT 12 invoice that was paid, surfaced in [`Event::PaymentSent::bolt12_invoice`].
#[derive(Clone, uniffi::Enum)]
pub enum PaidBolt12Invoice {
	/// The BOLT 12 invoice specified by the BOLT 12 specification,
	/// allowing the user to perform proof of payment.
	Bolt12Invoice(std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>),
	/// The Static invoice, used in the async payment specification update proposal,
	/// where the user cannot perform proof of payment.
	StaticInvoice(std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>),
}
impl PaidBolt12Invoice {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::PaidBolt12Invoice) -> Self {
		match native {
			lightning::events::PaidBolt12Invoice::Bolt12Invoice(orig_a, ..) => PaidBolt12Invoice::Bolt12Invoice(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::events::PaidBolt12Invoice::StaticInvoice(orig_a, ..) => PaidBolt12Invoice::StaticInvoice(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaidBolt12Invoice are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::PaidBolt12Invoice {
		match self {
			PaidBolt12Invoice::Bolt12Invoice(orig_a) => lightning::events::PaidBolt12Invoice::Bolt12Invoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			PaidBolt12Invoice::StaticInvoice(orig_a) => lightning::events::PaidBolt12Invoice::StaticInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the PaidBolt12Invoice into a byte array which can be read by paid_bolt12_invoice_read
#[uniffi::export]
pub fn paid_bolt12_invoice_write(obj: crate::lightning::events::PaidBolt12Invoice) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaidBolt12Invoice from a byte array, created by paid_bolt12_invoice_write
#[uniffi::export]
pub fn paid_bolt12_invoice_read(ser: Vec<u8>) -> Result<crate::lightning::events::PaidBolt12Invoice, crate::LdkError> {
	match <lightning::events::PaidBolt12Invoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::PaidBolt12Invoice::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
	}
}
