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
#[derive(uniffi::Object)]
pub struct PathFailure {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::PathFailure>,
}
#[uniffi::export]
impl PathFailure {
	/// Serialize the PathFailure object into a byte array which can be read by PathFailure::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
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

/// The reason for HTLC failures in [`Event::HTLCHandlingFailed`].
#[derive(uniffi::Object)]
pub struct HTLCHandlingFailureReason {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::HTLCHandlingFailureReason>,
}
#[uniffi::export]
impl HTLCHandlingFailureReason {
	/// Serialize the HTLCHandlingFailureReason object into a byte array which can be read by HTLCHandlingFailureReason::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HTLCHandlingFailureReason from a byte array, created by HTLCHandlingFailureReason::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::HTLCHandlingFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HTLCHandlingFailureReason { inner: std::sync::RwLock::new(res) }),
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
