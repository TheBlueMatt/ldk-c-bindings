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

/// Read a PathFailure from a byte array, created by path_failure_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn path_failure_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::PathFailure>, crate::LdkError> {
	match <lightning::events::PathFailure as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::PathFailure::from_native(&res))),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
pub fn closure_reason_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::ClosureReason>, crate::LdkError> {
	match <lightning::events::ClosureReason as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::ClosureReason::from_native(&res))),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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

/// Serialize the HTLCHandlingFailureType into a byte array which can be read by htlc_handling_failure_type_read
#[uniffi::export]
pub fn htlc_handling_failure_type_write(obj: crate::lightning::events::HTLCHandlingFailureType) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a HTLCHandlingFailureType from a byte array, created by htlc_handling_failure_type_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn htlc_handling_failure_type_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::HTLCHandlingFailureType>, crate::LdkError> {
	match <lightning::events::HTLCHandlingFailureType as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::HTLCHandlingFailureType::from_native(&res))),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
pub fn htlc_handling_failure_reason_read(ser: Vec<u8>) -> Result<crate::lightning::events::HTLCHandlingFailureReason, crate::LdkError> {
	match <lightning::events::HTLCHandlingFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::events::HTLCHandlingFailureReason::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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

/// Serialize the PaymentFailureReason into a byte array which can be read by payment_failure_reason_read
#[uniffi::export]
pub fn payment_failure_reason_write(obj: crate::lightning::events::PaymentFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaymentFailureReason from a byte array, created by payment_failure_reason_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn payment_failure_reason_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::PaymentFailureReason>, crate::LdkError> {
	match <lightning::events::PaymentFailureReason as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::PaymentFailureReason::from_native(&res))),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
		bolt12_invoice: Option<crate::lightning::events::PaidBolt12Invoice>,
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
	},
	/// Used to indicate that an output which you should know how to spend was confirmed on chain
	/// and is now spendable.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SpendableOutputs {
		outputs: Vec<crate::lightning::sign::SpendableOutputDescriptor>,
		channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
	},
	/// This event is generated when a payment has been successfully forwarded through us and a
	/// forwarding fee earned.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	PaymentForwarded {
		prev_channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
		next_channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>,
		prev_user_channel_id: Option<u128>,
		next_user_channel_id: Option<u128>,
		prev_node_id: Option<bitcoin::secp256k1::PublicKey>,
		next_node_id: Option<bitcoin::secp256k1::PublicKey>,
		total_fee_earned_msat: Option<u64>,
		skimmed_fee_msat: Option<u64>,
		claim_from_onchain_tx: bool,
		outbound_amount_forwarded_msat: Option<u64>,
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
	/// Used to indicate that a splice for the given `channel_id` has been negotiated and its
	/// funding transaction has been broadcast.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SplicePending {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		new_funding_txo: bitcoin::transaction::OutPoint,
		channel_type: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>,
		new_funding_redeem_script: bitcoin::script::ScriptBuf,
	},
	/// Used to indicate that a splice for the given `channel_id` has failed.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SpliceFailed {
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		user_channel_id: u128,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		abandoned_funding_txo: Option<bitcoin::transaction::OutPoint>,
		channel_type: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>,
		contributed_inputs: Vec<bitcoin::transaction::OutPoint>,
		contributed_outputs: Vec<bitcoin::transaction::TxOut>,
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
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OpenChannelRequest {
		temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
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
		prev_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		failure_type: crate::lightning::events::HTLCHandlingFailureType,
		failure_reason: Option<crate::lightning::events::HTLCHandlingFailureReason>,
	},
	/// Indicates that a transaction originating from LDK needs to have its fee bumped. This event
	///
	/// (documentation truncated - see the rust-lightning documentation)
	BumpTransaction(crate::lightning::events::bump_transaction::BumpTransactionEvent),
	/// We received an onion message that is intended to be forwarded to a peer
	/// that is currently offline. This event will only be generated if the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OnionMessageIntercepted {
		peer_node_id: bitcoin::secp256k1::PublicKey,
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
				bolt12_invoice: bolt12_invoice.as_ref().map(|inner_val| crate::lightning::events::PaidBolt12Invoice::from_native(inner_val)),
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
			lightning::events::Event::HTLCIntercepted { intercept_id, requested_next_hop_scid, payment_hash, inbound_amount_msat, expected_outbound_amount_msat, .. } => Event::HTLCIntercepted {
				intercept_id: Clone::clone(intercept_id),
				requested_next_hop_scid: *requested_next_hop_scid,
				payment_hash: Clone::clone(payment_hash),
				inbound_amount_msat: *inbound_amount_msat,
				expected_outbound_amount_msat: *expected_outbound_amount_msat,
			},
			lightning::events::Event::SpendableOutputs { outputs, channel_id, .. } => Event::SpendableOutputs {
				outputs: outputs.iter().map(|inner_val| crate::lightning::sign::SpendableOutputDescriptor::from_native(inner_val)).collect(),
				channel_id: channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::events::Event::PaymentForwarded { prev_channel_id, next_channel_id, prev_user_channel_id, next_user_channel_id, prev_node_id, next_node_id, total_fee_earned_msat, skimmed_fee_msat, claim_from_onchain_tx, outbound_amount_forwarded_msat, .. } => Event::PaymentForwarded {
				prev_channel_id: prev_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				next_channel_id: next_channel_id.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				prev_user_channel_id: prev_user_channel_id.as_ref().map(|inner_val| *inner_val),
				next_user_channel_id: next_user_channel_id.as_ref().map(|inner_val| *inner_val),
				prev_node_id: prev_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				next_node_id: next_node_id.as_ref().map(|inner_val| Clone::clone(inner_val)),
				total_fee_earned_msat: total_fee_earned_msat.as_ref().map(|inner_val| *inner_val),
				skimmed_fee_msat: skimmed_fee_msat.as_ref().map(|inner_val| *inner_val),
				claim_from_onchain_tx: *claim_from_onchain_tx,
				outbound_amount_forwarded_msat: outbound_amount_forwarded_msat.as_ref().map(|inner_val| *inner_val),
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
			lightning::events::Event::SplicePending { channel_id, user_channel_id, counterparty_node_id, new_funding_txo, channel_type, new_funding_redeem_script, .. } => Event::SplicePending {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				counterparty_node_id: Clone::clone(counterparty_node_id),
				new_funding_txo: Clone::clone(new_funding_txo),
				channel_type: std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(channel_type)) }),
				new_funding_redeem_script: Clone::clone(new_funding_redeem_script),
			},
			lightning::events::Event::SpliceFailed { channel_id, user_channel_id, counterparty_node_id, abandoned_funding_txo, channel_type, contributed_inputs, contributed_outputs, .. } => Event::SpliceFailed {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				user_channel_id: *user_channel_id,
				counterparty_node_id: Clone::clone(counterparty_node_id),
				abandoned_funding_txo: abandoned_funding_txo.as_ref().map(|inner_val| Clone::clone(inner_val)),
				channel_type: channel_type.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				contributed_inputs: contributed_inputs.iter().map(|inner_val| Clone::clone(inner_val)).collect(),
				contributed_outputs: contributed_outputs.iter().map(|inner_val| Clone::clone(inner_val)).collect(),
			},
			lightning::events::Event::DiscardFunding { channel_id, funding_info, .. } => Event::DiscardFunding {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				funding_info: crate::lightning::events::FundingInfo::from_native(funding_info),
			},
			lightning::events::Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, funding_satoshis, channel_negotiation_type, channel_type, is_announced, params, .. } => Event::OpenChannelRequest {
				temporary_channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(temporary_channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				funding_satoshis: *funding_satoshis,
				channel_negotiation_type: crate::lightning::events::InboundChannelFunds::from_native(channel_negotiation_type),
				channel_type: std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(channel_type)) }),
				is_announced: *is_announced,
				params: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelParameters { inner: std::sync::RwLock::new(Clone::clone(params)) }),
			},
			lightning::events::Event::HTLCHandlingFailed { prev_channel_id, failure_type, failure_reason, .. } => Event::HTLCHandlingFailed {
				prev_channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(prev_channel_id)) }),
				failure_type: crate::lightning::events::HTLCHandlingFailureType::from_native(failure_type),
				failure_reason: failure_reason.as_ref().map(|inner_val| crate::lightning::events::HTLCHandlingFailureReason::from_native(inner_val)),
			},
			lightning::events::Event::BumpTransaction(orig_a, ..) => Event::BumpTransaction(crate::lightning::events::bump_transaction::BumpTransactionEvent::from_native(orig_a)),
			lightning::events::Event::OnionMessageIntercepted { peer_node_id, message, .. } => Event::OnionMessageIntercepted {
				peer_node_id: Clone::clone(peer_node_id),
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
				invoice_request: std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(invoice_request)) }),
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
	pub(crate) fn into_native(self) -> Result<lightning::events::Event, crate::LdkError> {
		match self {
			Event::FundingGenerationReady { temporary_channel_id, counterparty_node_id, channel_value_satoshis, output_script, user_channel_id, } => Ok(lightning::events::Event::FundingGenerationReady {
				temporary_channel_id: { let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				channel_value_satoshis: channel_value_satoshis,
				output_script: output_script,
				user_channel_id: user_channel_id,
			}),
			Event::FundingTxBroadcastSafe { channel_id, user_channel_id, funding_txo, counterparty_node_id, former_temporary_channel_id, } => Ok(lightning::events::Event::FundingTxBroadcastSafe {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				funding_txo: funding_txo,
				counterparty_node_id: counterparty_node_id,
				former_temporary_channel_id: { let inner_lock = former_temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::PaymentClaimable { receiver_node_id, payment_hash, onion_fields, amount_msat, counterparty_skimmed_fee_msat, purpose, receiving_channel_ids, claim_deadline, payment_id, } => Ok(lightning::events::Event::PaymentClaimable {
				receiver_node_id: receiver_node_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				onion_fields: onion_fields.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				amount_msat: amount_msat,
				counterparty_skimmed_fee_msat: counterparty_skimmed_fee_msat,
				purpose: purpose.into_native(),
				receiving_channel_ids: receiving_channel_ids.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, tuple_conv_val.b.map(|inner_arg| inner_arg)) }).collect(),
				claim_deadline: claim_deadline.map(|inner_arg| inner_arg),
				payment_id: payment_id.map(|inner_arg| inner_arg),
			}),
			Event::PaymentClaimed { receiver_node_id, payment_hash, amount_msat, purpose, htlcs, sender_intended_total_msat, onion_fields, payment_id, } => Ok(lightning::events::Event::PaymentClaimed {
				receiver_node_id: receiver_node_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				amount_msat: amount_msat,
				purpose: purpose.into_native(),
				htlcs: htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				sender_intended_total_msat: sender_intended_total_msat.map(|inner_arg| inner_arg),
				onion_fields: onion_fields.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				payment_id: payment_id.map(|inner_arg| inner_arg),
			}),
			Event::ConnectionNeeded { node_id, addresses, } => Ok(lightning::events::Event::ConnectionNeeded {
				node_id: node_id,
				addresses: addresses.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?,
			}),
			Event::InvoiceReceived { payment_id, invoice, context, responder, } => Ok(lightning::events::Event::InvoiceReceived {
				payment_id: payment_id,
				invoice: { let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				context: context.map(|inner_arg| inner_arg.into_native()),
				responder: responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			}),
			Event::PaymentSent { payment_id, payment_preimage, payment_hash, amount_msat, fee_paid_msat, bolt12_invoice, } => Ok(lightning::events::Event::PaymentSent {
				payment_id: payment_id.map(|inner_arg| inner_arg),
				payment_preimage: payment_preimage,
				payment_hash: payment_hash,
				amount_msat: amount_msat.map(|inner_arg| inner_arg),
				fee_paid_msat: fee_paid_msat.map(|inner_arg| inner_arg),
				bolt12_invoice: bolt12_invoice.map(|inner_arg| inner_arg.into_native()),
			}),
			Event::PaymentFailed { payment_id, payment_hash, reason, } => Ok(lightning::events::Event::PaymentFailed {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
				reason: reason.map(|inner_arg| inner_arg.into_native()),
			}),
			Event::PaymentPathSuccessful { payment_id, payment_hash, path, hold_times, } => Ok(lightning::events::Event::PaymentPathSuccessful {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				hold_times: hold_times.into_iter().map(|inner_arg| inner_arg).collect(),
			}),
			Event::PaymentPathFailed { payment_id, payment_hash, payment_failed_permanently, failure, path, short_channel_id, hold_times, } => Ok(lightning::events::Event::PaymentPathFailed {
				payment_id: payment_id.map(|inner_arg| inner_arg),
				payment_hash: payment_hash,
				payment_failed_permanently: payment_failed_permanently,
				failure: failure.into_native(),
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				short_channel_id: short_channel_id.map(|inner_arg| inner_arg),
				hold_times: hold_times.into_iter().map(|inner_arg| inner_arg).collect(),
			}),
			Event::ProbeSuccessful { payment_id, payment_hash, path, } => Ok(lightning::events::Event::ProbeSuccessful {
				payment_id: payment_id,
				payment_hash: payment_hash,
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::ProbeFailed { payment_id, payment_hash, path, short_channel_id, } => Ok(lightning::events::Event::ProbeFailed {
				payment_id: payment_id,
				payment_hash: payment_hash,
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				short_channel_id: short_channel_id.map(|inner_arg| inner_arg),
			}),
			Event::HTLCIntercepted { intercept_id, requested_next_hop_scid, payment_hash, inbound_amount_msat, expected_outbound_amount_msat, } => Ok(lightning::events::Event::HTLCIntercepted {
				intercept_id: intercept_id,
				requested_next_hop_scid: requested_next_hop_scid,
				payment_hash: payment_hash,
				inbound_amount_msat: inbound_amount_msat,
				expected_outbound_amount_msat: expected_outbound_amount_msat,
			}),
			Event::SpendableOutputs { outputs, channel_id, } => Ok(lightning::events::Event::SpendableOutputs {
				outputs: outputs.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?,
				channel_id: channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			}),
			Event::PaymentForwarded { prev_channel_id, next_channel_id, prev_user_channel_id, next_user_channel_id, prev_node_id, next_node_id, total_fee_earned_msat, skimmed_fee_msat, claim_from_onchain_tx, outbound_amount_forwarded_msat, } => Ok(lightning::events::Event::PaymentForwarded {
				prev_channel_id: prev_channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				next_channel_id: next_channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				prev_user_channel_id: prev_user_channel_id.map(|inner_arg| inner_arg),
				next_user_channel_id: next_user_channel_id.map(|inner_arg| inner_arg),
				prev_node_id: prev_node_id.map(|inner_arg| inner_arg),
				next_node_id: next_node_id.map(|inner_arg| inner_arg),
				total_fee_earned_msat: total_fee_earned_msat.map(|inner_arg| inner_arg),
				skimmed_fee_msat: skimmed_fee_msat.map(|inner_arg| inner_arg),
				claim_from_onchain_tx: claim_from_onchain_tx,
				outbound_amount_forwarded_msat: outbound_amount_forwarded_msat.map(|inner_arg| inner_arg),
			}),
			Event::ChannelPending { channel_id, user_channel_id, former_temporary_channel_id, counterparty_node_id, funding_txo, channel_type, funding_redeem_script, } => Ok(lightning::events::Event::ChannelPending {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				former_temporary_channel_id: former_temporary_channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				counterparty_node_id: counterparty_node_id,
				funding_txo: funding_txo,
				channel_type: channel_type.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				funding_redeem_script: funding_redeem_script.map(|inner_arg| inner_arg),
			}),
			Event::ChannelReady { channel_id, user_channel_id, counterparty_node_id, funding_txo, channel_type, } => Ok(lightning::events::Event::ChannelReady {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				funding_txo: funding_txo.map(|inner_arg| inner_arg),
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::ChannelClosed { channel_id, user_channel_id, reason, counterparty_node_id, channel_capacity_sats, channel_funding_txo, last_local_balance_msat, } => Ok(lightning::events::Event::ChannelClosed {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				reason: reason.into_native(),
				counterparty_node_id: counterparty_node_id.map(|inner_arg| inner_arg),
				channel_capacity_sats: channel_capacity_sats.map(|inner_arg| inner_arg),
				channel_funding_txo: channel_funding_txo.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				last_local_balance_msat: last_local_balance_msat.map(|inner_arg| inner_arg),
			}),
			Event::SplicePending { channel_id, user_channel_id, counterparty_node_id, new_funding_txo, channel_type, new_funding_redeem_script, } => Ok(lightning::events::Event::SplicePending {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				new_funding_txo: new_funding_txo,
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				new_funding_redeem_script: new_funding_redeem_script,
			}),
			Event::SpliceFailed { channel_id, user_channel_id, counterparty_node_id, abandoned_funding_txo, channel_type, contributed_inputs, contributed_outputs, } => Ok(lightning::events::Event::SpliceFailed {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				user_channel_id: user_channel_id,
				counterparty_node_id: counterparty_node_id,
				abandoned_funding_txo: abandoned_funding_txo.map(|inner_arg| inner_arg),
				channel_type: channel_type.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				contributed_inputs: contributed_inputs.into_iter().map(|inner_arg| inner_arg).collect(),
				contributed_outputs: contributed_outputs.into_iter().map(|inner_arg| inner_arg).collect(),
			}),
			Event::DiscardFunding { channel_id, funding_info, } => Ok(lightning::events::Event::DiscardFunding {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				funding_info: funding_info.into_native(),
			}),
			Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, funding_satoshis, channel_negotiation_type, channel_type, is_announced, params, } => Ok(lightning::events::Event::OpenChannelRequest {
				temporary_channel_id: { let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				funding_satoshis: funding_satoshis,
				channel_negotiation_type: channel_negotiation_type.into_native(),
				channel_type: { let inner_lock = channel_type.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				is_announced: is_announced,
				params: { let inner_lock = params.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::HTLCHandlingFailed { prev_channel_id, failure_type, failure_reason, } => Ok(lightning::events::Event::HTLCHandlingFailed {
				prev_channel_id: { let inner_lock = prev_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				failure_type: failure_type.into_native(),
				failure_reason: failure_reason.map(|inner_arg| inner_arg.into_native()),
			}),
			Event::BumpTransaction(orig_a) => Ok(lightning::events::Event::BumpTransaction(orig_a.into_native())),
			Event::OnionMessageIntercepted { peer_node_id, message, } => Ok(lightning::events::Event::OnionMessageIntercepted {
				peer_node_id: peer_node_id,
				message: { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::OnionMessagePeerConnected { peer_node_id, } => Ok(lightning::events::Event::OnionMessagePeerConnected {
				peer_node_id: peer_node_id,
			}),
			Event::PersistStaticInvoice { invoice, invoice_request_path, invoice_slot, recipient_id, invoice_persisted_path, } => Ok(lightning::events::Event::PersistStaticInvoice {
				invoice: { let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_request_path: { let inner_lock = invoice_request_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_slot: invoice_slot,
				recipient_id: recipient_id,
				invoice_persisted_path: { let inner_lock = invoice_persisted_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::StaticInvoiceRequested { recipient_id, invoice_slot, reply_path, invoice_request, } => Ok(lightning::events::Event::StaticInvoiceRequested {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				reply_path: { let inner_lock = reply_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_request: { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			}),
			Event::FundingTransactionReadyForSigning { channel_id, counterparty_node_id, user_channel_id, unsigned_transaction, } => Ok(lightning::events::Event::FundingTransactionReadyForSigning {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				user_channel_id: user_channel_id,
				unsigned_transaction: unsigned_transaction,
			}),
		}
	}
}

/// Serialize the Event into a byte array which can be read by event_read
#[uniffi::export]
pub fn event_write(obj: crate::lightning::events::Event) -> Result<Vec<u8>, crate::LdkError> {
	Ok(lightning::util::ser::Writeable::encode(&obj.into_native()?))
}

/// Read a Event from a byte array, created by event_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn event_read(ser: Vec<u8>) -> Result<Option<crate::lightning::events::Event>, crate::LdkError> {
	match <lightning::events::Event as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::events::Event::from_native(&res))),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
	fn handle_event(&self, event: crate::lightning::events::Event) -> Result<(), crate::LdkError>;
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
		let mut ret = self.inner.handle_event(crate::lightning::events::Event::from_native(&event));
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
