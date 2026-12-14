// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Low-level onion manipulation logic and fields

/// The reason that a HTLC was failed by the local node. These errors either represent direct,
/// human-readable mappings of BOLT04 error codes or provide additional information that would
/// otherwise be erased by the BOLT04 error code.
///
/// For example:
/// [`Self::FeeInsufficient`] is a direct representation of its underlying BOLT04 error code.
/// [`Self::PrivateChannelForward`] provides additional information that is not provided by its
///  BOLT04 error code.
#[derive(Clone, uniffi::Error)]
pub enum LocalHTLCFailureReason {
	/// There has been a temporary processing failure on the node which may resolve on retry.
	TemporaryNodeFailure,
	/// These has been a permanent processing failure on the node which will not resolve on retry.
	PermanentNodeFailure,
	/// The HTLC does not implement a feature that is required by our node.
	///
	/// The sender may have outdated gossip, or a bug in its implementation.
	RequiredNodeFeature,
	/// The onion version specified by the HTLC packet is unknown to our node.
	InvalidOnionVersion,
	/// The integrity of the HTLC packet cannot be verified because it has an invalid HMAC.
	InvalidOnionHMAC,
	/// The onion packet has an invalid ephemeral key, so the HTLC cannot be processed.
	InvalidOnionKey,
	/// A temporary forwarding error has occurred which may resolve on retry.
	TemporaryChannelFailure,
	/// A permanent forwarding error has occurred which will not resolve on retry.
	PermanentChannelFailure,
	/// The HTLC does not implement a feature that is required by our channel for processing.
	RequiredChannelFeature,
	/// The HTLC's target outgoing channel that is not known to our node.
	UnknownNextPeer,
	/// The HTLC amount is below our advertised htlc_minimum_msat.
	///
	/// The sender may have outdated gossip, or a bug in its implementation.
	AmountBelowMinimum,
	/// The HTLC does not pay sufficient fees.
	///
	/// The sender may have outdated gossip, or a bug in its implementation.
	FeeInsufficient,
	/// The HTLC does not meet the cltv_expiry_delta advertised by our node, set by
	/// [`ChannelConfig::cltv_expiry_delta`].
	///
	/// The sender may have outdated gossip, or a bug in its implementation.
	///
	/// [`ChannelConfig::cltv_expiry_delta`]: crate::util::config::ChannelConfig::cltv_expiry_delta
	IncorrectCLTVExpiry,
	/// The HTLC expires too close to the current block height to be safely processed.
	CLTVExpiryTooSoon,
	/// A payment was made to our node that either had incorrect payment information, or was
	/// unknown to us.
	IncorrectPaymentDetails,
	/// The HTLC's expiry is less than the expiry height specified by the sender.
	///
	/// The forwarding node has either tampered with this value, or the sending node has an
	/// old best block height.
	FinalIncorrectCLTVExpiry,
	/// The HTLC's amount is less than the amount specified by the sender.
	///
	/// The forwarding node has tampered with this value, or has a bug in its implementation.
	FinalIncorrectHTLCAmount,
	/// The HTLC couldn't be forwarded because the channel counterparty has been offline for some
	/// time.
	ChannelDisabled,
	/// The HTLC expires too far in the future, so it is rejected to avoid the worst-case outcome
	/// of funds being held for extended periods of time.
	///
	CLTVExpiryTooFar,
	/// The HTLC payload contained in the onion packet could not be understood by our node.
	InvalidOnionPayload,
	/// The total amount for a multi-part payment did not arrive in time, so the HTLCs partially
	/// paying the amount were canceled.
	MPPTimeout,
	/// Our node was selected as part of a blinded path, but the packet we received was not
	/// properly constructed, or had incorrect values for the blinded path.
	///
	/// This may happen if the forwarding node tamperd with the HTLC or the sender or recipient
	/// implementations have a bug.
	InvalidOnionBlinding,
	/// UnknownFailureCode represents BOLT04 failure codes that we are not familiar with. We will
	/// encounter this if:
	/// - A peer sends us a new failure code that LDK has not yet been upgraded to understand.
	/// - We read a deprecated failure code from disk that LDK no longer uses.
	///
	/// See <https://github.com/lightning/bolts/blob/master/04-onion-routing.md#returning-errors>
	///
	/// (documentation truncated - see the rust-lightning documentation)
	UnknownFailureCode {
		/// The bolt 04 failure code.
		code: u16,
	},
	/// A HTLC forward was failed back rather than forwarded on the proposed outgoing channel
	/// because its expiry is too close to the current block height to leave time to safely claim
	/// it on chain if the channel force closes.
	ForwardExpiryBuffer,
	/// The HTLC was failed because it has invalid trampoline forwarding information.
	InvalidTrampolineForward,
	/// A HTLC receive was failed back rather than claimed because its expiry is too close to
	/// the current block height to leave time to safely claim it on chain if the channel force
	/// closes.
	PaymentClaimBuffer,
	/// The HTLC was failed because accepting it would push our commitment's total amount of dust
	/// HTLCs over the limit that we allow to be burned to miner fees if the channel closed while
	/// they are unresolved.
	DustLimitHolder,
	/// The HTLC was failed because accepting it would push our counterparty's total amount of
	/// dust (small) HTLCs over the limit that we allow to be burned to miner fees if the channel
	/// closes while they are unresolved.
	DustLimitCounterparty,
	/// The HTLC was failed because it would drop the remote party's channel balance such that it
	/// cannot cover the fees it is required to pay at various fee rates. This buffer is maintained
	/// so that channels can always maintain reasonable fee rates.
	FeeSpikeBuffer,
	/// The HTLC that requested to be forwarded over a private channel was rejected to prevent
	/// revealing the existence of the channel.
	PrivateChannelForward,
	/// The HTLC was failed because it made a request to forward over the real channel ID of a
	/// channel that implements `option_scid_alias` which is a privacy feature to prevent the
	/// real channel ID from being known.
	RealSCIDForward,
	/// The HTLC was rejected because our channel has not yet reached sufficient depth to be used.
	ChannelNotReady,
	/// A keysend payment with a preimage that did not match the HTLC has was rejected.
	InvalidKeysendPreimage,
	/// The HTLC was failed because it had an invalid trampoline payload.
	InvalidTrampolinePayload,
	/// A payment was rejected because it did not include the correct payment secret from an
	/// invoice.
	PaymentSecretRequired,
	/// The HTLC was failed because its expiry is too close to the current block height, and we
	/// expect that it will immediately be failed back by our downstream peer.
	OutgoingCLTVTooSoon,
	/// The HTLC was failed because it was pending on a channel which is now in the process of
	/// being closed.
	ChannelClosed,
	/// The HTLC was failed back because its expiry height was reached and funds were timed out
	/// on chain.
	OnChainTimeout,
	/// The HTLC was failed because zero amount HTLCs are not allowed.
	ZeroAmount,
	/// The HTLC was failed because its amount is less than the smallest HTLC that the channel
	/// can currently accept.
	///
	/// This may occur because the HTLC is smaller than the counterparty's advertised minimum
	/// accepted HTLC size, or if we have reached our maximum total dust HTLC exposure.
	HTLCMinimum,
	/// The HTLC was failed because its amount is more than then largest HTLC that the channel
	/// can currently accept.
	///
	/// This may occur because the outbound channel has insufficient liquidity to forward the HTLC,
	/// we have reached the counterparty's in-flight limits, or the HTLC exceeds our advertised
	/// maximum accepted HTLC size.
	HTLCMaximum,
	/// The HTLC was failed because our remote peer is offline.
	PeerOffline,
	/// The HTLC was failed because the channel balance was overdrawn.
	ChannelBalanceOverdrawn,
	/// We have been unable to forward a payment to the next Trampoline node but may be able to
	/// do it later.
	TemporaryTrampolineFailure,
	/// The amount or CLTV expiry were insufficient to route the payment to the next Trampoline.
	TrampolineFeeOrExpiryInsufficient,
	/// The specified next Trampoline node cannot be reached from our node.
	UnknownNextTrampoline,
}
impl LocalHTLCFailureReason {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::onion_utils::LocalHTLCFailureReason) -> Self {
		match native {
			lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryNodeFailure => LocalHTLCFailureReason::TemporaryNodeFailure,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PermanentNodeFailure => LocalHTLCFailureReason::PermanentNodeFailure,
			lightning::ln::onion_utils::LocalHTLCFailureReason::RequiredNodeFeature => LocalHTLCFailureReason::RequiredNodeFeature,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionVersion => LocalHTLCFailureReason::InvalidOnionVersion,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionHMAC => LocalHTLCFailureReason::InvalidOnionHMAC,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionKey => LocalHTLCFailureReason::InvalidOnionKey,
			lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryChannelFailure => LocalHTLCFailureReason::TemporaryChannelFailure,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PermanentChannelFailure => LocalHTLCFailureReason::PermanentChannelFailure,
			lightning::ln::onion_utils::LocalHTLCFailureReason::RequiredChannelFeature => LocalHTLCFailureReason::RequiredChannelFeature,
			lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownNextPeer => LocalHTLCFailureReason::UnknownNextPeer,
			lightning::ln::onion_utils::LocalHTLCFailureReason::AmountBelowMinimum => LocalHTLCFailureReason::AmountBelowMinimum,
			lightning::ln::onion_utils::LocalHTLCFailureReason::FeeInsufficient => LocalHTLCFailureReason::FeeInsufficient,
			lightning::ln::onion_utils::LocalHTLCFailureReason::IncorrectCLTVExpiry => LocalHTLCFailureReason::IncorrectCLTVExpiry,
			lightning::ln::onion_utils::LocalHTLCFailureReason::CLTVExpiryTooSoon => LocalHTLCFailureReason::CLTVExpiryTooSoon,
			lightning::ln::onion_utils::LocalHTLCFailureReason::IncorrectPaymentDetails => LocalHTLCFailureReason::IncorrectPaymentDetails,
			lightning::ln::onion_utils::LocalHTLCFailureReason::FinalIncorrectCLTVExpiry => LocalHTLCFailureReason::FinalIncorrectCLTVExpiry,
			lightning::ln::onion_utils::LocalHTLCFailureReason::FinalIncorrectHTLCAmount => LocalHTLCFailureReason::FinalIncorrectHTLCAmount,
			lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelDisabled => LocalHTLCFailureReason::ChannelDisabled,
			lightning::ln::onion_utils::LocalHTLCFailureReason::CLTVExpiryTooFar => LocalHTLCFailureReason::CLTVExpiryTooFar,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionPayload => LocalHTLCFailureReason::InvalidOnionPayload,
			lightning::ln::onion_utils::LocalHTLCFailureReason::MPPTimeout => LocalHTLCFailureReason::MPPTimeout,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionBlinding => LocalHTLCFailureReason::InvalidOnionBlinding,
			lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownFailureCode { code, .. } => LocalHTLCFailureReason::UnknownFailureCode {
				code: *code,
			},
			lightning::ln::onion_utils::LocalHTLCFailureReason::ForwardExpiryBuffer => LocalHTLCFailureReason::ForwardExpiryBuffer,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidTrampolineForward => LocalHTLCFailureReason::InvalidTrampolineForward,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PaymentClaimBuffer => LocalHTLCFailureReason::PaymentClaimBuffer,
			lightning::ln::onion_utils::LocalHTLCFailureReason::DustLimitHolder => LocalHTLCFailureReason::DustLimitHolder,
			lightning::ln::onion_utils::LocalHTLCFailureReason::DustLimitCounterparty => LocalHTLCFailureReason::DustLimitCounterparty,
			lightning::ln::onion_utils::LocalHTLCFailureReason::FeeSpikeBuffer => LocalHTLCFailureReason::FeeSpikeBuffer,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PrivateChannelForward => LocalHTLCFailureReason::PrivateChannelForward,
			lightning::ln::onion_utils::LocalHTLCFailureReason::RealSCIDForward => LocalHTLCFailureReason::RealSCIDForward,
			lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelNotReady => LocalHTLCFailureReason::ChannelNotReady,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidKeysendPreimage => LocalHTLCFailureReason::InvalidKeysendPreimage,
			lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidTrampolinePayload => LocalHTLCFailureReason::InvalidTrampolinePayload,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PaymentSecretRequired => LocalHTLCFailureReason::PaymentSecretRequired,
			lightning::ln::onion_utils::LocalHTLCFailureReason::OutgoingCLTVTooSoon => LocalHTLCFailureReason::OutgoingCLTVTooSoon,
			lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelClosed => LocalHTLCFailureReason::ChannelClosed,
			lightning::ln::onion_utils::LocalHTLCFailureReason::OnChainTimeout => LocalHTLCFailureReason::OnChainTimeout,
			lightning::ln::onion_utils::LocalHTLCFailureReason::ZeroAmount => LocalHTLCFailureReason::ZeroAmount,
			lightning::ln::onion_utils::LocalHTLCFailureReason::HTLCMinimum => LocalHTLCFailureReason::HTLCMinimum,
			lightning::ln::onion_utils::LocalHTLCFailureReason::HTLCMaximum => LocalHTLCFailureReason::HTLCMaximum,
			lightning::ln::onion_utils::LocalHTLCFailureReason::PeerOffline => LocalHTLCFailureReason::PeerOffline,
			lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelBalanceOverdrawn => LocalHTLCFailureReason::ChannelBalanceOverdrawn,
			lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryTrampolineFailure => LocalHTLCFailureReason::TemporaryTrampolineFailure,
			lightning::ln::onion_utils::LocalHTLCFailureReason::TrampolineFeeOrExpiryInsufficient => LocalHTLCFailureReason::TrampolineFeeOrExpiryInsufficient,
			lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownNextTrampoline => LocalHTLCFailureReason::UnknownNextTrampoline,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LocalHTLCFailureReason are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::onion_utils::LocalHTLCFailureReason {
		match self {
			LocalHTLCFailureReason::TemporaryNodeFailure => lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryNodeFailure,
			LocalHTLCFailureReason::PermanentNodeFailure => lightning::ln::onion_utils::LocalHTLCFailureReason::PermanentNodeFailure,
			LocalHTLCFailureReason::RequiredNodeFeature => lightning::ln::onion_utils::LocalHTLCFailureReason::RequiredNodeFeature,
			LocalHTLCFailureReason::InvalidOnionVersion => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionVersion,
			LocalHTLCFailureReason::InvalidOnionHMAC => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionHMAC,
			LocalHTLCFailureReason::InvalidOnionKey => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionKey,
			LocalHTLCFailureReason::TemporaryChannelFailure => lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryChannelFailure,
			LocalHTLCFailureReason::PermanentChannelFailure => lightning::ln::onion_utils::LocalHTLCFailureReason::PermanentChannelFailure,
			LocalHTLCFailureReason::RequiredChannelFeature => lightning::ln::onion_utils::LocalHTLCFailureReason::RequiredChannelFeature,
			LocalHTLCFailureReason::UnknownNextPeer => lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownNextPeer,
			LocalHTLCFailureReason::AmountBelowMinimum => lightning::ln::onion_utils::LocalHTLCFailureReason::AmountBelowMinimum,
			LocalHTLCFailureReason::FeeInsufficient => lightning::ln::onion_utils::LocalHTLCFailureReason::FeeInsufficient,
			LocalHTLCFailureReason::IncorrectCLTVExpiry => lightning::ln::onion_utils::LocalHTLCFailureReason::IncorrectCLTVExpiry,
			LocalHTLCFailureReason::CLTVExpiryTooSoon => lightning::ln::onion_utils::LocalHTLCFailureReason::CLTVExpiryTooSoon,
			LocalHTLCFailureReason::IncorrectPaymentDetails => lightning::ln::onion_utils::LocalHTLCFailureReason::IncorrectPaymentDetails,
			LocalHTLCFailureReason::FinalIncorrectCLTVExpiry => lightning::ln::onion_utils::LocalHTLCFailureReason::FinalIncorrectCLTVExpiry,
			LocalHTLCFailureReason::FinalIncorrectHTLCAmount => lightning::ln::onion_utils::LocalHTLCFailureReason::FinalIncorrectHTLCAmount,
			LocalHTLCFailureReason::ChannelDisabled => lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelDisabled,
			LocalHTLCFailureReason::CLTVExpiryTooFar => lightning::ln::onion_utils::LocalHTLCFailureReason::CLTVExpiryTooFar,
			LocalHTLCFailureReason::InvalidOnionPayload => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionPayload,
			LocalHTLCFailureReason::MPPTimeout => lightning::ln::onion_utils::LocalHTLCFailureReason::MPPTimeout,
			LocalHTLCFailureReason::InvalidOnionBlinding => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidOnionBlinding,
			LocalHTLCFailureReason::UnknownFailureCode { code, } => lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownFailureCode {
				code: code,
			},
			LocalHTLCFailureReason::ForwardExpiryBuffer => lightning::ln::onion_utils::LocalHTLCFailureReason::ForwardExpiryBuffer,
			LocalHTLCFailureReason::InvalidTrampolineForward => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidTrampolineForward,
			LocalHTLCFailureReason::PaymentClaimBuffer => lightning::ln::onion_utils::LocalHTLCFailureReason::PaymentClaimBuffer,
			LocalHTLCFailureReason::DustLimitHolder => lightning::ln::onion_utils::LocalHTLCFailureReason::DustLimitHolder,
			LocalHTLCFailureReason::DustLimitCounterparty => lightning::ln::onion_utils::LocalHTLCFailureReason::DustLimitCounterparty,
			LocalHTLCFailureReason::FeeSpikeBuffer => lightning::ln::onion_utils::LocalHTLCFailureReason::FeeSpikeBuffer,
			LocalHTLCFailureReason::PrivateChannelForward => lightning::ln::onion_utils::LocalHTLCFailureReason::PrivateChannelForward,
			LocalHTLCFailureReason::RealSCIDForward => lightning::ln::onion_utils::LocalHTLCFailureReason::RealSCIDForward,
			LocalHTLCFailureReason::ChannelNotReady => lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelNotReady,
			LocalHTLCFailureReason::InvalidKeysendPreimage => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidKeysendPreimage,
			LocalHTLCFailureReason::InvalidTrampolinePayload => lightning::ln::onion_utils::LocalHTLCFailureReason::InvalidTrampolinePayload,
			LocalHTLCFailureReason::PaymentSecretRequired => lightning::ln::onion_utils::LocalHTLCFailureReason::PaymentSecretRequired,
			LocalHTLCFailureReason::OutgoingCLTVTooSoon => lightning::ln::onion_utils::LocalHTLCFailureReason::OutgoingCLTVTooSoon,
			LocalHTLCFailureReason::ChannelClosed => lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelClosed,
			LocalHTLCFailureReason::OnChainTimeout => lightning::ln::onion_utils::LocalHTLCFailureReason::OnChainTimeout,
			LocalHTLCFailureReason::ZeroAmount => lightning::ln::onion_utils::LocalHTLCFailureReason::ZeroAmount,
			LocalHTLCFailureReason::HTLCMinimum => lightning::ln::onion_utils::LocalHTLCFailureReason::HTLCMinimum,
			LocalHTLCFailureReason::HTLCMaximum => lightning::ln::onion_utils::LocalHTLCFailureReason::HTLCMaximum,
			LocalHTLCFailureReason::PeerOffline => lightning::ln::onion_utils::LocalHTLCFailureReason::PeerOffline,
			LocalHTLCFailureReason::ChannelBalanceOverdrawn => lightning::ln::onion_utils::LocalHTLCFailureReason::ChannelBalanceOverdrawn,
			LocalHTLCFailureReason::TemporaryTrampolineFailure => lightning::ln::onion_utils::LocalHTLCFailureReason::TemporaryTrampolineFailure,
			LocalHTLCFailureReason::TrampolineFeeOrExpiryInsufficient => lightning::ln::onion_utils::LocalHTLCFailureReason::TrampolineFeeOrExpiryInsufficient,
			LocalHTLCFailureReason::UnknownNextTrampoline => lightning::ln::onion_utils::LocalHTLCFailureReason::UnknownNextTrampoline,
		}
	}
}
impl core::fmt::Display for LocalHTLCFailureReason {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			LocalHTLCFailureReason::TemporaryNodeFailure { .. } => "TemporaryNodeFailure",
			LocalHTLCFailureReason::PermanentNodeFailure { .. } => "PermanentNodeFailure",
			LocalHTLCFailureReason::RequiredNodeFeature { .. } => "RequiredNodeFeature",
			LocalHTLCFailureReason::InvalidOnionVersion { .. } => "InvalidOnionVersion",
			LocalHTLCFailureReason::InvalidOnionHMAC { .. } => "InvalidOnionHMAC",
			LocalHTLCFailureReason::InvalidOnionKey { .. } => "InvalidOnionKey",
			LocalHTLCFailureReason::TemporaryChannelFailure { .. } => "TemporaryChannelFailure",
			LocalHTLCFailureReason::PermanentChannelFailure { .. } => "PermanentChannelFailure",
			LocalHTLCFailureReason::RequiredChannelFeature { .. } => "RequiredChannelFeature",
			LocalHTLCFailureReason::UnknownNextPeer { .. } => "UnknownNextPeer",
			LocalHTLCFailureReason::AmountBelowMinimum { .. } => "AmountBelowMinimum",
			LocalHTLCFailureReason::FeeInsufficient { .. } => "FeeInsufficient",
			LocalHTLCFailureReason::IncorrectCLTVExpiry { .. } => "IncorrectCLTVExpiry",
			LocalHTLCFailureReason::CLTVExpiryTooSoon { .. } => "CLTVExpiryTooSoon",
			LocalHTLCFailureReason::IncorrectPaymentDetails { .. } => "IncorrectPaymentDetails",
			LocalHTLCFailureReason::FinalIncorrectCLTVExpiry { .. } => "FinalIncorrectCLTVExpiry",
			LocalHTLCFailureReason::FinalIncorrectHTLCAmount { .. } => "FinalIncorrectHTLCAmount",
			LocalHTLCFailureReason::ChannelDisabled { .. } => "ChannelDisabled",
			LocalHTLCFailureReason::CLTVExpiryTooFar { .. } => "CLTVExpiryTooFar",
			LocalHTLCFailureReason::InvalidOnionPayload { .. } => "InvalidOnionPayload",
			LocalHTLCFailureReason::MPPTimeout { .. } => "MPPTimeout",
			LocalHTLCFailureReason::InvalidOnionBlinding { .. } => "InvalidOnionBlinding",
			LocalHTLCFailureReason::UnknownFailureCode { .. } => "UnknownFailureCode",
			LocalHTLCFailureReason::ForwardExpiryBuffer { .. } => "ForwardExpiryBuffer",
			LocalHTLCFailureReason::InvalidTrampolineForward { .. } => "InvalidTrampolineForward",
			LocalHTLCFailureReason::PaymentClaimBuffer { .. } => "PaymentClaimBuffer",
			LocalHTLCFailureReason::DustLimitHolder { .. } => "DustLimitHolder",
			LocalHTLCFailureReason::DustLimitCounterparty { .. } => "DustLimitCounterparty",
			LocalHTLCFailureReason::FeeSpikeBuffer { .. } => "FeeSpikeBuffer",
			LocalHTLCFailureReason::PrivateChannelForward { .. } => "PrivateChannelForward",
			LocalHTLCFailureReason::RealSCIDForward { .. } => "RealSCIDForward",
			LocalHTLCFailureReason::ChannelNotReady { .. } => "ChannelNotReady",
			LocalHTLCFailureReason::InvalidKeysendPreimage { .. } => "InvalidKeysendPreimage",
			LocalHTLCFailureReason::InvalidTrampolinePayload { .. } => "InvalidTrampolinePayload",
			LocalHTLCFailureReason::PaymentSecretRequired { .. } => "PaymentSecretRequired",
			LocalHTLCFailureReason::OutgoingCLTVTooSoon { .. } => "OutgoingCLTVTooSoon",
			LocalHTLCFailureReason::ChannelClosed { .. } => "ChannelClosed",
			LocalHTLCFailureReason::OnChainTimeout { .. } => "OnChainTimeout",
			LocalHTLCFailureReason::ZeroAmount { .. } => "ZeroAmount",
			LocalHTLCFailureReason::HTLCMinimum { .. } => "HTLCMinimum",
			LocalHTLCFailureReason::HTLCMaximum { .. } => "HTLCMaximum",
			LocalHTLCFailureReason::PeerOffline { .. } => "PeerOffline",
			LocalHTLCFailureReason::ChannelBalanceOverdrawn { .. } => "ChannelBalanceOverdrawn",
			LocalHTLCFailureReason::TemporaryTrampolineFailure { .. } => "TemporaryTrampolineFailure",
			LocalHTLCFailureReason::TrampolineFeeOrExpiryInsufficient { .. } => "TrampolineFeeOrExpiryInsufficient",
			LocalHTLCFailureReason::UnknownNextTrampoline { .. } => "UnknownNextTrampoline",
		})
	}
}
impl core::fmt::Debug for LocalHTLCFailureReason {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for LocalHTLCFailureReason {}

/// Serialize the LocalHTLCFailureReason into a byte array which can be read by local_htlc_failure_reason_read
#[uniffi::export]
pub fn local_htlc_failure_reason_write(obj: crate::lightning::ln::onion_utils::LocalHTLCFailureReason) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a LocalHTLCFailureReason from a byte array, created by local_htlc_failure_reason_write
#[uniffi::export]
pub fn local_htlc_failure_reason_read(ser: Vec<u8>) -> Result<crate::lightning::ln::onion_utils::LocalHTLCFailureReason, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::onion_utils::LocalHTLCFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::ln::onion_utils::LocalHTLCFailureReason::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Constructs a LocalHTLCFailureReason from a U16
#[uniffi::export]
pub fn local_htlc_failure_reason_from_u16(value: u16) -> crate::lightning::ln::onion_utils::LocalHTLCFailureReason {
	crate::lightning::ln::onion_utils::LocalHTLCFailureReason::from_native(&lightning::ln::onion_utils::LocalHTLCFailureReason::from(value))
}

/// Build a payment onion, returning the first hop msat and cltv values as well.
///
/// `cur_block_height` should be set to the best known block height + 1.
#[uniffi::export]
pub fn create_payment_onion(path: std::sync::Arc<crate::lightning::routing::router::Path>, session_priv: bitcoin::secp256k1::SecretKey, recipient_onion: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>, cur_block_height: u32, payment_hash: lightning_types::payment::PaymentHash, keysend_preimage: Option<lightning_types::payment::PaymentPreimage>, invoice_request: Option<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>>, prng_seed: crate::custom_types::Bytes32) -> Result<crate::tuples::TupleOnionPacketU64U32, crate::lightning::util::errors::APIError> {
	let mut ret = lightning::ln::onion_utils::create_payment_onion(&bitcoin::secp256k1::global::SECP256K1, &*path.inner.read().unwrap(), &session_priv, &*recipient_onion.inner.read().unwrap(), cur_block_height, &payment_hash, &(keysend_preimage.map(|inner_arg| inner_arg)), invoice_request.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) }).as_ref(), prng_seed.0);
	match ret {
		Ok(res) => Ok({ let (orig_a, orig_b, orig_c) = res; crate::tuples::TupleOnionPacketU64U32 { a: std::sync::Arc::new(crate::lightning::ln::msgs::OnionPacket { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, c: orig_c, } }),
		Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
	}
}

/// Attribution data allows the sender of an HTLC to identify which hop failed an HTLC robustly,
/// preventing earlier hops from corrupting the HTLC failure information (or at least allowing the
/// sender to identify the earliest hop which corrupted HTLC failure information).
///
/// Additionally, it allows a sender to identify how long each hop along a path held an HTLC, with
/// 100ms granularity.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct AttributionData {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::onion_utils::AttributionData>,
}
impl core::fmt::Debug for AttributionData {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AttributionData {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for AttributionData {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl AttributionData {
	/// Serialize the AttributionData object into a byte array which can be read by AttributionData::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a AttributionData from a byte array, created by AttributionData::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::onion_utils::AttributionData as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this AttributionData: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
