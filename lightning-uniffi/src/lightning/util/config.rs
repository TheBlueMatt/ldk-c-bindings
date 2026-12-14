// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Various user-configurable channel limits and settings which ChannelManager
//! applies for you.

/// Configuration we set when applicable.
///
/// `Default::default()` provides sane defaults.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ChannelHandshakeConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelHandshakeConfig>,
}
impl core::fmt::Debug for ChannelHandshakeConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ChannelHandshakeConfig {
	/// Constructs a new ChannelHandshakeConfig given each field
	#[uniffi::constructor]
	pub fn new(minimum_depth_arg: u32, our_to_self_delay_arg: u16, our_htlc_minimum_msat_arg: u64, announced_channel_max_inbound_htlc_value_in_flight_percentage_arg: u8, unannounced_channel_max_inbound_htlc_value_in_flight_percentage_arg: u8, negotiate_scid_privacy_arg: bool, announce_for_forwarding_arg: bool, commit_upfront_shutdown_pubkey_arg: bool, their_channel_reserve_proportional_millionths_arg: u32, negotiate_anchors_zero_fee_htlc_tx_arg: bool, negotiate_anchor_zero_fee_commitments_arg: bool, our_max_accepted_htlcs_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelHandshakeConfig {
			minimum_depth: minimum_depth_arg,
			our_to_self_delay: our_to_self_delay_arg,
			our_htlc_minimum_msat: our_htlc_minimum_msat_arg,
			announced_channel_max_inbound_htlc_value_in_flight_percentage: announced_channel_max_inbound_htlc_value_in_flight_percentage_arg,
			unannounced_channel_max_inbound_htlc_value_in_flight_percentage: unannounced_channel_max_inbound_htlc_value_in_flight_percentage_arg,
			negotiate_scid_privacy: negotiate_scid_privacy_arg,
			announce_for_forwarding: announce_for_forwarding_arg,
			commit_upfront_shutdown_pubkey: commit_upfront_shutdown_pubkey_arg,
			their_channel_reserve_proportional_millionths: their_channel_reserve_proportional_millionths_arg,
			negotiate_anchors_zero_fee_htlc_tx: negotiate_anchors_zero_fee_htlc_tx_arg,
			negotiate_anchor_zero_fee_commitments: negotiate_anchor_zero_fee_commitments_arg,
			our_max_accepted_htlcs: our_max_accepted_htlcs_arg,
		}) }
	}
	/// Constructs a ChannelHandshakeConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Confirmations we will wait for before considering the channel locked in.
	/// Applied only for inbound channels (see [`ChannelHandshakeLimits::max_minimum_depth`] for the
	/// equivalent limit applied to outbound channels).
	///
	/// Also used when splicing the channel for the number of confirmations needed before sending a
	/// `splice_locked` message to the counterparty. The spliced funds are considered locked in when
	/// both parties have exchanged `splice_locked`.
	///
	/// A lower-bound of `1` is applied, requiring all channels to have a confirmed commitment
	/// transaction before operation. If you wish to accept channels with zero confirmations,
	/// manually accept them via [`Event::OpenChannelRequest`] using
	/// [`ChannelManager::accept_inbound_channel_from_trusted_peer`].
	///
	/// Default value: `6`
	///
	/// [`ChannelManager::accept_inbound_channel_from_trusted_peer`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel_from_trusted_peer
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_minimum_depth(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).minimum_depth;
		*inner_val
	}
	/// Confirmations we will wait for before considering the channel locked in.
	/// Applied only for inbound channels (see [`ChannelHandshakeLimits::max_minimum_depth`] for the
	/// equivalent limit applied to outbound channels).
	///
	/// Also used when splicing the channel for the number of confirmations needed before sending a
	/// `splice_locked` message to the counterparty. The spliced funds are considered locked in when
	/// both parties have exchanged `splice_locked`.
	///
	/// A lower-bound of `1` is applied, requiring all channels to have a confirmed commitment
	/// transaction before operation. If you wish to accept channels with zero confirmations,
	/// manually accept them via [`Event::OpenChannelRequest`] using
	/// [`ChannelManager::accept_inbound_channel_from_trusted_peer`].
	///
	/// Default value: `6`
	///
	/// [`ChannelManager::accept_inbound_channel_from_trusted_peer`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel_from_trusted_peer
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_minimum_depth(&self, val: u32) {
		self.inner.write().unwrap().minimum_depth = val;
	}
	/// Set to the number of blocks we require our counterparty to wait to claim their money (ie
	/// the number of blocks we have to punish our counterparty if they broadcast a revoked
	/// transaction).
	///
	/// This is one of the main parameters of our security model. We (or one of our watchtowers) MUST
	/// be online to check for revoked transactions on-chain at least once every our_to_self_delay
	/// blocks (minus some margin to allow us enough time to broadcast and confirm a transaction,
	/// possibly with time in between to RBF the spending transaction).
	///
	/// Meanwhile, asking for a too high delay, we bother peer to freeze funds for nothing in
	/// case of an honest unilateral channel close, which implicitly decrease the economic value of
	/// our channel.
	///
	/// Default value: [`BREAKDOWN_TIMEOUT`] (We enforce it as a minimum at channel opening so you
	/// can tweak config to ask for more security, not less.)
	pub fn get_our_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).our_to_self_delay;
		*inner_val
	}
	/// Set to the number of blocks we require our counterparty to wait to claim their money (ie
	/// the number of blocks we have to punish our counterparty if they broadcast a revoked
	/// transaction).
	///
	/// This is one of the main parameters of our security model. We (or one of our watchtowers) MUST
	/// be online to check for revoked transactions on-chain at least once every our_to_self_delay
	/// blocks (minus some margin to allow us enough time to broadcast and confirm a transaction,
	/// possibly with time in between to RBF the spending transaction).
	///
	/// Meanwhile, asking for a too high delay, we bother peer to freeze funds for nothing in
	/// case of an honest unilateral channel close, which implicitly decrease the economic value of
	/// our channel.
	///
	/// Default value: [`BREAKDOWN_TIMEOUT`] (We enforce it as a minimum at channel opening so you
	/// can tweak config to ask for more security, not less.)
	pub fn set_our_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().our_to_self_delay = val;
	}
	/// Set to the smallest value HTLC we will accept to process.
	///
	/// This value is sent to our counterparty on channel-open and we close the channel any time
	/// our counterparty misbehaves by sending us an HTLC with a value smaller than this.
	///
	/// Default value: `1` (If the value is less than `1`, it is ignored and set to `1`, as is
	/// required by the protocol.
	pub fn get_our_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).our_htlc_minimum_msat;
		*inner_val
	}
	/// Set to the smallest value HTLC we will accept to process.
	///
	/// This value is sent to our counterparty on channel-open and we close the channel any time
	/// our counterparty misbehaves by sending us an HTLC with a value smaller than this.
	///
	/// Default value: `1` (If the value is less than `1`, it is ignored and set to `1`, as is
	/// required by the protocol.
	pub fn set_our_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().our_htlc_minimum_msat = val;
	}
	/// Sets the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in announced channels.
	///
	/// This can be set to a value between 1-100, where the value corresponds to the percent of the
	/// channel value in whole percentages.
	///
	/// Note that:
	/// * This caps the total value for inbound HTLCs in-flight only, and there's currently
	///   no way to configure the cap for the total value of outbound HTLCs in-flight.
	///
	/// * The requirements for your node being online to ensure the safety of HTLC-encumbered funds
	///   are different from the non-HTLC-encumbered funds. This makes this an important knob to
	///   restrict exposure to loss due to being offline for too long.
	///   See [`ChannelHandshakeConfig::our_to_self_delay`] and [`ChannelConfig::cltv_expiry_delta`]
	///   for more information.
	///
	/// Default value: `25`
	///
	/// Minimum value: `1` (Any values less will be treated as `1` instead.)
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_announced_channel_max_inbound_htlc_value_in_flight_percentage(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).announced_channel_max_inbound_htlc_value_in_flight_percentage;
		*inner_val
	}
	/// Sets the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in announced channels.
	///
	/// This can be set to a value between 1-100, where the value corresponds to the percent of the
	/// channel value in whole percentages.
	///
	/// Note that:
	/// * This caps the total value for inbound HTLCs in-flight only, and there's currently
	///   no way to configure the cap for the total value of outbound HTLCs in-flight.
	///
	/// * The requirements for your node being online to ensure the safety of HTLC-encumbered funds
	///   are different from the non-HTLC-encumbered funds. This makes this an important knob to
	///   restrict exposure to loss due to being offline for too long.
	///   See [`ChannelHandshakeConfig::our_to_self_delay`] and [`ChannelConfig::cltv_expiry_delta`]
	///   for more information.
	///
	/// Default value: `25`
	///
	/// Minimum value: `1` (Any values less will be treated as `1` instead.)
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_announced_channel_max_inbound_htlc_value_in_flight_percentage(&self, val: u8) {
		self.inner.write().unwrap().announced_channel_max_inbound_htlc_value_in_flight_percentage = val;
	}
	/// Sets the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in unannounced channels.
	///
	/// This can be set to a value between 1-100, where the value corresponds to the percent of the
	/// channel value in whole percentages.
	///
	/// Note that:
	/// * This caps the total value for inbound HTLCs in-flight only, and there's currently
	///   no way to configure the cap for the total value of outbound HTLCs in-flight.
	///
	/// * The requirements for your node being online to ensure the safety of HTLC-encumbered funds
	///   are different from the non-HTLC-encumbered funds. This makes this an important knob to
	///   restrict exposure to loss due to being offline for too long.
	///   See [`ChannelHandshakeConfig::our_to_self_delay`] and [`ChannelConfig::cltv_expiry_delta`]
	///   for more information.
	///
	/// Default value: `100`
	///
	/// Minimum value: `1` (Any values less will be treated as `1` instead.)
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_unannounced_channel_max_inbound_htlc_value_in_flight_percentage(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).unannounced_channel_max_inbound_htlc_value_in_flight_percentage;
		*inner_val
	}
	/// Sets the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in unannounced channels.
	///
	/// This can be set to a value between 1-100, where the value corresponds to the percent of the
	/// channel value in whole percentages.
	///
	/// Note that:
	/// * This caps the total value for inbound HTLCs in-flight only, and there's currently
	///   no way to configure the cap for the total value of outbound HTLCs in-flight.
	///
	/// * The requirements for your node being online to ensure the safety of HTLC-encumbered funds
	///   are different from the non-HTLC-encumbered funds. This makes this an important knob to
	///   restrict exposure to loss due to being offline for too long.
	///   See [`ChannelHandshakeConfig::our_to_self_delay`] and [`ChannelConfig::cltv_expiry_delta`]
	///   for more information.
	///
	/// Default value: `100`
	///
	/// Minimum value: `1` (Any values less will be treated as `1` instead.)
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_unannounced_channel_max_inbound_htlc_value_in_flight_percentage(&self, val: u8) {
		self.inner.write().unwrap().unannounced_channel_max_inbound_htlc_value_in_flight_percentage = val;
	}
	/// If set, we attempt to negotiate the `scid_privacy` (referred to as `scid_alias` in the
	/// BOLTs) option for outbound private channels. This provides better privacy by not including
	/// our real on-chain channel UTXO in each invoice and requiring that our counterparty only
	/// relay HTLCs to us using the channel's SCID alias.
	///
	/// If this option is set, channels may be created that will not be readable by LDK versions
	/// prior to 0.0.106, causing [`ChannelManager`]'s read method to return a
	/// [`DecodeError::InvalidValue`].
	///
	/// Note that setting this to true does *not* prevent us from opening channels with
	/// counterparties that do not support the `scid_alias` option; we will simply fall back to a
	/// private channel without that option.
	///
	/// Ignored if the channel is negotiated to be announced, see
	/// [`ChannelHandshakeConfig::announce_for_forwarding`] and
	/// [`ChannelHandshakeLimits::force_announced_channel_preference`] for more.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_negotiate_scid_privacy(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).negotiate_scid_privacy;
		*inner_val
	}
	/// If set, we attempt to negotiate the `scid_privacy` (referred to as `scid_alias` in the
	/// BOLTs) option for outbound private channels. This provides better privacy by not including
	/// our real on-chain channel UTXO in each invoice and requiring that our counterparty only
	/// relay HTLCs to us using the channel's SCID alias.
	///
	/// If this option is set, channels may be created that will not be readable by LDK versions
	/// prior to 0.0.106, causing [`ChannelManager`]'s read method to return a
	/// [`DecodeError::InvalidValue`].
	///
	/// Note that setting this to true does *not* prevent us from opening channels with
	/// counterparties that do not support the `scid_alias` option; we will simply fall back to a
	/// private channel without that option.
	///
	/// Ignored if the channel is negotiated to be announced, see
	/// [`ChannelHandshakeConfig::announce_for_forwarding`] and
	/// [`ChannelHandshakeLimits::force_announced_channel_preference`] for more.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_negotiate_scid_privacy(&self, val: bool) {
		self.inner.write().unwrap().negotiate_scid_privacy = val;
	}
	/// Set to announce the channel publicly and notify all nodes that they can route via this
	/// channel.
	///
	/// This should only be set to true for nodes which expect to be online reliably.
	///
	/// As the node which funds a channel picks this value this will only apply for new outbound
	/// channels unless [`ChannelHandshakeLimits::force_announced_channel_preference`] is set.
	///
	/// Default value: `false`
	pub fn get_announce_for_forwarding(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).announce_for_forwarding;
		*inner_val
	}
	/// Set to announce the channel publicly and notify all nodes that they can route via this
	/// channel.
	///
	/// This should only be set to true for nodes which expect to be online reliably.
	///
	/// As the node which funds a channel picks this value this will only apply for new outbound
	/// channels unless [`ChannelHandshakeLimits::force_announced_channel_preference`] is set.
	///
	/// Default value: `false`
	pub fn set_announce_for_forwarding(&self, val: bool) {
		self.inner.write().unwrap().announce_for_forwarding = val;
	}
	/// When set, we commit to an upfront shutdown_pubkey at channel open. If our counterparty
	/// supports it, they will then enforce the mutual-close output to us matches what we provided
	/// at intialization, preventing us from closing to an alternate pubkey.
	///
	/// This is set to true by default to provide a slight increase in security, though ultimately
	/// any attacker who is able to take control of a channel can just as easily send the funds via
	/// lightning payments, so we never require that our counterparties support this option.
	///
	/// The upfront key committed is provided from [`SignerProvider::get_shutdown_scriptpubkey`].
	///
	/// Default value: `true`
	///
	/// [`SignerProvider::get_shutdown_scriptpubkey`]: crate::sign::SignerProvider::get_shutdown_scriptpubkey
	pub fn get_commit_upfront_shutdown_pubkey(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commit_upfront_shutdown_pubkey;
		*inner_val
	}
	/// When set, we commit to an upfront shutdown_pubkey at channel open. If our counterparty
	/// supports it, they will then enforce the mutual-close output to us matches what we provided
	/// at intialization, preventing us from closing to an alternate pubkey.
	///
	/// This is set to true by default to provide a slight increase in security, though ultimately
	/// any attacker who is able to take control of a channel can just as easily send the funds via
	/// lightning payments, so we never require that our counterparties support this option.
	///
	/// The upfront key committed is provided from [`SignerProvider::get_shutdown_scriptpubkey`].
	///
	/// Default value: `true`
	///
	/// [`SignerProvider::get_shutdown_scriptpubkey`]: crate::sign::SignerProvider::get_shutdown_scriptpubkey
	pub fn set_commit_upfront_shutdown_pubkey(&self, val: bool) {
		self.inner.write().unwrap().commit_upfront_shutdown_pubkey = val;
	}
	/// The Proportion of the channel value to configure as counterparty's channel reserve,
	/// i.e., `their_channel_reserve_satoshis` for both outbound and inbound channels.
	///
	/// `their_channel_reserve_satoshis` is the minimum balance that the other node has to maintain
	/// on their side, at all times.
	/// This ensures that if our counterparty broadcasts a revoked state, we can punish them by
	/// claiming at least this value on chain.
	///
	/// Channel reserve values greater than 30% could be considered highly unreasonable, since that
	/// amount can never be used for payments.
	/// Also, if our selected channel reserve for counterparty and counterparty's selected
	/// channel reserve for us sum up to equal or greater than channel value, channel negotiations
	/// will fail.
	///
	/// Note: Versions of LDK earlier than v0.0.104 will fail to read channels with any channel reserve
	/// other than the default value.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_their_channel_reserve_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).their_channel_reserve_proportional_millionths;
		*inner_val
	}
	/// The Proportion of the channel value to configure as counterparty's channel reserve,
	/// i.e., `their_channel_reserve_satoshis` for both outbound and inbound channels.
	///
	/// `their_channel_reserve_satoshis` is the minimum balance that the other node has to maintain
	/// on their side, at all times.
	/// This ensures that if our counterparty broadcasts a revoked state, we can punish them by
	/// claiming at least this value on chain.
	///
	/// Channel reserve values greater than 30% could be considered highly unreasonable, since that
	/// amount can never be used for payments.
	/// Also, if our selected channel reserve for counterparty and counterparty's selected
	/// channel reserve for us sum up to equal or greater than channel value, channel negotiations
	/// will fail.
	///
	/// Note: Versions of LDK earlier than v0.0.104 will fail to read channels with any channel reserve
	/// other than the default value.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_their_channel_reserve_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().their_channel_reserve_proportional_millionths = val;
	}
	/// If set, we attempt to negotiate the `anchors_zero_fee_htlc_tx` option for all future
	/// channels. This feature requires having a reserve of onchain funds readily available to bump
	/// transactions in the event of a channel force close to avoid the possibility of losing funds.
	///
	/// Upon receiving an [`Event::OpenChannelRequest`] for a channel of this type, you must
	/// check whether your reserve of onchain funds is enough to cover the fees for all existing
	/// and new channels featuring anchor outputs in the event of a force close.
	///
	/// If this option is set, channels may be created that will not be readable by LDK versions
	/// prior to 0.0.116, causing [`ChannelManager`]'s read method to return a
	/// [`DecodeError::InvalidValue`].
	///
	/// Note that setting this to true does *not* prevent us from opening channels with
	/// counterparties that do not support the `anchors_zero_fee_htlc_tx` option; we will simply
	/// fall back to a `static_remote_key` channel.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_negotiate_anchors_zero_fee_htlc_tx(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).negotiate_anchors_zero_fee_htlc_tx;
		*inner_val
	}
	/// If set, we attempt to negotiate the `anchors_zero_fee_htlc_tx` option for all future
	/// channels. This feature requires having a reserve of onchain funds readily available to bump
	/// transactions in the event of a channel force close to avoid the possibility of losing funds.
	///
	/// Upon receiving an [`Event::OpenChannelRequest`] for a channel of this type, you must
	/// check whether your reserve of onchain funds is enough to cover the fees for all existing
	/// and new channels featuring anchor outputs in the event of a force close.
	///
	/// If this option is set, channels may be created that will not be readable by LDK versions
	/// prior to 0.0.116, causing [`ChannelManager`]'s read method to return a
	/// [`DecodeError::InvalidValue`].
	///
	/// Note that setting this to true does *not* prevent us from opening channels with
	/// counterparties that do not support the `anchors_zero_fee_htlc_tx` option; we will simply
	/// fall back to a `static_remote_key` channel.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_negotiate_anchors_zero_fee_htlc_tx(&self, val: bool) {
		self.inner.write().unwrap().negotiate_anchors_zero_fee_htlc_tx = val;
	}
	/// If set, we attempt to negotiate the `zero_fee_commitments` option for all future channels.
	///
	/// These channels operate very similarly to the `anchors_zero_fee_htlc` channels but rely on
	/// [TRUC] to assign zero fee to the commitment transactions themselves, avoiding many protocol
	/// edge-cases involving fee updates and greatly simplifying the concept of your \"balance\" in
	/// lightning.
	///
	/// Like `anchors_zero_fee_htlc` channels, this feature requires having a reserve of onchain
	/// funds readily available to bump transactions in the event of a channel force close to avoid
	/// the possibility of losing funds.
	///
	/// Upon receiving an [`Event::OpenChannelRequest`] for a channel of this type, you must
	/// check whether your reserve of onchain funds is enough to cover the fees for all existing
	/// and new channels featuring anchor outputs in the event of a force close.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_negotiate_anchor_zero_fee_commitments(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).negotiate_anchor_zero_fee_commitments;
		*inner_val
	}
	/// If set, we attempt to negotiate the `zero_fee_commitments` option for all future channels.
	///
	/// These channels operate very similarly to the `anchors_zero_fee_htlc` channels but rely on
	/// [TRUC] to assign zero fee to the commitment transactions themselves, avoiding many protocol
	/// edge-cases involving fee updates and greatly simplifying the concept of your \"balance\" in
	/// lightning.
	///
	/// Like `anchors_zero_fee_htlc` channels, this feature requires having a reserve of onchain
	/// funds readily available to bump transactions in the event of a channel force close to avoid
	/// the possibility of losing funds.
	///
	/// Upon receiving an [`Event::OpenChannelRequest`] for a channel of this type, you must
	/// check whether your reserve of onchain funds is enough to cover the fees for all existing
	/// and new channels featuring anchor outputs in the event of a force close.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_negotiate_anchor_zero_fee_commitments(&self, val: bool) {
		self.inner.write().unwrap().negotiate_anchor_zero_fee_commitments = val;
	}
	/// The maximum number of HTLCs in-flight from our counterparty towards us at the same time.
	///
	/// Increasing the value can help improve liquidity and stability in
	/// routing at the cost of higher long term disk / DB usage.
	///
	/// Note: Versions of LDK earlier than v0.0.115 will fail to read channels with a configuration
	/// other than the default value.
	///
	/// Default value: `50`
	///
	/// Maximum value: depends on channel type, see docs on [`max_htlcs`] (any values over the
	///                maximum will be silently reduced to the maximum).
	///
	/// [`max_htlcs`]: crate::ln::chan_utils::max_htlcs
	pub fn get_our_max_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).our_max_accepted_htlcs;
		*inner_val
	}
	/// The maximum number of HTLCs in-flight from our counterparty towards us at the same time.
	///
	/// Increasing the value can help improve liquidity and stability in
	/// routing at the cost of higher long term disk / DB usage.
	///
	/// Note: Versions of LDK earlier than v0.0.115 will fail to read channels with a configuration
	/// other than the default value.
	///
	/// Default value: `50`
	///
	/// Maximum value: depends on channel type, see docs on [`max_htlcs`] (any values over the
	///                maximum will be silently reduced to the maximum).
	///
	/// [`max_htlcs`]: crate::ln::chan_utils::max_htlcs
	pub fn set_our_max_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().our_max_accepted_htlcs = val;
	}
	/// Creates a copy of this ChannelHandshakeConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Applies the provided handshake config update.
	pub fn apply(&self, config: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfigUpdate>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.apply(&*config.inner.read().unwrap());
		ret
	}
}

/// Optional channel limits which are applied during channel creation.
///
/// These limits are only applied to our counterparty's limits, not our own.
///
/// Use `0` or `<type>::max_value()` as appropriate to skip checking.
///
/// Provides sane defaults for most configurations.
///
/// Most additional limits are disabled except those with which specify a default in individual
/// field documentation. Note that this may result in barely-usable channels, but since they
/// are applied mostly only to incoming channels that's not much of a problem.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ChannelHandshakeLimits {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelHandshakeLimits>,
}
impl core::fmt::Debug for ChannelHandshakeLimits {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ChannelHandshakeLimits {
	/// Constructs a new ChannelHandshakeLimits given each field
	#[uniffi::constructor]
	pub fn new(min_funding_satoshis_arg: u64, max_htlc_minimum_msat_arg: u64, min_max_htlc_value_in_flight_msat_arg: u64, max_channel_reserve_satoshis_arg: u64, min_max_accepted_htlcs_arg: u16, max_minimum_depth_arg: u32, trust_own_funding_0conf_arg: bool, force_announced_channel_preference_arg: bool, their_to_self_delay_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelHandshakeLimits {
			min_funding_satoshis: min_funding_satoshis_arg,
			max_htlc_minimum_msat: max_htlc_minimum_msat_arg,
			min_max_htlc_value_in_flight_msat: min_max_htlc_value_in_flight_msat_arg,
			max_channel_reserve_satoshis: max_channel_reserve_satoshis_arg,
			min_max_accepted_htlcs: min_max_accepted_htlcs_arg,
			max_minimum_depth: max_minimum_depth_arg,
			trust_own_funding_0conf: trust_own_funding_0conf_arg,
			force_announced_channel_preference: force_announced_channel_preference_arg,
			their_to_self_delay: their_to_self_delay_arg,
		}) }
	}
	/// Constructs a ChannelHandshakeLimits with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Minimum allowed satoshis when a channel is funded. This is supplied by the sender and so
	/// only applies to inbound channels. It is also enforced for inbound channels on splices in
	/// which the counterparty's contribution is negative.
	///
	/// Default value: `1000`
	///
	/// Minimum value: `1000` (Any values less will be treated as `1000` instead.)
	pub fn get_min_funding_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_funding_satoshis;
		*inner_val
	}
	/// Minimum allowed satoshis when a channel is funded. This is supplied by the sender and so
	/// only applies to inbound channels. It is also enforced for inbound channels on splices in
	/// which the counterparty's contribution is negative.
	///
	/// Default value: `1000`
	///
	/// Minimum value: `1000` (Any values less will be treated as `1000` instead.)
	pub fn set_min_funding_satoshis(&self, val: u64) {
		self.inner.write().unwrap().min_funding_satoshis = val;
	}
	/// The remote node sets a limit on the minimum size of HTLCs we can send to them. This allows
	/// you to limit the maximum minimum-size they can require.
	///
	/// Default value: `u64::max_value`
	pub fn get_max_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_htlc_minimum_msat;
		*inner_val
	}
	/// The remote node sets a limit on the minimum size of HTLCs we can send to them. This allows
	/// you to limit the maximum minimum-size they can require.
	///
	/// Default value: `u64::max_value`
	pub fn set_max_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().max_htlc_minimum_msat = val;
	}
	/// The remote node sets a limit on the maximum value of pending HTLCs to them at any given
	/// time to limit their funds exposure to HTLCs. This allows you to set a minimum such value.
	///
	/// Default value: `0`
	pub fn get_min_max_htlc_value_in_flight_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_max_htlc_value_in_flight_msat;
		*inner_val
	}
	/// The remote node sets a limit on the maximum value of pending HTLCs to them at any given
	/// time to limit their funds exposure to HTLCs. This allows you to set a minimum such value.
	///
	/// Default value: `0`
	pub fn set_min_max_htlc_value_in_flight_msat(&self, val: u64) {
		self.inner.write().unwrap().min_max_htlc_value_in_flight_msat = val;
	}
	/// The remote node will require we keep a certain amount in direct payment to ourselves at all
	/// time, ensuring that we are able to be punished if we broadcast an old state. This allows to
	/// you limit the amount which we will have to keep to ourselves (and cannot use for HTLCs).
	///
	/// Default value: `u64::max_value`.
	pub fn get_max_channel_reserve_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_reserve_satoshis;
		*inner_val
	}
	/// The remote node will require we keep a certain amount in direct payment to ourselves at all
	/// time, ensuring that we are able to be punished if we broadcast an old state. This allows to
	/// you limit the amount which we will have to keep to ourselves (and cannot use for HTLCs).
	///
	/// Default value: `u64::max_value`.
	pub fn set_max_channel_reserve_satoshis(&self, val: u64) {
		self.inner.write().unwrap().max_channel_reserve_satoshis = val;
	}
	/// The remote node sets a limit on the maximum number of pending HTLCs to them at any given
	/// time. This allows you to set a minimum such value.
	///
	/// Default value: `0`
	pub fn get_min_max_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_max_accepted_htlcs;
		*inner_val
	}
	/// The remote node sets a limit on the maximum number of pending HTLCs to them at any given
	/// time. This allows you to set a minimum such value.
	///
	/// Default value: `0`
	pub fn set_min_max_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().min_max_accepted_htlcs = val;
	}
	/// Before a channel is usable the funding transaction will need to be confirmed by at least a
	/// certain number of blocks, specified by the node which is not the funder (as the funder can
	/// assume they aren't going to double-spend themselves).
	/// This config allows you to set a limit on the maximum amount of time to wait.
	///
	/// Default value: `144`, or roughly one day and only applies to outbound channels
	pub fn get_max_minimum_depth(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_minimum_depth;
		*inner_val
	}
	/// Before a channel is usable the funding transaction will need to be confirmed by at least a
	/// certain number of blocks, specified by the node which is not the funder (as the funder can
	/// assume they aren't going to double-spend themselves).
	/// This config allows you to set a limit on the maximum amount of time to wait.
	///
	/// Default value: `144`, or roughly one day and only applies to outbound channels
	pub fn set_max_minimum_depth(&self, val: u32) {
		self.inner.write().unwrap().max_minimum_depth = val;
	}
	/// Whether we implicitly trust funding transactions generated by us for our own outbound
	/// channels to not be double-spent.
	///
	/// If this is set, we assume that our own funding transactions are *never* double-spent, and
	/// thus we can trust them without any confirmations. This is generally a reasonable
	/// assumption, given we're the only ones who could ever double-spend it (assuming we have sole
	/// control of the signing keys).
	///
	/// You may wish to un-set this if you allow the user to (or do in an automated fashion)
	/// double-spend the funding transaction to RBF with an alternative channel open.
	///
	/// This only applies if our counterparty set their confirmations-required value to `0`, and we
	/// always trust our own funding transaction at `1` confirmation irrespective of this value.
	/// Thus, this effectively acts as a `min_minimum_depth`, with the only possible values being
	/// `true` (`0`) and `false` (`1`).
	///
	/// Default value: `true`
	pub fn get_trust_own_funding_0conf(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).trust_own_funding_0conf;
		*inner_val
	}
	/// Whether we implicitly trust funding transactions generated by us for our own outbound
	/// channels to not be double-spent.
	///
	/// If this is set, we assume that our own funding transactions are *never* double-spent, and
	/// thus we can trust them without any confirmations. This is generally a reasonable
	/// assumption, given we're the only ones who could ever double-spend it (assuming we have sole
	/// control of the signing keys).
	///
	/// You may wish to un-set this if you allow the user to (or do in an automated fashion)
	/// double-spend the funding transaction to RBF with an alternative channel open.
	///
	/// This only applies if our counterparty set their confirmations-required value to `0`, and we
	/// always trust our own funding transaction at `1` confirmation irrespective of this value.
	/// Thus, this effectively acts as a `min_minimum_depth`, with the only possible values being
	/// `true` (`0`) and `false` (`1`).
	///
	/// Default value: `true`
	pub fn set_trust_own_funding_0conf(&self, val: bool) {
		self.inner.write().unwrap().trust_own_funding_0conf = val;
	}
	/// Set to force an incoming channel to match our announced channel preference in
	/// [`ChannelHandshakeConfig::announce_for_forwarding`].
	///
	/// For a node which is not online reliably, this should be set to true and
	/// [`ChannelHandshakeConfig::announce_for_forwarding`] set to false, ensuring that no announced (aka public)
	/// channels will ever be opened.
	///
	/// Default value: `true`
	pub fn get_force_announced_channel_preference(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).force_announced_channel_preference;
		*inner_val
	}
	/// Set to force an incoming channel to match our announced channel preference in
	/// [`ChannelHandshakeConfig::announce_for_forwarding`].
	///
	/// For a node which is not online reliably, this should be set to true and
	/// [`ChannelHandshakeConfig::announce_for_forwarding`] set to false, ensuring that no announced (aka public)
	/// channels will ever be opened.
	///
	/// Default value: `true`
	pub fn set_force_announced_channel_preference(&self, val: bool) {
		self.inner.write().unwrap().force_announced_channel_preference = val;
	}
	/// Set to the amount of time we're willing to wait to claim money back to us.
	///
	/// Not checking this value would be a security issue, as our peer would be able to set it to
	/// max relative lock-time (a year) and we would \"lose\" money as it would be locked for a long time.
	///
	/// Default value: `2016`, which we also enforce as a maximum value so you can tweak config to
	/// reduce the loss of having useless locked funds (if your peer accepts)
	pub fn get_their_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).their_to_self_delay;
		*inner_val
	}
	/// Set to the amount of time we're willing to wait to claim money back to us.
	///
	/// Not checking this value would be a security issue, as our peer would be able to set it to
	/// max relative lock-time (a year) and we would \"lose\" money as it would be locked for a long time.
	///
	/// Default value: `2016`, which we also enforce as a maximum value so you can tweak config to
	/// reduce the loss of having useless locked funds (if your peer accepts)
	pub fn set_their_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().their_to_self_delay = val;
	}
	/// Creates a copy of this ChannelHandshakeLimits: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Options for how to set the max dust exposure allowed on a channel. See
/// [`ChannelConfig::max_dust_htlc_exposure`] for details.
#[derive(Clone, uniffi::Enum)]
pub enum MaxDustHTLCExposure {
	/// This sets a fixed limit on the total dust exposure in millisatoshis. Setting this too low
	/// may prevent the sending or receipt of low-value HTLCs on high-traffic nodes, however this
	/// limit is very important to prevent stealing of large amounts of dust HTLCs by miners
	/// through [fee griefing
	/// attacks](https://lists.linuxfoundation.org/pipermail/lightning-dev/2020-May/002714.html).
	///
	/// Note that if the feerate increases significantly, without a manual increase
	/// to this maximum the channel may be unable to send/receive HTLCs between the maximum dust
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FixedLimitMsat(u64),
	/// This sets a multiplier on the [`ConfirmationTarget::MaximumFeeEstimate`] feerate (in
	/// sats/KW) to determine the maximum allowed dust exposure. If this variant is used then the
	/// maximum dust exposure in millisatoshis is calculated as:
	/// `feerate_per_kw * value`. For example, with our default value
	/// `FeeRateMultiplier(10_000)`:
	///
	/// - For the minimum fee rate of 1 sat/vByte (250 sat/KW, although the minimum
	///   defaults to 253 sats/KW for rounding, see [`FeeEstimator`]), the max dust exposure would
	///   be 253 * 10_000 = 2,530,000 msats.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FeeRateMultiplier(u64),
}
impl MaxDustHTLCExposure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::config::MaxDustHTLCExposure) -> Self {
		match native {
			lightning::util::config::MaxDustHTLCExposure::FixedLimitMsat(orig_a, ..) => MaxDustHTLCExposure::FixedLimitMsat(*orig_a),
			lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(orig_a, ..) => MaxDustHTLCExposure::FeeRateMultiplier(*orig_a),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MaxDustHTLCExposure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::config::MaxDustHTLCExposure {
		match self {
			MaxDustHTLCExposure::FixedLimitMsat(orig_a) => lightning::util::config::MaxDustHTLCExposure::FixedLimitMsat(orig_a),
			MaxDustHTLCExposure::FeeRateMultiplier(orig_a) => lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(orig_a),
		}
	}
}

/// Serialize the MaxDustHTLCExposure into a byte array which can be read by max_dust_htlc_exposure_read
#[uniffi::export]
pub fn max_dust_htlc_exposure_write(obj: crate::lightning::util::config::MaxDustHTLCExposure) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a MaxDustHTLCExposure from a byte array, created by max_dust_htlc_exposure_write
#[uniffi::export]
pub fn max_dust_htlc_exposure_read(ser: Vec<u8>) -> Result<crate::lightning::util::config::MaxDustHTLCExposure, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::util::config::MaxDustHTLCExposure as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::util::config::MaxDustHTLCExposure::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Options which apply on a per-channel basis and may change at runtime or based on negotiation
/// with our counterparty.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ChannelConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelConfig>,
}
impl core::fmt::Debug for ChannelConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelConfig {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelConfig {
	/// Constructs a new ChannelConfig given each field
	#[uniffi::constructor]
	pub fn new(forwarding_fee_proportional_millionths_arg: u32, forwarding_fee_base_msat_arg: u32, cltv_expiry_delta_arg: u16, max_dust_htlc_exposure_arg: crate::lightning::util::config::MaxDustHTLCExposure, force_close_avoidance_max_fee_satoshis_arg: u64, accept_underpaying_htlcs_arg: bool, inbound_splice_min_depth_arg: u32, outbound_splice_min_depth_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelConfig {
			forwarding_fee_proportional_millionths: forwarding_fee_proportional_millionths_arg,
			forwarding_fee_base_msat: forwarding_fee_base_msat_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			max_dust_htlc_exposure: max_dust_htlc_exposure_arg.into_native(),
			force_close_avoidance_max_fee_satoshis: force_close_avoidance_max_fee_satoshis_arg,
			accept_underpaying_htlcs: accept_underpaying_htlcs_arg,
			inbound_splice_min_depth: inbound_splice_min_depth_arg,
			outbound_splice_min_depth: outbound_splice_min_depth_arg,
		}) }
	}
	/// Constructs a ChannelConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Serialize the ChannelConfig object into a byte array which can be read by ChannelConfig::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelConfig from a byte array, created by ChannelConfig::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::config::ChannelConfig as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Amount (in millionths of a satoshi) charged per satoshi for payments forwarded outbound
	/// over the channel.
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// Default value: `0`
	pub fn get_forwarding_fee_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forwarding_fee_proportional_millionths;
		*inner_val
	}
	/// Amount (in millionths of a satoshi) charged per satoshi for payments forwarded outbound
	/// over the channel.
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// Default value: `0`
	pub fn set_forwarding_fee_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().forwarding_fee_proportional_millionths = val;
	}
	/// Amount (in milli-satoshi) charged for payments forwarded outbound over the channel, in
	/// excess of [`forwarding_fee_proportional_millionths`].
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// The default value of a single satoshi roughly matches the market rate on many routing nodes
	/// as of July 2021. Adjusting it upwards or downwards may change whether nodes route through
	/// this node.
	///
	/// Default value: `1000`
	///
	/// [`forwarding_fee_proportional_millionths`]: ChannelConfig::forwarding_fee_proportional_millionths
	pub fn get_forwarding_fee_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forwarding_fee_base_msat;
		*inner_val
	}
	/// Amount (in milli-satoshi) charged for payments forwarded outbound over the channel, in
	/// excess of [`forwarding_fee_proportional_millionths`].
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// The default value of a single satoshi roughly matches the market rate on many routing nodes
	/// as of July 2021. Adjusting it upwards or downwards may change whether nodes route through
	/// this node.
	///
	/// Default value: `1000`
	///
	/// [`forwarding_fee_proportional_millionths`]: ChannelConfig::forwarding_fee_proportional_millionths
	pub fn set_forwarding_fee_base_msat(&self, val: u32) {
		self.inner.write().unwrap().forwarding_fee_base_msat = val;
	}
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over
	/// the channel this config applies to.
	///
	/// This is analogous to [`ChannelHandshakeConfig::our_to_self_delay`] but applies to in-flight
	/// HTLC balance when a channel appears on-chain whereas
	/// [`ChannelHandshakeConfig::our_to_self_delay`] applies to the remaining
	/// (non-HTLC-encumbered) balance.
	///
	/// Thus, for HTLC-encumbered balances to be enforced on-chain when a channel is force-closed,
	/// we (or one of our watchtowers) MUST be online to check for broadcast of the current
	/// commitment transaction at least once per this many blocks (minus some margin to allow us
	/// enough time to broadcast and confirm a transaction, possibly with time in between to RBF
	/// the spending transaction).
	///
	/// Default value: `72` (12 hours at an average of 6 blocks/hour)
	///
	/// Minimum value: [`MIN_CLTV_EXPIRY_DELTA`] (Any values less than this will be treated as
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over
	/// the channel this config applies to.
	///
	/// This is analogous to [`ChannelHandshakeConfig::our_to_self_delay`] but applies to in-flight
	/// HTLC balance when a channel appears on-chain whereas
	/// [`ChannelHandshakeConfig::our_to_self_delay`] applies to the remaining
	/// (non-HTLC-encumbered) balance.
	///
	/// Thus, for HTLC-encumbered balances to be enforced on-chain when a channel is force-closed,
	/// we (or one of our watchtowers) MUST be online to check for broadcast of the current
	/// commitment transaction at least once per this many blocks (minus some margin to allow us
	/// enough time to broadcast and confirm a transaction, possibly with time in between to RBF
	/// the spending transaction).
	///
	/// Default value: `72` (12 hours at an average of 6 blocks/hour)
	///
	/// Minimum value: [`MIN_CLTV_EXPIRY_DELTA`] (Any values less than this will be treated as
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Limit our total exposure to potential loss to on-chain fees on close, including in-flight
	/// HTLCs which are burned to fees as they are too small to claim on-chain and fees on
	/// commitment transaction(s) broadcasted by our counterparty in excess of our own fee estimate.
	///
	/// # HTLC-based Dust Exposure
	///
	/// When an HTLC present in one of our channels is below a \"dust\" threshold, the HTLC will
	/// not be claimable on-chain, instead being turned into additional miner fees if either
	/// party force-closes the channel. Because the threshold is per-HTLC, our total exposure
	/// to such payments may be substantial if there are many dust HTLCs present when the
	/// channel is force-closed.
	///
	/// The dust threshold for each HTLC is based on the `dust_limit_satoshis` for each party in a
	/// channel negotiated throughout the channel open process, along with the fees required to have
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_max_dust_htlc_exposure(&self) -> crate::lightning::util::config::MaxDustHTLCExposure {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_dust_htlc_exposure;
		crate::lightning::util::config::MaxDustHTLCExposure::from_native(inner_val)
	}
	/// Limit our total exposure to potential loss to on-chain fees on close, including in-flight
	/// HTLCs which are burned to fees as they are too small to claim on-chain and fees on
	/// commitment transaction(s) broadcasted by our counterparty in excess of our own fee estimate.
	///
	/// # HTLC-based Dust Exposure
	///
	/// When an HTLC present in one of our channels is below a \"dust\" threshold, the HTLC will
	/// not be claimable on-chain, instead being turned into additional miner fees if either
	/// party force-closes the channel. Because the threshold is per-HTLC, our total exposure
	/// to such payments may be substantial if there are many dust HTLCs present when the
	/// channel is force-closed.
	///
	/// The dust threshold for each HTLC is based on the `dust_limit_satoshis` for each party in a
	/// channel negotiated throughout the channel open process, along with the fees required to have
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_max_dust_htlc_exposure(&self, val: crate::lightning::util::config::MaxDustHTLCExposure) {
		self.inner.write().unwrap().max_dust_htlc_exposure = val.into_native();
	}
	/// The additional fee we're willing to pay to avoid waiting for the counterparty's
	/// `to_self_delay` to reclaim funds.
	///
	/// When we close a channel cooperatively with our counterparty, we negotiate a fee for the
	/// closing transaction which both sides find acceptable, ultimately paid by the channel
	/// funder/initiator.
	///
	/// When we are the funder, because we have to pay the channel closing fee, we bound the
	/// acceptable fee by our [`ChannelCloseMinimum`] and [`NonAnchorChannelFee`] fees, with the upper bound increased by
	/// this value. Because the on-chain fee we'd pay to force-close the channel is kept near our
	/// [`NonAnchorChannelFee`] feerate during normal operation, this value represents the additional fee we're
	/// willing to pay in order to avoid waiting for our counterparty's to_self_delay to reclaim our
	/// funds.
	///
	/// When we are not the funder, we require the closing transaction fee pay at least our
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_force_close_avoidance_max_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).force_close_avoidance_max_fee_satoshis;
		*inner_val
	}
	/// The additional fee we're willing to pay to avoid waiting for the counterparty's
	/// `to_self_delay` to reclaim funds.
	///
	/// When we close a channel cooperatively with our counterparty, we negotiate a fee for the
	/// closing transaction which both sides find acceptable, ultimately paid by the channel
	/// funder/initiator.
	///
	/// When we are the funder, because we have to pay the channel closing fee, we bound the
	/// acceptable fee by our [`ChannelCloseMinimum`] and [`NonAnchorChannelFee`] fees, with the upper bound increased by
	/// this value. Because the on-chain fee we'd pay to force-close the channel is kept near our
	/// [`NonAnchorChannelFee`] feerate during normal operation, this value represents the additional fee we're
	/// willing to pay in order to avoid waiting for our counterparty's to_self_delay to reclaim our
	/// funds.
	///
	/// When we are not the funder, we require the closing transaction fee pay at least our
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_force_close_avoidance_max_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().force_close_avoidance_max_fee_satoshis = val;
	}
	/// If set, allows this channel's counterparty to skim an additional fee off this node's inbound
	/// HTLCs. Useful for liquidity providers to offload on-chain channel costs to end users.
	///
	/// Usage:
	/// - The payee will set this option and set its invoice route hints to use [intercept scids]
	///   generated by this channel's counterparty.
	/// - The counterparty will get an [`HTLCIntercepted`] event upon payment forward, and call
	///   [`forward_intercepted_htlc`] with less than the amount provided in
	///   [`HTLCIntercepted::expected_outbound_amount_msat`]. The difference between the expected and
	///   actual forward amounts is their fee. See
	///   <https://github.com/BitcoinAndLightningLayerSpecs/lsp/tree/main/LSPS2#flow-lsp-trusts-client-model>
	///   for how this feature may be used in the LSP use case.
	///
	/// # Note
	/// It's important for payee wallet software to verify that [`PaymentClaimable::amount_msat`] is
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_accept_underpaying_htlcs(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).accept_underpaying_htlcs;
		*inner_val
	}
	/// If set, allows this channel's counterparty to skim an additional fee off this node's inbound
	/// HTLCs. Useful for liquidity providers to offload on-chain channel costs to end users.
	///
	/// Usage:
	/// - The payee will set this option and set its invoice route hints to use [intercept scids]
	///   generated by this channel's counterparty.
	/// - The counterparty will get an [`HTLCIntercepted`] event upon payment forward, and call
	///   [`forward_intercepted_htlc`] with less than the amount provided in
	///   [`HTLCIntercepted::expected_outbound_amount_msat`]. The difference between the expected and
	///   actual forward amounts is their fee. See
	///   <https://github.com/BitcoinAndLightningLayerSpecs/lsp/tree/main/LSPS2#flow-lsp-trusts-client-model>
	///   for how this feature may be used in the LSP use case.
	///
	/// # Note
	/// It's important for payee wallet software to verify that [`PaymentClaimable::amount_msat`] is
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_accept_underpaying_htlcs(&self, val: bool) {
		self.inner.write().unwrap().accept_underpaying_htlcs = val;
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we do not contribute any inputs or outputs to.
	///
	/// Note that setting this to zero means the splice can be considered locked in before its
	/// funding transaction confirms, so RBFing splices will not be possible.
	///
	/// Default value: `6`
	pub fn get_inbound_splice_min_depth(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_splice_min_depth;
		*inner_val
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we do not contribute any inputs or outputs to.
	///
	/// Note that setting this to zero means the splice can be considered locked in before its
	/// funding transaction confirms, so RBFing splices will not be possible.
	///
	/// Default value: `6`
	pub fn set_inbound_splice_min_depth(&self, val: u32) {
		self.inner.write().unwrap().inbound_splice_min_depth = val;
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we contribute inputs or outputs to.
	///
	/// Note that setting this to zero means the splice can be considered locked in before its
	/// funding transaction confirms, so RBFing splices will not be possible.
	///
	/// Default value: `6`
	pub fn get_outbound_splice_min_depth(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_splice_min_depth;
		*inner_val
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we contribute inputs or outputs to.
	///
	/// Note that setting this to zero means the splice can be considered locked in before its
	/// funding transaction confirms, so RBFing splices will not be possible.
	///
	/// Default value: `6`
	pub fn set_outbound_splice_min_depth(&self, val: u32) {
		self.inner.write().unwrap().outbound_splice_min_depth = val;
	}
	/// Creates a copy of this ChannelConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Applies the given [`ChannelConfigUpdate`] as a partial update to the [`ChannelConfig`].
	pub fn apply(&self, update: std::sync::Arc<crate::lightning::util::config::ChannelConfigUpdate>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.apply(&*update.inner.read().unwrap());
		ret
	}
}

/// A parallel struct to [`ChannelConfig`] to define partial updates.
#[derive(uniffi::Object)]
pub struct ChannelConfigUpdate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelConfigUpdate>,
}
#[uniffi::export]
impl ChannelConfigUpdate {
	/// Constructs a new ChannelConfigUpdate given each field
	#[uniffi::constructor]
	pub fn new(forwarding_fee_proportional_millionths_arg: Option<u32>, forwarding_fee_base_msat_arg: Option<u32>, cltv_expiry_delta_arg: Option<u16>, max_dust_htlc_exposure_msat_arg: Option<crate::lightning::util::config::MaxDustHTLCExposure>, force_close_avoidance_max_fee_satoshis_arg: Option<u64>, accept_underpaying_htlcs_arg: Option<bool>, inbound_splice_min_depth_arg: Option<u32>, outbound_splice_min_depth_arg: Option<u32>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelConfigUpdate {
			forwarding_fee_proportional_millionths: forwarding_fee_proportional_millionths_arg.map(|inner_arg| inner_arg),
			forwarding_fee_base_msat: forwarding_fee_base_msat_arg.map(|inner_arg| inner_arg),
			cltv_expiry_delta: cltv_expiry_delta_arg.map(|inner_arg| inner_arg),
			max_dust_htlc_exposure_msat: max_dust_htlc_exposure_msat_arg.map(|inner_arg| inner_arg.into_native()),
			force_close_avoidance_max_fee_satoshis: force_close_avoidance_max_fee_satoshis_arg.map(|inner_arg| inner_arg),
			accept_underpaying_htlcs: accept_underpaying_htlcs_arg.map(|inner_arg| inner_arg),
			inbound_splice_min_depth: inbound_splice_min_depth_arg.map(|inner_arg| inner_arg),
			outbound_splice_min_depth: outbound_splice_min_depth_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Constructs a ChannelConfigUpdate with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Constructs a ChannelConfigUpdate from a ChannelConfig
	#[uniffi::constructor]
	pub fn from_channel_config(value: std::sync::Arc<crate::lightning::util::config::ChannelConfig>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelConfigUpdate::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) })) }
	}
	/// Amount (in millionths of a satoshi) charged per satoshi for payments forwarded outbound over the channel. See
	/// [`ChannelConfig::forwarding_fee_proportional_millionths`].
	pub fn get_forwarding_fee_proportional_millionths(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forwarding_fee_proportional_millionths;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Amount (in millionths of a satoshi) charged per satoshi for payments forwarded outbound over the channel. See
	/// [`ChannelConfig::forwarding_fee_proportional_millionths`].
	pub fn set_forwarding_fee_proportional_millionths(&self, val: Option<u32>) {
		self.inner.write().unwrap().forwarding_fee_proportional_millionths = val.map(|inner_arg| inner_arg);
	}
	/// Amount (in milli-satoshi) charged for payments forwarded outbound over the channel. See
	/// [`ChannelConfig::forwarding_fee_base_msat`].
	pub fn get_forwarding_fee_base_msat(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forwarding_fee_base_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Amount (in milli-satoshi) charged for payments forwarded outbound over the channel. See
	/// [`ChannelConfig::forwarding_fee_base_msat`].
	pub fn set_forwarding_fee_base_msat(&self, val: Option<u32>) {
		self.inner.write().unwrap().forwarding_fee_base_msat = val.map(|inner_arg| inner_arg);
	}
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over the channel this
	/// config applies to. See [`ChannelConfig::cltv_expiry_delta`].
	pub fn get_cltv_expiry_delta(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over the channel this
	/// config applies to. See [`ChannelConfig::cltv_expiry_delta`].
	pub fn set_cltv_expiry_delta(&self, val: Option<u16>) {
		self.inner.write().unwrap().cltv_expiry_delta = val.map(|inner_arg| inner_arg);
	}
	/// The total exposure we are willing to allow to dust HTLCs. See [`ChannelConfig::max_dust_htlc_exposure`].
	pub fn get_max_dust_htlc_exposure_msat(&self) -> Option<crate::lightning::util::config::MaxDustHTLCExposure> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_dust_htlc_exposure_msat;
		inner_val.as_ref().map(|inner_val| crate::lightning::util::config::MaxDustHTLCExposure::from_native(inner_val))
	}
	/// The total exposure we are willing to allow to dust HTLCs. See [`ChannelConfig::max_dust_htlc_exposure`].
	pub fn set_max_dust_htlc_exposure_msat(&self, val: Option<crate::lightning::util::config::MaxDustHTLCExposure>) {
		self.inner.write().unwrap().max_dust_htlc_exposure_msat = val.map(|inner_arg| inner_arg.into_native());
	}
	/// The additional fee we're willing to pay to avoid waiting for the counterparty's `to_self_delay` to reclaim
	/// funds. See [`ChannelConfig::force_close_avoidance_max_fee_satoshis`].
	pub fn get_force_close_avoidance_max_fee_satoshis(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).force_close_avoidance_max_fee_satoshis;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The additional fee we're willing to pay to avoid waiting for the counterparty's `to_self_delay` to reclaim
	/// funds. See [`ChannelConfig::force_close_avoidance_max_fee_satoshis`].
	pub fn set_force_close_avoidance_max_fee_satoshis(&self, val: Option<u64>) {
		self.inner.write().unwrap().force_close_avoidance_max_fee_satoshis = val.map(|inner_arg| inner_arg);
	}
	/// If set, allows this channel's counterparty to skim an additional fee off this node's inbound HTLCs. See
	/// [`ChannelConfig::accept_underpaying_htlcs`].
	pub fn get_accept_underpaying_htlcs(&self) -> Option<bool> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).accept_underpaying_htlcs;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// If set, allows this channel's counterparty to skim an additional fee off this node's inbound HTLCs. See
	/// [`ChannelConfig::accept_underpaying_htlcs`].
	pub fn set_accept_underpaying_htlcs(&self, val: Option<bool>) {
		self.inner.write().unwrap().accept_underpaying_htlcs = val.map(|inner_arg| inner_arg);
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we do not contribute any inputs or outputs to. See
	/// [`ChannelConfig::inbound_splice_min_depth`].
	pub fn get_inbound_splice_min_depth(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_splice_min_depth;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we do not contribute any inputs or outputs to. See
	/// [`ChannelConfig::inbound_splice_min_depth`].
	pub fn set_inbound_splice_min_depth(&self, val: Option<u32>) {
		self.inner.write().unwrap().inbound_splice_min_depth = val.map(|inner_arg| inner_arg);
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we contribute inputs or outputs to. See
	/// [`ChannelConfig::outbound_splice_min_depth`].
	pub fn get_outbound_splice_min_depth(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_splice_min_depth;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum number of confirmations we will wait for before sending `splice_locked` for a
	/// splice which we contribute inputs or outputs to. See
	/// [`ChannelConfig::outbound_splice_min_depth`].
	pub fn set_outbound_splice_min_depth(&self, val: Option<u32>) {
		self.inner.write().unwrap().outbound_splice_min_depth = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ChannelConfigUpdate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Flags which can be set on [`UserConfig::htlc_interception_flags`]. Each flag selects some set
/// of HTLCs which are forwarded across this node to be intercepted instead, generating an
/// [`Event::HTLCIntercepted`] instead of automatically forwarding the HTLC and allowing it to be
/// forwarded or rejected manually.
///
/// [`Event::HTLCIntercepted`]: crate::events::Event::HTLCIntercepted
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum HTLCInterceptionFlags {
	/// If this flag is set, LDK will intercept HTLCs that are attempting to be forwarded over fake
	/// short channel ids generated via [`ChannelManager::get_intercept_scid`]. This allows you to
	/// only intercept HTLCs which are specifically marked for interception by the invoice being
	/// paid.
	///
	/// Note that because LDK is not aware of which channel the HTLC will be forwarded over at the
	/// time of interception, only basic checks to ensure the fee the HTLC intends to pay is not
	/// negative and a minimum CLTV delta between the incoming and outgoing HTLC edge are performed
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ToInterceptSCIDs,
	/// If this flag is set, any attempts to forward a payment to a private channel while the
	/// channel counterparty is offline will instead generate an [`Event::HTLCIntercepted`] which
	/// must be handled the same as any other intercepted HTLC.
	///
	/// This is useful for LSPs that may need to wake the recipient node (e.g. via a mobile push
	/// notification). Note that in this case you must ensure that you set a quick timeout to fail
	/// the HTLC if the recipient node fails to come online (e.g. within 10 seconds).
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ToOfflinePrivateChannels,
	/// If this flag is set, any attempts to forward a payment to a private channel while the
	/// channel counterparty is online will instead generate an [`Event::HTLCIntercepted`] which
	/// must be handled the same as any other intercepted HTLC.
	///
	/// This is the complement to [`Self::ToOfflinePrivateChannels`] and, together, they allow
	/// intercepting all HTLCs destined for private channels. This may be useful for LSPs that wish
	/// to take an additional fee paid by the recipient on all forwards to clients.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ToOnlinePrivateChannels,
	/// If this flag is set, any attempts to forward a payment to a publicly announced channel will
	/// instead generate an [`Event::HTLCIntercepted`] which must be handled the same as any other
	/// intercepted HTLC.
	///
	/// Before interception, the HTLC is validated against the forwarding config of the outbound
	/// channel to ensure it pays sufficient fee and meets the
	/// [`ChannelConfig::cltv_expiry_delta`].
	///
	/// [`Event::HTLCIntercepted`]: crate::events::Event::HTLCIntercepted
	ToPublicChannels,
	/// If these flags are set, any attempts to forward a payment to a channel of ours or a fake
	/// short channel id generated via [`ChannelManager::get_intercept_scid`] will instead generate
	/// an [`Event::HTLCIntercepted`] which must be handled the same as any other intercepted HTLC.
	///
	/// In the case of intercept SCIDs, only basic checks to ensure the fee the HTLC intends to pay
	/// is not negative and a minimum CLTV delta between the incoming and outgoing HTLC edge are
	/// performed before the [`Event::HTLCIntercepted`] is generated. You must validate the fee and
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ToAllKnownSCIDs,
	/// If this flag is set, any attempts to forward a payment from a private channel (to anywhere)
	/// will instead generate an [`Event::HTLCIntercepted`] which must be handled the same as any
	/// other intercepted HTLC.
	///
	/// This is useful for an LSP that may wish to apply a higher fee policy on their channels when
	/// the HTLC comes from a private channel client. Note that HTLCs which do not pay the
	/// configured fee rate or do not meet the [`ChannelConfig::cltv_expiry_delta`] will fail.
	/// Thus, this cannot be used to allow forwarding for less than the public fees.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FromPrivateChannels,
	/// If this flag is set, any attempts to forward a payment from a public channel to a private
	/// channel will instead generate an [`Event::HTLCIntercepted`] which must be handled the same
	/// as any other intercepted HTLC.
	///
	/// This is useful for an LSP that may wish to take an additional fee on any HTLCs which are
	/// forwarded to a private channel client but wishes to avoid taking that fee when forwarding
	/// an HTLC from a private channel client to another private channel client.
	///
	/// Note that HTLCs which do not pay the configured fee rate or do not meet the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FromPublicToPrivateChannels,
	/// If this flag is set, any attempts to forward a payment from a public channel to another
	/// public channel will instead generate an [`Event::HTLCIntercepted`] which must be handled
	/// the same as any other intercepted HTLC.
	///
	/// This primarily exists for completeness, and generally interception of HTLCs between public
	/// channels is *strongly* discouraged.
	///
	/// Note that HTLCs which do not pay the configured fee rate or do not meet the
	/// [`ChannelConfig::cltv_expiry_delta`] will fail and not be intercepted.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	FromPublicToPublicChannels,
	/// If this flag is set, any attempts to forward a payment to an unknown short channel id will
	/// instead generate an [`Event::HTLCIntercepted`] which must be handled the same as any other
	/// intercepted HTLC.
	///
	/// Note that because LDK is not aware of which channel the HTLC will be forwarded over at the
	/// time of interception, only basic checks to ensure the fee the HTLC intends to pay is not
	/// negative and a minimum CLTV delta between the incoming and outgoing HTLC edge are performed
	/// before the [`Event::HTLCIntercepted`] is generated. You must validate the fee and CLTV
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ToUnknownSCIDs,
	/// If these flags are set, all HTLCs being forwarded over this node will instead generate an
	/// [`Event::HTLCIntercepted`] which must be handled the same as any other intercepted HTLC.
	///
	/// In the case of intercept or unknown SCIDs, only basic checks to ensure the fee the HTLC
	/// intends to pay is not negative and a minimum CLTV delta between the incoming and outgoing
	/// HTLC edge are performed before the [`Event::HTLCIntercepted`] is generated. You must
	/// validate the fee and CLTV delta meets your requirements before forwarding the HTLC.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	AllValidHTLCs,
}
impl HTLCInterceptionFlags {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::config::HTLCInterceptionFlags) -> Self {
		match native {
			lightning::util::config::HTLCInterceptionFlags::ToInterceptSCIDs => HTLCInterceptionFlags::ToInterceptSCIDs,
			lightning::util::config::HTLCInterceptionFlags::ToOfflinePrivateChannels => HTLCInterceptionFlags::ToOfflinePrivateChannels,
			lightning::util::config::HTLCInterceptionFlags::ToOnlinePrivateChannels => HTLCInterceptionFlags::ToOnlinePrivateChannels,
			lightning::util::config::HTLCInterceptionFlags::ToPublicChannels => HTLCInterceptionFlags::ToPublicChannels,
			lightning::util::config::HTLCInterceptionFlags::ToAllKnownSCIDs => HTLCInterceptionFlags::ToAllKnownSCIDs,
			lightning::util::config::HTLCInterceptionFlags::FromPrivateChannels => HTLCInterceptionFlags::FromPrivateChannels,
			lightning::util::config::HTLCInterceptionFlags::FromPublicToPrivateChannels => HTLCInterceptionFlags::FromPublicToPrivateChannels,
			lightning::util::config::HTLCInterceptionFlags::FromPublicToPublicChannels => HTLCInterceptionFlags::FromPublicToPublicChannels,
			lightning::util::config::HTLCInterceptionFlags::ToUnknownSCIDs => HTLCInterceptionFlags::ToUnknownSCIDs,
			lightning::util::config::HTLCInterceptionFlags::AllValidHTLCs => HTLCInterceptionFlags::AllValidHTLCs,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of HTLCInterceptionFlags are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::util::config::HTLCInterceptionFlags {
		match self {
			HTLCInterceptionFlags::ToInterceptSCIDs => lightning::util::config::HTLCInterceptionFlags::ToInterceptSCIDs,
			HTLCInterceptionFlags::ToOfflinePrivateChannels => lightning::util::config::HTLCInterceptionFlags::ToOfflinePrivateChannels,
			HTLCInterceptionFlags::ToOnlinePrivateChannels => lightning::util::config::HTLCInterceptionFlags::ToOnlinePrivateChannels,
			HTLCInterceptionFlags::ToPublicChannels => lightning::util::config::HTLCInterceptionFlags::ToPublicChannels,
			HTLCInterceptionFlags::ToAllKnownSCIDs => lightning::util::config::HTLCInterceptionFlags::ToAllKnownSCIDs,
			HTLCInterceptionFlags::FromPrivateChannels => lightning::util::config::HTLCInterceptionFlags::FromPrivateChannels,
			HTLCInterceptionFlags::FromPublicToPrivateChannels => lightning::util::config::HTLCInterceptionFlags::FromPublicToPrivateChannels,
			HTLCInterceptionFlags::FromPublicToPublicChannels => lightning::util::config::HTLCInterceptionFlags::FromPublicToPublicChannels,
			HTLCInterceptionFlags::ToUnknownSCIDs => lightning::util::config::HTLCInterceptionFlags::ToUnknownSCIDs,
			HTLCInterceptionFlags::AllValidHTLCs => lightning::util::config::HTLCInterceptionFlags::AllValidHTLCs,
		}
	}
}

/// Top-level config which holds ChannelHandshakeLimits and ChannelConfig.
///
/// `Default::default()` provides sane defaults for most configurations
/// (but currently with zero relay fees!)
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct UserConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::UserConfig>,
}
impl core::fmt::Debug for UserConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl UserConfig {
	/// Constructs a new UserConfig given each field
	#[uniffi::constructor]
	pub fn new(channel_handshake_config_arg: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfig>, channel_handshake_limits_arg: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeLimits>, channel_config_arg: std::sync::Arc<crate::lightning::util::config::ChannelConfig>, accept_forwards_to_priv_channels_arg: bool, accept_inbound_channels_arg: bool, htlc_interception_flags_arg: u8, manually_handle_bolt12_invoices_arg: bool, enable_htlc_hold_arg: bool, hold_outbound_htlcs_at_next_hop_arg: bool, reject_inbound_splices_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::UserConfig {
			channel_handshake_config: { let inner_lock = channel_handshake_config_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel_handshake_limits: { let inner_lock = channel_handshake_limits_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel_config: { let inner_lock = channel_config_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			accept_forwards_to_priv_channels: accept_forwards_to_priv_channels_arg,
			accept_inbound_channels: accept_inbound_channels_arg,
			htlc_interception_flags: htlc_interception_flags_arg,
			manually_handle_bolt12_invoices: manually_handle_bolt12_invoices_arg,
			enable_htlc_hold: enable_htlc_hold_arg,
			hold_outbound_htlcs_at_next_hop: hold_outbound_htlcs_at_next_hop_arg,
			reject_inbound_splices: reject_inbound_splices_arg,
		}) }
	}
	/// Constructs a UserConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Channel handshake config that we propose to our counterparty.
	///
	/// The returned value is a copy: changing it does not change this UserConfig. To change this
	/// UserConfig, pass the changed value to `set_channel_handshake_config`.
	pub fn get_channel_handshake_config(&self) -> std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfig> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_handshake_config;
		std::sync::Arc::new(crate::lightning::util::config::ChannelHandshakeConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Channel handshake config that we propose to our counterparty.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UserConfig.
	pub fn set_channel_handshake_config(&self, val: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfig>) {
		self.inner.write().unwrap().channel_handshake_config = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Limits applied to our counterparty's proposed channel handshake config settings.
	///
	/// The returned value is a copy: changing it does not change this UserConfig. To change this
	/// UserConfig, pass the changed value to `set_channel_handshake_limits`.
	pub fn get_channel_handshake_limits(&self) -> std::sync::Arc<crate::lightning::util::config::ChannelHandshakeLimits> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_handshake_limits;
		std::sync::Arc::new(crate::lightning::util::config::ChannelHandshakeLimits { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Limits applied to our counterparty's proposed channel handshake config settings.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UserConfig.
	pub fn set_channel_handshake_limits(&self, val: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeLimits>) {
		self.inner.write().unwrap().channel_handshake_limits = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Channel config which affects behavior during channel lifetime.
	///
	/// The returned value is a copy: changing it does not change this UserConfig. To change this
	/// UserConfig, pass the changed value to `set_channel_config`.
	pub fn get_channel_config(&self) -> std::sync::Arc<crate::lightning::util::config::ChannelConfig> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_config;
		std::sync::Arc::new(crate::lightning::util::config::ChannelConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Channel config which affects behavior during channel lifetime.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UserConfig.
	pub fn set_channel_config(&self, val: std::sync::Arc<crate::lightning::util::config::ChannelConfig>) {
		self.inner.write().unwrap().channel_config = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// If this is set to `false`, we will reject any HTLCs which were to be forwarded over private
	/// channels. This prevents us from taking on HTLC-forwarding risk when we intend to run as a
	/// node which is not online reliably.
	///
	/// For nodes which are not online reliably, you should set all channels to *not* be announced
	/// (using [`ChannelHandshakeConfig::announce_for_forwarding`] and
	/// [`ChannelHandshakeLimits::force_announced_channel_preference`]) and set this to `false` to
	/// ensure you are not exposed to any forwarding risk.
	///
	/// Note that because you cannot change a channel's announced state after creation, there is no
	/// way to disable forwarding on public channels retroactively. Thus, in order to change a node
	/// from a publicly-announced forwarding node to a private non-forwarding node you must close
	/// all your channels and open new ones. For privacy, you should also change your node_id
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_accept_forwards_to_priv_channels(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).accept_forwards_to_priv_channels;
		*inner_val
	}
	/// If this is set to `false`, we will reject any HTLCs which were to be forwarded over private
	/// channels. This prevents us from taking on HTLC-forwarding risk when we intend to run as a
	/// node which is not online reliably.
	///
	/// For nodes which are not online reliably, you should set all channels to *not* be announced
	/// (using [`ChannelHandshakeConfig::announce_for_forwarding`] and
	/// [`ChannelHandshakeLimits::force_announced_channel_preference`]) and set this to `false` to
	/// ensure you are not exposed to any forwarding risk.
	///
	/// Note that because you cannot change a channel's announced state after creation, there is no
	/// way to disable forwarding on public channels retroactively. Thus, in order to change a node
	/// from a publicly-announced forwarding node to a private non-forwarding node you must close
	/// all your channels and open new ones. For privacy, you should also change your node_id
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_accept_forwards_to_priv_channels(&self, val: bool) {
		self.inner.write().unwrap().accept_forwards_to_priv_channels = val;
	}
	/// If this is set to `false`, we do not accept inbound requests to open a new channel.
	///
	/// Default value: `true`
	pub fn get_accept_inbound_channels(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).accept_inbound_channels;
		*inner_val
	}
	/// If this is set to `false`, we do not accept inbound requests to open a new channel.
	///
	/// Default value: `true`
	pub fn set_accept_inbound_channels(&self, val: bool) {
		self.inner.write().unwrap().accept_inbound_channels = val;
	}
	/// Flags consisting of OR'd values from [`HTLCInterceptionFlags`] which describe HTLCs
	/// forwarded over this node to intercept. Any HTLCs which are intercepted will generate an
	/// [`Event::HTLCIntercepted`] event which must be handled to forward or fail the HTLC.
	///
	/// Do NOT hold on to intercepted HTLCs for more than a few seconds, they must always be
	/// forwarded or failed nearly immediately to avoid performing accidental denial of service
	/// attacks against other lightning nodes and being punished appropriately by other nodes.
	///
	/// To ensure efficiency and reliable HTLC latency you should ensure you only intercept types
	/// of HTLCs which you need to manually forward or reject.
	///
	/// Default value: `0` (indicating no HTLCs will be intercepted).
	///
	/// [`Event::HTLCIntercepted`]: crate::events::Event::HTLCIntercepted
	pub fn get_htlc_interception_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_interception_flags;
		*inner_val
	}
	/// Flags consisting of OR'd values from [`HTLCInterceptionFlags`] which describe HTLCs
	/// forwarded over this node to intercept. Any HTLCs which are intercepted will generate an
	/// [`Event::HTLCIntercepted`] event which must be handled to forward or fail the HTLC.
	///
	/// Do NOT hold on to intercepted HTLCs for more than a few seconds, they must always be
	/// forwarded or failed nearly immediately to avoid performing accidental denial of service
	/// attacks against other lightning nodes and being punished appropriately by other nodes.
	///
	/// To ensure efficiency and reliable HTLC latency you should ensure you only intercept types
	/// of HTLCs which you need to manually forward or reject.
	///
	/// Default value: `0` (indicating no HTLCs will be intercepted).
	///
	/// [`Event::HTLCIntercepted`]: crate::events::Event::HTLCIntercepted
	pub fn set_htlc_interception_flags(&self, val: u8) {
		self.inner.write().unwrap().htlc_interception_flags = val;
	}
	/// If this is set to `true`, the user needs to manually pay [`Bolt12Invoice`]s when received.
	///
	/// When set to `true`, [`Event::InvoiceReceived`] will be generated for each received
	/// [`Bolt12Invoice`] instead of being automatically paid after verification. Use
	/// [`ChannelManager::send_payment_for_bolt12_invoice`] to pay the invoice or
	/// [`ChannelManager::abandon_payment`] to abandon the associated payment.
	///
	/// Default value: `false`
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`Event::InvoiceReceived`]: crate::events::Event::InvoiceReceived
	/// [`ChannelManager::send_payment_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::send_payment_for_bolt12_invoice
	/// [`ChannelManager::abandon_payment`]: crate::ln::channelmanager::ChannelManager::abandon_payment
	pub fn get_manually_handle_bolt12_invoices(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).manually_handle_bolt12_invoices;
		*inner_val
	}
	/// If this is set to `true`, the user needs to manually pay [`Bolt12Invoice`]s when received.
	///
	/// When set to `true`, [`Event::InvoiceReceived`] will be generated for each received
	/// [`Bolt12Invoice`] instead of being automatically paid after verification. Use
	/// [`ChannelManager::send_payment_for_bolt12_invoice`] to pay the invoice or
	/// [`ChannelManager::abandon_payment`] to abandon the associated payment.
	///
	/// Default value: `false`
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`Event::InvoiceReceived`]: crate::events::Event::InvoiceReceived
	/// [`ChannelManager::send_payment_for_bolt12_invoice`]: crate::ln::channelmanager::ChannelManager::send_payment_for_bolt12_invoice
	/// [`ChannelManager::abandon_payment`]: crate::ln::channelmanager::ChannelManager::abandon_payment
	pub fn set_manually_handle_bolt12_invoices(&self, val: bool) {
		self.inner.write().unwrap().manually_handle_bolt12_invoices = val;
	}
	/// LDK supports a feature for always-online nodes such that these nodes can hold onto an HTLC
	/// from an often-offline channel peer until the often-offline payment recipient sends an onion
	/// message telling the always-online node to release the HTLC. If this is set to `true`, our node
	/// will carry out this feature for channel peers that request it.
	///
	/// This should only be set to `true` for nodes which expect to be online reliably.
	///
	/// Setting this to `true` may break backwards compatibility with LDK versions < 0.2.
	///
	/// Default value: `false`
	pub fn get_enable_htlc_hold(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).enable_htlc_hold;
		*inner_val
	}
	/// LDK supports a feature for always-online nodes such that these nodes can hold onto an HTLC
	/// from an often-offline channel peer until the often-offline payment recipient sends an onion
	/// message telling the always-online node to release the HTLC. If this is set to `true`, our node
	/// will carry out this feature for channel peers that request it.
	///
	/// This should only be set to `true` for nodes which expect to be online reliably.
	///
	/// Setting this to `true` may break backwards compatibility with LDK versions < 0.2.
	///
	/// Default value: `false`
	pub fn set_enable_htlc_hold(&self, val: bool) {
		self.inner.write().unwrap().enable_htlc_hold = val;
	}
	/// If this is set to true, then if we as an often-offline payer receive a [`StaticInvoice`] to
	/// pay, we will attempt to hold the corresponding outbound HTLCs with our next-hop channel
	/// counterparty(s) that support the `htlc_hold` feature. This allows our node to go offline once
	/// the HTLCs are locked in even though the recipient may not yet be online to receive them.
	///
	/// This option is intended for usage by private nodes, and should NOT be set if we are an
	/// announced node that is expected to be online at all times.
	///
	/// Setting this to `true` may lead to HTLC failures if downgrading to LDK versions < 0.2.
	///
	/// Default value: `false`
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	pub fn get_hold_outbound_htlcs_at_next_hop(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hold_outbound_htlcs_at_next_hop;
		*inner_val
	}
	/// If this is set to true, then if we as an often-offline payer receive a [`StaticInvoice`] to
	/// pay, we will attempt to hold the corresponding outbound HTLCs with our next-hop channel
	/// counterparty(s) that support the `htlc_hold` feature. This allows our node to go offline once
	/// the HTLCs are locked in even though the recipient may not yet be online to receive them.
	///
	/// This option is intended for usage by private nodes, and should NOT be set if we are an
	/// announced node that is expected to be online at all times.
	///
	/// Setting this to `true` may lead to HTLC failures if downgrading to LDK versions < 0.2.
	///
	/// Default value: `false`
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	pub fn set_hold_outbound_htlcs_at_next_hop(&self, val: bool) {
		self.inner.write().unwrap().hold_outbound_htlcs_at_next_hop = val;
	}
	/// If this is set to `true`, then inbound channel splice requests will be rejected. This
	/// ensures backwards compatibility is not broken with LDK versions < 0.2 while a splice is
	/// pending.
	///
	/// Outbound channel splice requests (via [`ChannelManager::splice_channel`], an opt-in API) are
	/// still allowed as users should be aware of the backwards compatibility risk prior to using
	/// the functionality.
	///
	/// Default value: `true`
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	pub fn get_reject_inbound_splices(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).reject_inbound_splices;
		*inner_val
	}
	/// If this is set to `true`, then inbound channel splice requests will be rejected. This
	/// ensures backwards compatibility is not broken with LDK versions < 0.2 while a splice is
	/// pending.
	///
	/// Outbound channel splice requests (via [`ChannelManager::splice_channel`], an opt-in API) are
	/// still allowed as users should be aware of the backwards compatibility risk prior to using
	/// the functionality.
	///
	/// Default value: `true`
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	pub fn set_reject_inbound_splices(&self, val: bool) {
		self.inner.write().unwrap().reject_inbound_splices = val;
	}
	/// Creates a copy of this UserConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Applies given channel config overrides to the user config.
	pub fn apply(&self, config: std::sync::Arc<crate::lightning::util::config::ChannelConfigOverrides>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.apply(&*config.inner.read().unwrap());
		ret
	}
}

/// Config structure for overriding channel parameters.
#[derive(uniffi::Object)]
pub struct ChannelConfigOverrides {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelConfigOverrides>,
}
#[uniffi::export]
impl ChannelConfigOverrides {
	/// Constructs a new ChannelConfigOverrides given each field
	#[uniffi::constructor]
	pub fn new(handshake_overrides_arg: Option<std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfigUpdate>>, update_overrides_arg: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfigUpdate>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelConfigOverrides {
			handshake_overrides: handshake_overrides_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			update_overrides: update_overrides_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Constructs a ChannelConfigOverrides with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Overrides for channel handshake parameters.
	///
	/// The returned value is a copy: changing it does not change this ChannelConfigOverrides. To change this
	/// ChannelConfigOverrides, pass the changed value to `set_handshake_overrides`.
	pub fn get_handshake_overrides(&self) -> Option<std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfigUpdate>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).handshake_overrides;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::util::config::ChannelHandshakeConfigUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Overrides for channel handshake parameters.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelConfigOverrides.
	pub fn set_handshake_overrides(&self, val: Option<std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfigUpdate>>) {
		self.inner.write().unwrap().handshake_overrides = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Overrides for channel update parameters.
	///
	/// The returned value is a copy: changing it does not change this ChannelConfigOverrides. To change this
	/// ChannelConfigOverrides, pass the changed value to `set_update_overrides`.
	pub fn get_update_overrides(&self) -> Option<std::sync::Arc<crate::lightning::util::config::ChannelConfigUpdate>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_overrides;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::util::config::ChannelConfigUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Overrides for channel update parameters.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelConfigOverrides.
	pub fn set_update_overrides(&self, val: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfigUpdate>>) {
		self.inner.write().unwrap().update_overrides = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ChannelConfigOverrides: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Config structure for overriding channel handshake parameters.
#[derive(uniffi::Object)]
pub struct ChannelHandshakeConfigUpdate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::config::ChannelHandshakeConfigUpdate>,
}
#[uniffi::export]
impl ChannelHandshakeConfigUpdate {
	/// Constructs a new ChannelHandshakeConfigUpdate given each field
	#[uniffi::constructor]
	pub fn new(announced_channel_max_inbound_htlc_value_in_flight_percentage_arg: Option<u8>, unannounced_channel_max_inbound_htlc_value_in_flight_percentage_arg: Option<u8>, htlc_minimum_msat_arg: Option<u64>, minimum_depth_arg: Option<u32>, to_self_delay_arg: Option<u16>, max_accepted_htlcs_arg: Option<u16>, channel_reserve_proportional_millionths_arg: Option<u32>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelHandshakeConfigUpdate {
			announced_channel_max_inbound_htlc_value_in_flight_percentage: announced_channel_max_inbound_htlc_value_in_flight_percentage_arg.map(|inner_arg| inner_arg),
			unannounced_channel_max_inbound_htlc_value_in_flight_percentage: unannounced_channel_max_inbound_htlc_value_in_flight_percentage_arg.map(|inner_arg| inner_arg),
			htlc_minimum_msat: htlc_minimum_msat_arg.map(|inner_arg| inner_arg),
			minimum_depth: minimum_depth_arg.map(|inner_arg| inner_arg),
			to_self_delay: to_self_delay_arg.map(|inner_arg| inner_arg),
			max_accepted_htlcs: max_accepted_htlcs_arg.map(|inner_arg| inner_arg),
			channel_reserve_proportional_millionths: channel_reserve_proportional_millionths_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Constructs a ChannelHandshakeConfigUpdate with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Constructs a ChannelHandshakeConfigUpdate from a ChannelHandshakeConfig
	#[uniffi::constructor]
	pub fn from_channel_handshake_config(value: std::sync::Arc<crate::lightning::util::config::ChannelHandshakeConfig>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::config::ChannelHandshakeConfigUpdate::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) })) }
	}
	/// Overrides the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in announced channels. See
	/// [`ChannelHandshakeConfig::announced_channel_max_inbound_htlc_value_in_flight_percentage`].
	pub fn get_announced_channel_max_inbound_htlc_value_in_flight_percentage(&self) -> Option<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).announced_channel_max_inbound_htlc_value_in_flight_percentage;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Overrides the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in announced channels. See
	/// [`ChannelHandshakeConfig::announced_channel_max_inbound_htlc_value_in_flight_percentage`].
	pub fn set_announced_channel_max_inbound_htlc_value_in_flight_percentage(&self, val: Option<u8>) {
		self.inner.write().unwrap().announced_channel_max_inbound_htlc_value_in_flight_percentage = val.map(|inner_arg| inner_arg);
	}
	/// Overrides the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in unannounced channels. See
	/// [`ChannelHandshakeConfig::unannounced_channel_max_inbound_htlc_value_in_flight_percentage`].
	pub fn get_unannounced_channel_max_inbound_htlc_value_in_flight_percentage(&self) -> Option<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).unannounced_channel_max_inbound_htlc_value_in_flight_percentage;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Overrides the maximum percentage of the total channel value that can be allocated to inbound
	/// HTLCs in unannounced channels. See
	/// [`ChannelHandshakeConfig::unannounced_channel_max_inbound_htlc_value_in_flight_percentage`].
	pub fn set_unannounced_channel_max_inbound_htlc_value_in_flight_percentage(&self, val: Option<u8>) {
		self.inner.write().unwrap().unannounced_channel_max_inbound_htlc_value_in_flight_percentage = val.map(|inner_arg| inner_arg);
	}
	/// Overrides the smallest value HTLC we will accept to process. See [`ChannelHandshakeConfig::our_htlc_minimum_msat`].
	pub fn get_htlc_minimum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Overrides the smallest value HTLC we will accept to process. See [`ChannelHandshakeConfig::our_htlc_minimum_msat`].
	pub fn set_htlc_minimum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().htlc_minimum_msat = val.map(|inner_arg| inner_arg);
	}
	/// Overrides confirmations we will wait for before considering the channel locked in. See
	/// [`ChannelHandshakeConfig::minimum_depth`].
	pub fn get_minimum_depth(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).minimum_depth;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Overrides confirmations we will wait for before considering the channel locked in. See
	/// [`ChannelHandshakeConfig::minimum_depth`].
	pub fn set_minimum_depth(&self, val: Option<u32>) {
		self.inner.write().unwrap().minimum_depth = val.map(|inner_arg| inner_arg);
	}
	/// Overrides the number of blocks we require our counterparty to wait to claim their money. See
	/// [`ChannelHandshakeConfig::our_to_self_delay`].
	pub fn get_to_self_delay(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).to_self_delay;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Overrides the number of blocks we require our counterparty to wait to claim their money. See
	/// [`ChannelHandshakeConfig::our_to_self_delay`].
	pub fn set_to_self_delay(&self, val: Option<u16>) {
		self.inner.write().unwrap().to_self_delay = val.map(|inner_arg| inner_arg);
	}
	/// The maximum number of HTLCs in-flight from our counterparty towards us at the same time. See
	/// [`ChannelHandshakeConfig::our_max_accepted_htlcs`].
	pub fn get_max_accepted_htlcs(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_accepted_htlcs;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The maximum number of HTLCs in-flight from our counterparty towards us at the same time. See
	/// [`ChannelHandshakeConfig::our_max_accepted_htlcs`].
	pub fn set_max_accepted_htlcs(&self, val: Option<u16>) {
		self.inner.write().unwrap().max_accepted_htlcs = val.map(|inner_arg| inner_arg);
	}
	/// The Proportion of the channel value to configure as counterparty's channel reserve. See
	/// [`ChannelHandshakeConfig::their_channel_reserve_proportional_millionths`].
	pub fn get_channel_reserve_proportional_millionths(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_reserve_proportional_millionths;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The Proportion of the channel value to configure as counterparty's channel reserve. See
	/// [`ChannelHandshakeConfig::their_channel_reserve_proportional_millionths`].
	pub fn set_channel_reserve_proportional_millionths(&self, val: Option<u32>) {
		self.inner.write().unwrap().channel_reserve_proportional_millionths = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ChannelHandshakeConfigUpdate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
