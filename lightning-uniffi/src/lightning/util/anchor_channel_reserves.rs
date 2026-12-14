// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Defines anchor channel reserve requirements.
//!
//! The Lightning protocol advances the state of the channel based on commitment and HTLC
//! transactions, which allow each participant to unilaterally close the channel with the correct
//! state and resolve pending HTLCs on-chain. Originally, these transactions are signed by both
//! counterparties over the entire transaction and therefore contain a fixed fee, which can be
//! updated with the `update_fee` message by the funder. However, these fees can lead to
//! disagreements and can diverge from the prevailing fee rate if a party is disconnected.
//!
//! To address these issues, fees are provided exogenously for anchor output channels.
//! Anchor outputs are negotiated on channel opening to add outputs to each commitment transaction.
//! These outputs can be spent in a child transaction with additional fees to incentivize the
//! mining of the parent transaction, this technique is called Child Pays For Parent (CPFP).
//! Similarly, HTLC transactions will be signed with `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY` so
//! additional inputs and outputs can be added to pay for fees.
//!
//! UTXO reserves will therefore be required to supply commitment transactions and HTLC
//! transactions with fees to be confirmed in a timely manner. If HTLCs are not resolved
//! appropriately, it can lead to loss of funds of the in-flight HLTCs as mentioned above. Only
//! partially satisfying UTXO requirements incurs the risk of not being able to resolve a subset of
//! HTLCs.

/// Parameters defining the context around the anchor channel reserve requirement calculation.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct AnchorChannelReserveContext {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::anchor_channel_reserves::AnchorChannelReserveContext>,
}
impl core::fmt::Debug for AnchorChannelReserveContext {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AnchorChannelReserveContext {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl AnchorChannelReserveContext {
	/// Constructs a new AnchorChannelReserveContext given each field
	#[uniffi::constructor]
	pub fn new(upper_bound_fee_rate_arg: bitcoin::FeeRate, expected_accepted_htlcs_arg: u16, taproot_wallet_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::anchor_channel_reserves::AnchorChannelReserveContext {
			upper_bound_fee_rate: upper_bound_fee_rate_arg,
			expected_accepted_htlcs: expected_accepted_htlcs_arg,
			taproot_wallet: taproot_wallet_arg,
		}) }
	}
	/// Constructs a AnchorChannelReserveContext with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// An upper bound fee rate estimate used to calculate the anchor channel reserve that is
	/// sufficient to provide fees for all required transactions.
	pub fn get_upper_bound_fee_rate(&self) -> bitcoin::FeeRate {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).upper_bound_fee_rate;
		Clone::clone(inner_val)
	}
	/// An upper bound fee rate estimate used to calculate the anchor channel reserve that is
	/// sufficient to provide fees for all required transactions.
	pub fn set_upper_bound_fee_rate(&self, val: bitcoin::FeeRate) {
		self.inner.write().unwrap().upper_bound_fee_rate = val;
	}
	/// The expected number of accepted in-flight HTLCs per channel.
	///
	/// Note that malicious counterparties can saturate the number of accepted in-flight HTLCs up to
	/// the maximum prior to forcing a unilateral closure. This estimate can include that case as a
	/// weighted average, assuming some percentage of channels are controlled by malicious peers and
	/// have the maximum number of accepted in-flight HTLCs.
	///
	/// See [ChannelHandshakeConfig::our_max_accepted_htlcs] to configure the maximum number of
	/// accepted in-flight HTLCs.
	///
	/// [ChannelHandshakeConfig::our_max_accepted_htlcs]: crate::util::config::ChannelHandshakeConfig::our_max_accepted_htlcs
	pub fn get_expected_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expected_accepted_htlcs;
		*inner_val
	}
	/// The expected number of accepted in-flight HTLCs per channel.
	///
	/// Note that malicious counterparties can saturate the number of accepted in-flight HTLCs up to
	/// the maximum prior to forcing a unilateral closure. This estimate can include that case as a
	/// weighted average, assuming some percentage of channels are controlled by malicious peers and
	/// have the maximum number of accepted in-flight HTLCs.
	///
	/// See [ChannelHandshakeConfig::our_max_accepted_htlcs] to configure the maximum number of
	/// accepted in-flight HTLCs.
	///
	/// [ChannelHandshakeConfig::our_max_accepted_htlcs]: crate::util::config::ChannelHandshakeConfig::our_max_accepted_htlcs
	pub fn set_expected_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().expected_accepted_htlcs = val;
	}
	/// Whether the wallet handling anchor channel reserves creates Taproot P2TR outputs for any new
	/// outputs, or Segwit P2WPKH outputs otherwise.
	pub fn get_taproot_wallet(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).taproot_wallet;
		*inner_val
	}
	/// Whether the wallet handling anchor channel reserves creates Taproot P2TR outputs for any new
	/// outputs, or Segwit P2WPKH outputs otherwise.
	pub fn set_taproot_wallet(&self, val: bool) {
		self.inner.write().unwrap().taproot_wallet = val;
	}
	/// Creates a copy of this AnchorChannelReserveContext: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Returns the amount that needs to be maintained as a reserve per anchor channel.
///
/// This reserve currently needs to be allocated as a disjoint set of at least 1 UTXO per channel,
/// as claims are not yet aggregated across channels.
///
/// To only require 1 UTXO per channel, it is assumed that, on average, transactions are able to
/// get confirmed within 1 block with [ConfirmationTarget::UrgentOnChainSweep], or that only a
/// portion of channels will go through unilateral closure at the same time, allowing UTXOs to be
/// shared. Otherwise, multiple UTXOs would be needed per channel:
/// - HTLC time-out transactions with different expiries cannot be aggregated. This could result in
/// many individual transactions that need to be confirmed starting from different, but potentially
/// sequential block heights.
/// - If each transaction takes N blocks to confirm, at least N UTXOs per channel are needed to
/// provide the necessary concurrency.
///
/// The returned amount includes the fee to spend a single UTXO of the type indicated by
/// [AnchorChannelReserveContext::taproot_wallet]. Larger sets of UTXOs with more complex witnesses
/// will need to include the corresponding fee required to spend them.
///
/// [ConfirmationTarget::UrgentOnChainSweep]: crate::chain::chaininterface::ConfirmationTarget::UrgentOnChainSweep
#[uniffi::export]
pub fn get_reserve_per_channel(context: std::sync::Arc<crate::lightning::util::anchor_channel_reserves::AnchorChannelReserveContext>) -> crate::custom_types::SatAmount {
	let mut ret = lightning::util::anchor_channel_reserves::get_reserve_per_channel(&*context.inner.read().unwrap());
	ret
}

/// Calculates the number of anchor channels that can be supported by the reserve provided
/// by `utxos`.
#[uniffi::export]
pub fn get_supportable_anchor_channels(context: std::sync::Arc<crate::lightning::util::anchor_channel_reserves::AnchorChannelReserveContext>, utxos: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Utxo>>) -> u64 {
	let mut ret = lightning::util::anchor_channel_reserves::get_supportable_anchor_channels(&*context.inner.read().unwrap(), &utxos.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()[..]);
	ret
}

/// Verifies whether the anchor channel reserve provided by `utxos` is sufficient to support
/// an additional anchor channel.
///
/// This should be verified:
/// - Before opening a new outbound anchor channel with [ChannelManager::create_channel].
/// - Before accepting a new inbound anchor channel while handling [Event::OpenChannelRequest].
///
/// [ChannelManager::create_channel]: crate::ln::channelmanager::ChannelManager::create_channel
/// [Event::OpenChannelRequest]: crate::events::Event::OpenChannelRequest
#[uniffi::export]
pub fn can_support_additional_anchor_channel(context: std::sync::Arc<crate::lightning::util::anchor_channel_reserves::AnchorChannelReserveContext>, utxos: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Utxo>>, a_channel_manager: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, chain_monitor: std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>) -> bool {
	let mut ret = lightning::util::anchor_channel_reserves::can_support_additional_anchor_channel(&*context.inner.read().unwrap(), &utxos.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()[..], std::sync::Arc::clone(&a_channel_manager.inner), std::sync::Arc::clone(&chain_monitor.inner));
	ret
}
