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
pub struct AnchorChannelReserveContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::anchor_channel_reserves::AnchorChannelReserveContext,
}
#[uniffi::export]
impl AnchorChannelReserveContext {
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
		let inner_val = &self.inner.expected_accepted_htlcs;
		*inner_val
	}
	/// Whether the wallet handling anchor channel reserves creates Taproot P2TR outputs for any new
	/// outputs, or Segwit P2WPKH outputs otherwise.
	pub fn get_taproot_wallet(&self) -> bool {
		let inner_val = &self.inner.taproot_wallet;
		*inner_val
	}
}

/// Calculates the number of anchor channels that can be supported by the reserve provided
/// by `utxos`.
#[uniffi::export]
pub fn get_supportable_anchor_channels(context: std::sync::Arc<crate::lightning::util::anchor_channel_reserves::AnchorChannelReserveContext>, utxos: Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>>) -> u64 {
	let mut ret = lightning::util::anchor_channel_reserves::get_supportable_anchor_channels(&context.inner, &utxos.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect::<Vec<_>>()[..]);
	ret
}
