// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for implementing the bLIP-52 / LSPS2 standard.

/// Determines if the given parameters are valid given the secret used to generate the promise.
#[uniffi::export]
pub fn is_valid_opening_fee_params(fee_params: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>, promise_secret: crate::custom_types::Bytes32, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> bool {
	let mut ret = lightning_liquidity::lsps2::utils::is_valid_opening_fee_params(&*fee_params.inner.read().unwrap(), &(promise_secret.0), &counterparty_node_id);
	ret
}

/// Determines if the given parameters are expired, or still valid.
#[uniffi::export]
pub fn is_expired_opening_fee_params(fee_params: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>) -> bool {
	let mut ret = lightning_liquidity::lsps2::utils::is_expired_opening_fee_params(&*fee_params.inner.read().unwrap());
	ret
}

/// Computes the opening fee given a payment size and the fee parameters.
///
/// Returns [`Option::None`] when the computation overflows.
///
/// See the [`specification`](https://github.com/lightning/blips/blob/master/blip-0052.md#computing-the-opening_fee) for more details.
#[uniffi::export]
pub fn compute_opening_fee(payment_size_msat: u64, opening_fee_min_fee_msat: u64, opening_fee_proportional: u64) -> Option<u64> {
	let mut ret = lightning_liquidity::lsps2::utils::compute_opening_fee(payment_size_msat, opening_fee_min_fee_msat, opening_fee_proportional);
	ret.map(|inner_ret| inner_ret)
}
