// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities to decode payment onions and do contextless validation of incoming payments.
//!
//! Primarily features [`peel_payment_onion`], which allows the decoding of an onion statelessly
//! and can be used to predict whether we'd accept a payment.

/// Invalid inbound onion payment.
#[derive(uniffi::Object)]
pub struct InboundHTLCErr {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::onion_payment::InboundHTLCErr,
}
#[uniffi::export]
impl InboundHTLCErr {
	/// BOLT 4 error code.
	pub fn get_reason(&self) -> std::sync::Arc<crate::lightning::ln::onion_utils::LocalHTLCFailureReason> {
		let inner_val = &self.inner.reason;
		std::sync::Arc::new(crate::lightning::ln::onion_utils::LocalHTLCFailureReason { inner: Clone::clone(inner_val) })
	}
	/// Data attached to this error.
	pub fn get_err_data(&self) -> Vec<u8> {
		let inner_val = &self.inner.err_data;
		inner_val.clone()
	}
}
