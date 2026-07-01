// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Provides data structures and functions for creating and managing Offers messages,
//! facilitating communication, and handling BOLT12 messages and payments.

/// Instructions for how to respond to an `InvoiceRequest`.
#[derive(uniffi::Object)]
pub struct InvreqResponseInstructions {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::flow::InvreqResponseInstructions,
}

/// Parameters for the reply path to a [`HeldHtlcAvailable`] onion message.
#[derive(uniffi::Object)]
pub struct HeldHtlcReplyPath {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::flow::HeldHtlcReplyPath,
}
