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
#[derive(Clone, uniffi::Enum)]
pub enum InvreqResponseInstructions {
	/// We are the recipient of this payment, and a [`Bolt12Invoice`] should be sent in response to
	/// the invoice request since it is now verified.
	SendInvoice(std::sync::Arc<crate::lightning::offers::invoice_request::VerifiedInvoiceRequest>),
	/// We are a static invoice server and should respond to this invoice request by retrieving the
	/// [`StaticInvoice`] corresponding to the `recipient_id` and `invoice_slot` and calling
	/// [`OffersMessageFlow::enqueue_static_invoice`].
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	SendStaticInvoice {
		/// An identifier for the async recipient for whom we are serving [`StaticInvoice`]s.
		///
		/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
		recipient_id: Vec<u8>,
		/// The slot number for the specific invoice being requested by the payer.
		invoice_slot: u16,
		/// The invoice request that should be forwarded to the async recipient in case the
		/// recipient is online to respond. Should be forwarded by calling
		/// [`OffersMessageFlow::enqueue_invoice_request_to_forward`].
		invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>,
	},
}
impl InvreqResponseInstructions {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::flow::InvreqResponseInstructions) -> Self {
		match native {
			lightning::offers::flow::InvreqResponseInstructions::SendInvoice(orig_a, ..) => InvreqResponseInstructions::SendInvoice(std::sync::Arc::new(crate::lightning::offers::invoice_request::VerifiedInvoiceRequest { inner: Clone::clone(orig_a) })),
			lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, .. } => InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				invoice_request: std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: Clone::clone(invoice_request) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InvreqResponseInstructions are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::flow::InvreqResponseInstructions {
		match self {
			InvreqResponseInstructions::SendInvoice(orig_a) => lightning::offers::flow::InvreqResponseInstructions::SendInvoice(Clone::clone(&orig_a.inner)),
			InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, } => lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				invoice_request: Clone::clone(&invoice_request.inner),
			},
		}
	}
}

/// Parameters for the reply path to a [`HeldHtlcAvailable`] onion message.
#[derive(Clone, uniffi::Enum)]
pub enum HeldHtlcReplyPath {
	/// The reply path to the [`HeldHtlcAvailable`] message should terminate at our node.
	ToUs {
		/// The id of the payment.
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// The peers to use when creating this reply path.
		peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>,
	},
	/// The reply path to the [`HeldHtlcAvailable`] message should terminate at our next-hop channel
	/// counterparty, as they are holding our HTLC until they receive the corresponding
	/// [`ReleaseHeldHtlc`] message.
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	ToCounterparty {
		/// The blinded path provided to us by our counterparty.
		path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>,
	},
}
impl HeldHtlcReplyPath {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::flow::HeldHtlcReplyPath) -> Self {
		match native {
			lightning::offers::flow::HeldHtlcReplyPath::ToUs { payment_id, peers, .. } => HeldHtlcReplyPath::ToUs {
				payment_id: Clone::clone(payment_id),
				peers: peers.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::MessageForwardNode { inner: Clone::clone(inner_val) })).collect(),
			},
			lightning::offers::flow::HeldHtlcReplyPath::ToCounterparty { path, .. } => HeldHtlcReplyPath::ToCounterparty {
				path: std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: Clone::clone(path) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of HeldHtlcReplyPath are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::flow::HeldHtlcReplyPath {
		match self {
			HeldHtlcReplyPath::ToUs { payment_id, peers, } => lightning::offers::flow::HeldHtlcReplyPath::ToUs {
				payment_id: payment_id,
				peers: peers.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect(),
			},
			HeldHtlcReplyPath::ToCounterparty { path, } => lightning::offers::flow::HeldHtlcReplyPath::ToCounterparty {
				path: Clone::clone(&path.inner),
			},
		}
	}
}
