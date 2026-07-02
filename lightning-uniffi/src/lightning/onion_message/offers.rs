// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message handling for BOLT 12 Offers.

/// Possible BOLT 12 Offers messages sent and received via an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, uniffi::Enum)]
pub enum OffersMessage {
	/// A request for a [`Bolt12Invoice`] for a particular [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	InvoiceRequest(std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>),
	/// A [`Bolt12Invoice`] sent in response to an [`InvoiceRequest`] or a [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Invoice(std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>),
	/// A [`StaticInvoice`] sent in response to an [`InvoiceRequest`].
	StaticInvoice(std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>),
	/// An error from handling an [`OffersMessage`].
	InvoiceError(std::sync::Arc<crate::lightning::offers::invoice_error::InvoiceError>),
}
impl OffersMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::offers::OffersMessage) -> Self {
		match native {
			lightning::onion_message::offers::OffersMessage::InvoiceRequest(orig_a, ..) => OffersMessage::InvoiceRequest(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::offers::OffersMessage::Invoice(orig_a, ..) => OffersMessage::Invoice(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::offers::OffersMessage::StaticInvoice(orig_a, ..) => OffersMessage::StaticInvoice(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::offers::OffersMessage::InvoiceError(orig_a, ..) => OffersMessage::InvoiceError(std::sync::Arc::new(crate::lightning::offers::invoice_error::InvoiceError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of OffersMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::offers::OffersMessage {
		match self {
			OffersMessage::InvoiceRequest(orig_a) => lightning::onion_message::offers::OffersMessage::InvoiceRequest({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			OffersMessage::Invoice(orig_a) => lightning::onion_message::offers::OffersMessage::Invoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			OffersMessage::StaticInvoice(orig_a) => lightning::onion_message::offers::OffersMessage::StaticInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			OffersMessage::InvoiceError(orig_a) => lightning::onion_message::offers::OffersMessage::InvoiceError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}
