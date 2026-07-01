// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message handling for async payments.

/// Possible async payment messages sent and received via an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, uniffi::Enum)]
pub enum AsyncPaymentsMessage {
	/// A request from an async recipient for [`BlindedMessagePath`]s, sent to a static invoice
	/// server.
	OfferPathsRequest(std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>),
	/// [`BlindedMessagePath`]s to be included in an async recipient's [`Offer::paths`], sent by a
	/// static invoice server in response to an [`OfferPathsRequest`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	OfferPaths(std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>),
	/// A request from an async recipient to a static invoice server that a [`StaticInvoice`] be
	/// provided in response to [`InvoiceRequest`]s from payers.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	ServeStaticInvoice(std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>),
	/// Confirmation from a static invoice server that a [`StaticInvoice`] was persisted and the
	/// corresponding [`Offer`] is ready to be used to receive async payments. Sent to an async
	/// recipient in response to a [`ServeStaticInvoice`] message.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	StaticInvoicePersisted(std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>),
	/// An HTLC is being held upstream for the often-offline recipient, to be released via
	/// [`ReleaseHeldHtlc`].
	HeldHtlcAvailable(std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>),
	/// Releases the HTLC corresponding to an inbound [`HeldHtlcAvailable`] message.
	ReleaseHeldHtlc(std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>),
}
impl AsyncPaymentsMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::async_payments::AsyncPaymentsMessage) -> Self {
		match native {
			lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPathsRequest(orig_a, ..) => AsyncPaymentsMessage::OfferPathsRequest(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPathsRequest { inner: Clone::clone(orig_a) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPaths(orig_a, ..) => AsyncPaymentsMessage::OfferPaths(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: Clone::clone(orig_a) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::ServeStaticInvoice(orig_a, ..) => AsyncPaymentsMessage::ServeStaticInvoice(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: Clone::clone(orig_a) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::StaticInvoicePersisted(orig_a, ..) => AsyncPaymentsMessage::StaticInvoicePersisted(std::sync::Arc::new(crate::lightning::onion_message::async_payments::StaticInvoicePersisted { inner: Clone::clone(orig_a) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::HeldHtlcAvailable(orig_a, ..) => AsyncPaymentsMessage::HeldHtlcAvailable(std::sync::Arc::new(crate::lightning::onion_message::async_payments::HeldHtlcAvailable { inner: Clone::clone(orig_a) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::ReleaseHeldHtlc(orig_a, ..) => AsyncPaymentsMessage::ReleaseHeldHtlc(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of AsyncPaymentsMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::async_payments::AsyncPaymentsMessage {
		match self {
			AsyncPaymentsMessage::OfferPathsRequest(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPathsRequest(Clone::clone(&orig_a.inner)),
			AsyncPaymentsMessage::OfferPaths(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPaths(Clone::clone(&orig_a.inner)),
			AsyncPaymentsMessage::ServeStaticInvoice(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::ServeStaticInvoice(Clone::clone(&orig_a.inner)),
			AsyncPaymentsMessage::StaticInvoicePersisted(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::StaticInvoicePersisted(Clone::clone(&orig_a.inner)),
			AsyncPaymentsMessage::HeldHtlcAvailable(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::HeldHtlcAvailable(Clone::clone(&orig_a.inner)),
			AsyncPaymentsMessage::ReleaseHeldHtlc(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::ReleaseHeldHtlc(Clone::clone(&orig_a.inner)),
		}
	}
}

/// A request from an async recipient for [`BlindedMessagePath`]s from a static invoice server.
/// These paths will be used in the async recipient's [`Offer::paths`], so payers can request
/// [`StaticInvoice`]s from the static invoice server.
///
/// [`Offer::paths`]: crate::offers::offer::Offer::paths
#[derive(uniffi::Object)]
pub struct OfferPathsRequest {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::OfferPathsRequest,
}
#[uniffi::export]
impl OfferPathsRequest {
	/// Constructs a new OfferPathsRequest given each field
	#[uniffi::constructor]
	pub fn new(invoice_slot_arg: u16) -> Self {
		Self { inner: lightning::onion_message::async_payments::OfferPathsRequest {
			invoice_slot: invoice_slot_arg,
		} }
	}
	/// Serialize the OfferPathsRequest object into a byte array which can be read by OfferPathsRequest::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a OfferPathsRequest from a byte array, created by OfferPathsRequest::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::OfferPathsRequest as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OfferPathsRequest { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The \"slot\" in the static invoice server's database that this invoice should go into. This
	/// allows us as the recipient to replace a specific invoice that is stored by the server, which
	/// is useful for limiting the number of invoices stored by the server while also keeping all the
	/// invoices persisted with the server fresh.
	pub fn get_invoice_slot(&self) -> u16 {
		let inner_val = &self.inner.invoice_slot;
		*inner_val
	}
}

/// [`BlindedMessagePath`]s to be included in an async recipient's [`Offer::paths`], sent by a
/// static invoice server in response to an [`OfferPathsRequest`].
///
/// [`Offer::paths`]: crate::offers::offer::Offer::paths
#[derive(uniffi::Object)]
pub struct OfferPaths {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::OfferPaths,
}
#[uniffi::export]
impl OfferPaths {
	/// Constructs a new OfferPaths given each field
	#[uniffi::constructor]
	pub fn new(paths_arg: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, paths_absolute_expiry_arg: Option<u64>) -> Self {
		Self { inner: lightning::onion_message::async_payments::OfferPaths {
			paths: paths_arg.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect(),
			paths_absolute_expiry: paths_absolute_expiry_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// Serialize the OfferPaths object into a byte array which can be read by OfferPaths::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a OfferPaths from a byte array, created by OfferPaths::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::OfferPaths as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OfferPaths { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The paths that should be included in the async recipient's [`Offer::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	pub fn get_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let inner_val = &self.inner.paths;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: Clone::clone(inner_val) })).collect()
	}
	/// The time as seconds since the Unix epoch at which the [`Self::paths`] expire.
	pub fn get_paths_absolute_expiry(&self) -> Option<u64> {
		let inner_val = &self.inner.paths_absolute_expiry;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
}

/// A request from an async recipient to a static invoice server that a [`StaticInvoice`] be
/// provided in response to [`InvoiceRequest`]s from payers.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
#[derive(uniffi::Object)]
pub struct ServeStaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::ServeStaticInvoice,
}
#[uniffi::export]
impl ServeStaticInvoice {
	/// Constructs a new ServeStaticInvoice given each field
	#[uniffi::constructor]
	pub fn new(invoice_arg: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, forward_invoice_request_path_arg: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) -> Self {
		Self { inner: lightning::onion_message::async_payments::ServeStaticInvoice {
			invoice: Clone::clone(&invoice_arg.inner),
			forward_invoice_request_path: Clone::clone(&forward_invoice_request_path_arg.inner),
		} }
	}
	/// Serialize the ServeStaticInvoice object into a byte array which can be read by ServeStaticInvoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ServeStaticInvoice from a byte array, created by ServeStaticInvoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::ServeStaticInvoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ServeStaticInvoice { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The invoice that should be served by the static invoice server. Once this invoice has been
	/// persisted, the [`Responder`] accompanying this message should be used to send
	/// [`StaticInvoicePersisted`] to the recipient to confirm that the offer corresponding to the
	/// invoice is ready to receive async payments.
	pub fn get_invoice(&self) -> std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice> {
		let inner_val = &self.inner.invoice;
		std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: Clone::clone(inner_val) })
	}
	/// If a static invoice server receives an [`InvoiceRequest`] for a [`StaticInvoice`], they should
	/// also forward the [`InvoiceRequest`] to the async recipient so they can respond with a fresh
	/// [`Bolt12Invoice`] if the recipient is online at the time. Use this path to forward the
	/// [`InvoiceRequest`] to the async recipient.
	///
	/// This path's [`BlindedMessagePath::introduction_node`] MUST be set to the static invoice server
	/// node or one of its peers. This is because, for DoS protection, invoice requests forwarded over
	/// this path are treated by the server node like any other onion message forward and the server
	/// will not directly connect to the introduction node if they are not already peers.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn get_forward_invoice_request_path(&self) -> std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath> {
		let inner_val = &self.inner.forward_invoice_request_path;
		std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: Clone::clone(inner_val) })
	}
}

/// Confirmation from a static invoice server  that a [`StaticInvoice`] was persisted and the
/// corresponding [`Offer`] is ready to be used to receive async payments. Sent to an async
/// recipient in response to a [`ServeStaticInvoice`] message.
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
pub struct StaticInvoicePersisted {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::StaticInvoicePersisted,
}
#[uniffi::export]
impl StaticInvoicePersisted {
	/// Serialize the StaticInvoicePersisted object into a byte array which can be read by StaticInvoicePersisted::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a StaticInvoicePersisted from a byte array, created by StaticInvoicePersisted::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::StaticInvoicePersisted as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(StaticInvoicePersisted { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// An HTLC destined for the recipient of this message is being held upstream. The reply path
/// accompanying this onion message should be used to send a [`ReleaseHeldHtlc`] response, which
/// will cause the upstream HTLC to be released.
#[derive(uniffi::Object)]
pub struct HeldHtlcAvailable {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::HeldHtlcAvailable,
}
#[uniffi::export]
impl HeldHtlcAvailable {
	/// Serialize the HeldHtlcAvailable object into a byte array which can be read by HeldHtlcAvailable::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HeldHtlcAvailable from a byte array, created by HeldHtlcAvailable::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::HeldHtlcAvailable as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HeldHtlcAvailable { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Releases the HTLC corresponding to an inbound [`HeldHtlcAvailable`] message.
#[derive(uniffi::Object)]
pub struct ReleaseHeldHtlc {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::async_payments::ReleaseHeldHtlc,
}
#[uniffi::export]
impl ReleaseHeldHtlc {
	/// Serialize the ReleaseHeldHtlc object into a byte array which can be read by ReleaseHeldHtlc::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ReleaseHeldHtlc from a byte array, created by ReleaseHeldHtlc::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::async_payments::ReleaseHeldHtlc as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ReleaseHeldHtlc { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
