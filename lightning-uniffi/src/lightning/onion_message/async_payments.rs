// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message handling for async payments.

/// A handler for an [`OnionMessage`] containing an async payments message as its payload.
///
/// The [`AsyncPaymentsContext`]s provided to each method was authenticated by the
/// [`OnionMessenger`] as coming from a blinded path that we created.
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
///
/// (This is the interface implementations of AsyncPaymentsMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyAsyncPaymentsMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an
/// [`AnyAsyncPaymentsMessageHandler`]). An implementation must not, in turn, keep alive anything
/// which holds the implementation - directly or through other objects: neither would ever be freed,
/// nor would anything either of them holds. An implementation which needs such an object holds a
/// weak reference (of its language) to the very object the application keeps, or releases its
/// reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of these
/// bindings.
#[uniffi::export(with_foreign)]
pub trait AsyncPaymentsMessageHandler: Send + Sync {
	/// Handle an [`OfferPathsRequest`] message. If we are a static invoice server and the message was
	/// sent over paths that we previously provided to an async recipient, an [`OfferPaths`] message
	/// should be returned.
	fn handle_offer_paths_request(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOfferPathsResponseInstruction>;
	/// Handle an [`OfferPaths`] message. If this is in response to an [`OfferPathsRequest`] that
	/// we previously sent as an async recipient, we should build an [`Offer`] containing the
	/// included [`OfferPaths::paths`] and a corresponding [`StaticInvoice`], and reply with
	/// [`ServeStaticInvoice`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleServeStaticInvoiceResponseInstruction>;
	/// Handle a [`ServeStaticInvoice`] message. If this is in response to an [`OfferPaths`] message
	/// we previously sent as a static invoice server, a [`StaticInvoicePersisted`] message should be
	/// sent once the message is handled.
	fn handle_serve_static_invoice(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>);
	/// Handle a [`StaticInvoicePersisted`] message. If this is in response to a
	/// [`ServeStaticInvoice`] message we previously sent as an async recipient, then the offer we
	/// generated on receipt of a previous [`OfferPaths`] message is now ready to be used for async
	/// payments.
	fn handle_static_invoice_persisted(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext);
	/// Handle a [`HeldHtlcAvailable`] message. A [`ReleaseHeldHtlc`] should be returned to release
	/// the held funds.
	fn handle_held_htlc_available(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleReleaseHeldHtlcResponseInstruction>;
	/// Handle a [`ReleaseHeldHtlc`] message. If authentication of the message succeeds, an HTLC
	/// should be released to the corresponding payee.
	fn handle_release_held_htlc(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext);
	/// Release any [`AsyncPaymentsMessage`]s that need to be sent.
	///
	/// Typically, this is used for messages initiating an async payment flow rather than in response
	/// to another message.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `async_payments_message_handler_release_pending_messages_default` with itself and its arguments.)
	fn release_pending_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions>;
}

/// A holder for a (possibly foreign-language) implementation of AsyncPaymentsMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct AsyncPaymentsMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn AsyncPaymentsMessageHandler>,
}
impl lightning::onion_message::async_payments::AsyncPaymentsMessageHandler for AsyncPaymentsMessageHandlerAdapter {
	fn handle_offer_paths_request(&self, message: lightning::onion_message::async_payments::OfferPathsRequest, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::OfferPaths, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.inner.handle_offer_paths_request(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPathsRequest { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn handle_offer_paths(&self, message: lightning::onion_message::async_payments::OfferPaths, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ServeStaticInvoice, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.inner.handle_offer_paths(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn handle_serve_static_invoice(&self, message: lightning::onion_message::async_payments::ServeStaticInvoice, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) {
		let mut ret = self.inner.handle_serve_static_invoice(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret
	}
	fn handle_static_invoice_persisted(&self, message: lightning::onion_message::async_payments::StaticInvoicePersisted, context: lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = self.inner.handle_static_invoice_persisted(std::sync::Arc::new(crate::lightning::onion_message::async_payments::StaticInvoicePersisted { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context));
		ret
	}
	fn handle_held_htlc_available(&self, message: lightning::onion_message::async_payments::HeldHtlcAvailable, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ReleaseHeldHtlc, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.inner.handle_held_htlc_available(std::sync::Arc::new(crate::lightning::onion_message::async_payments::HeldHtlcAvailable { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn handle_release_held_htlc(&self, message: lightning::onion_message::async_payments::ReleaseHeldHtlc, context: lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = self.inner.handle_release_held_htlc(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(message) }), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&context));
		ret
	}
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::async_payments::AsyncPaymentsMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		let mut ret = self.inner.release_pending_messages();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a.into_native(), tuple_conv_val.b.into_native()) }).collect()
	}
}

/// The implementation of AsyncPaymentsMessageHandler an [`AnyAsyncPaymentsMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`AsyncPaymentsMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a AsyncPaymentsMessageHandler is instantiated with (through the [`AnyAsyncPaymentsMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum AsyncPaymentsMessageHandlerImpl {
	/// A [`crate::lightning::ln::channelmanager::ChannelManager`]
	ChannelManager(std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>),
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A (possibly foreign-language) implementation of [`AsyncPaymentsMessageHandler`]
	Foreign(AsyncPaymentsMessageHandlerAdapter),
}
impl lightning::onion_message::async_payments::AsyncPaymentsMessageHandler for AsyncPaymentsMessageHandlerImpl {
	#[inline]
	fn handle_offer_paths_request(&self, message: lightning::onion_message::async_payments::OfferPathsRequest, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::OfferPaths, lightning::onion_message::messenger::ResponseInstruction)> {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(&*this_impl.inner, message, context, responder),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(&*this_impl.inner.read().unwrap(), message, context, responder),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(this_impl, message, context, responder),
		}
	}
	#[inline]
	fn handle_offer_paths(&self, message: lightning::onion_message::async_payments::OfferPaths, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ServeStaticInvoice, lightning::onion_message::messenger::ResponseInstruction)> {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(&*this_impl.inner, message, context, responder),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(&*this_impl.inner.read().unwrap(), message, context, responder),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(this_impl, message, context, responder),
		}
	}
	#[inline]
	fn handle_serve_static_invoice(&self, message: lightning::onion_message::async_payments::ServeStaticInvoice, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(&*this_impl.inner, message, context, responder),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(&*this_impl.inner.read().unwrap(), message, context, responder),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(this_impl, message, context, responder),
		}
	}
	#[inline]
	fn handle_static_invoice_persisted(&self, message: lightning::onion_message::async_payments::StaticInvoicePersisted, context: lightning::blinded_path::message::AsyncPaymentsContext) {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(&*this_impl.inner, message, context),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(&*this_impl.inner.read().unwrap(), message, context),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(this_impl, message, context),
		}
	}
	#[inline]
	fn handle_held_htlc_available(&self, message: lightning::onion_message::async_payments::HeldHtlcAvailable, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ReleaseHeldHtlc, lightning::onion_message::messenger::ResponseInstruction)> {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(&*this_impl.inner, message, context, responder),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(&*this_impl.inner.read().unwrap(), message, context, responder),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(this_impl, message, context, responder),
		}
	}
	#[inline]
	fn handle_release_held_htlc(&self, message: lightning::onion_message::async_payments::ReleaseHeldHtlc, context: lightning::blinded_path::message::AsyncPaymentsContext) {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(&*this_impl.inner, message, context),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(&*this_impl.inner.read().unwrap(), message, context),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(this_impl, message, context),
		}
	}
	#[inline]
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::async_payments::AsyncPaymentsMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		match self {
			AsyncPaymentsMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(&*this_impl.inner),
			AsyncPaymentsMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(&*this_impl.inner.read().unwrap()),
			AsyncPaymentsMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(this_impl),
		}
	}
}

/// Some implementation of AsyncPaymentsMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChannelManager`], [`IgnoringMessageHandler`]) return this from
/// their `as_async_payments_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`AsyncPaymentsMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyAsyncPaymentsMessageHandler` keeps the implementation it holds alive, and so does
/// whatever it is passed to, for as long as that holds it: the application may release the
/// `AnyAsyncPaymentsMessageHandler` itself right after passing it on. An implementation must not
/// store an `AnyAsyncPaymentsMessageHandler` of itself, nor anything else which holds it - directly
/// or through other objects: neither would ever be freed. Make the `AnyAsyncPaymentsMessageHandler`
/// where it is passed instead. An implementation which needs an object it was given to holds a weak
/// reference (of its language) to the very object the application keeps, or releases its reference
/// at shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyAsyncPaymentsMessageHandler {
	/// The implementation held
	pub(crate) inner: AsyncPaymentsMessageHandlerImpl,
}
impl core::ops::Deref for AnyAsyncPaymentsMessageHandler {
	type Target = AsyncPaymentsMessageHandlerImpl;
	fn deref(&self) -> &AsyncPaymentsMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyAsyncPaymentsMessageHandler {
	/// Wraps an implementation of the [`AsyncPaymentsMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyAsyncPaymentsMessageHandler` keeps `implementation` alive, and so does whatever
	/// it is passed to, for as long as that holds it. Do not store it in `implementation` itself, which
	/// would then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn AsyncPaymentsMessageHandler>) -> Self {
		Self { inner: AsyncPaymentsMessageHandlerImpl::Foreign(AsyncPaymentsMessageHandlerAdapter { inner: implementation }) }
	}
	/// Handle an [`OfferPathsRequest`] message. If we are a static invoice server and the message was
	/// sent over paths that we previously provided to an async recipient, an [`OfferPaths`] message
	/// should be returned.
	pub fn handle_offer_paths_request(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOfferPathsResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOfferPathsResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	/// Handle an [`OfferPaths`] message. If this is in response to an [`OfferPathsRequest`] that
	/// we previously sent as an async recipient, we should build an [`Offer`] containing the
	/// included [`OfferPaths::paths`] and a corresponding [`StaticInvoice`], and reply with
	/// [`ServeStaticInvoice`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleServeStaticInvoiceResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleServeStaticInvoiceResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	/// Handle a [`ServeStaticInvoice`] message. If this is in response to an [`OfferPaths`] message
	/// we previously sent as a static invoice server, a [`StaticInvoicePersisted`] message should be
	/// sent once the message is handled.
	pub fn handle_serve_static_invoice(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret
	}
	/// Handle a [`StaticInvoicePersisted`] message. If this is in response to a
	/// [`ServeStaticInvoice`] message we previously sent as an async recipient, then the offer we
	/// generated on receipt of a previous [`OfferPaths`] message is now ready to be used for async
	/// payments.
	pub fn handle_static_invoice_persisted(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	/// Handle a [`HeldHtlcAvailable`] message. A [`ReleaseHeldHtlc`] should be returned to release
	/// the held funds.
	pub fn handle_held_htlc_available(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleReleaseHeldHtlcResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleReleaseHeldHtlcResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	/// Handle a [`ReleaseHeldHtlc`] message. If authentication of the message succeeds, an HTLC
	/// should be released to the corresponding payee.
	pub fn handle_release_held_htlc(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	/// Release any [`AsyncPaymentsMessage`]s that need to be sent.
	///
	/// Typically, this is used for messages initiating an async payment flow rather than in response
	/// to another message.
	pub fn release_pending_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(&self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

/// rust-lightning's default implementation of `AsyncPaymentsMessageHandler::release_pending_messages`, for implementations of AsyncPaymentsMessageHandler which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `release_pending_messages` is not called).
///
/// Release any [`AsyncPaymentsMessage`]s that need to be sent.
///
/// Typically, this is used for messages initiating an async payment flow rather than in response
/// to another message.
#[uniffi::export]
pub fn async_payments_message_handler_release_pending_messages_default(this: std::sync::Arc<dyn AsyncPaymentsMessageHandler>) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `release_pending_messages` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(AsyncPaymentsMessageHandlerAdapter);
	impl lightning::onion_message::async_payments::AsyncPaymentsMessageHandler for DefaultOnly {
		fn handle_offer_paths_request(&self, message: lightning::onion_message::async_payments::OfferPathsRequest, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::OfferPaths, lightning::onion_message::messenger::ResponseInstruction)> {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_offer_paths_request(&self.0, message, context, responder)
		}
		fn handle_offer_paths(&self, message: lightning::onion_message::async_payments::OfferPaths, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ServeStaticInvoice, lightning::onion_message::messenger::ResponseInstruction)> {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_offer_paths(&self.0, message, context, responder)
		}
		fn handle_serve_static_invoice(&self, message: lightning::onion_message::async_payments::ServeStaticInvoice, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_serve_static_invoice(&self.0, message, context, responder)
		}
		fn handle_static_invoice_persisted(&self, message: lightning::onion_message::async_payments::StaticInvoicePersisted, context: lightning::blinded_path::message::AsyncPaymentsContext) {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_static_invoice_persisted(&self.0, message, context)
		}
		fn handle_held_htlc_available(&self, message: lightning::onion_message::async_payments::HeldHtlcAvailable, context: lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::async_payments::ReleaseHeldHtlc, lightning::onion_message::messenger::ResponseInstruction)> {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_held_htlc_available(&self.0, message, context, responder)
		}
		fn handle_release_held_htlc(&self, message: lightning::onion_message::async_payments::ReleaseHeldHtlc, context: lightning::blinded_path::message::AsyncPaymentsContext) {
			<AsyncPaymentsMessageHandlerAdapter as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::handle_release_held_htlc(&self.0, message, context)
		}
	}
	let mut default_only = DefaultOnly(AsyncPaymentsMessageHandlerAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>::release_pending_messages(&default_only);
	ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
}

/// Possible async payment messages sent and received via an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, uniffi::Enum)]
pub enum AsyncPaymentsMessage {
	/// A request from an async recipient for [`BlindedMessagePath`]s, sent to a static invoice
	/// server.
	///
	/// (Natively the `OfferPathsRequest` variant: exported as `OfferPathsRequestVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	OfferPathsRequestVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>),
	/// [`BlindedMessagePath`]s to be included in an async recipient's [`Offer::paths`], sent by a
	/// static invoice server in response to an [`OfferPathsRequest`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// (Natively the `OfferPaths` variant: exported as `OfferPathsVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	OfferPathsVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>),
	/// A request from an async recipient to a static invoice server that a [`StaticInvoice`] be
	/// provided in response to [`InvoiceRequest`]s from payers.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	///
	/// (Natively the `ServeStaticInvoice` variant: exported as `ServeStaticInvoiceVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	ServeStaticInvoiceVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>),
	/// Confirmation from a static invoice server that a [`StaticInvoice`] was persisted and the
	/// corresponding [`Offer`] is ready to be used to receive async payments. Sent to an async
	/// recipient in response to a [`ServeStaticInvoice`] message.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	///
	/// (Natively the `StaticInvoicePersisted` variant: exported as `StaticInvoicePersistedVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	StaticInvoicePersistedVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>),
	/// An HTLC is being held upstream for the often-offline recipient, to be released via
	/// [`ReleaseHeldHtlc`].
	///
	/// (Natively the `HeldHtlcAvailable` variant: exported as `HeldHtlcAvailableVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	HeldHtlcAvailableVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>),
	/// Releases the HTLC corresponding to an inbound [`HeldHtlcAvailable`] message.
	///
	/// (Natively the `ReleaseHeldHtlc` variant: exported as `ReleaseHeldHtlcVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	ReleaseHeldHtlcVariant(std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>),
}
impl AsyncPaymentsMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::async_payments::AsyncPaymentsMessage) -> Self {
		match native {
			lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPathsRequest(orig_a, ..) => AsyncPaymentsMessage::OfferPathsRequestVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPathsRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPaths(orig_a, ..) => AsyncPaymentsMessage::OfferPathsVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::ServeStaticInvoice(orig_a, ..) => AsyncPaymentsMessage::ServeStaticInvoiceVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::StaticInvoicePersisted(orig_a, ..) => AsyncPaymentsMessage::StaticInvoicePersistedVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::StaticInvoicePersisted { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::HeldHtlcAvailable(orig_a, ..) => AsyncPaymentsMessage::HeldHtlcAvailableVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::HeldHtlcAvailable { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::async_payments::AsyncPaymentsMessage::ReleaseHeldHtlc(orig_a, ..) => AsyncPaymentsMessage::ReleaseHeldHtlcVariant(std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of AsyncPaymentsMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::async_payments::AsyncPaymentsMessage {
		match self {
			AsyncPaymentsMessage::OfferPathsRequestVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPathsRequest({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			AsyncPaymentsMessage::OfferPathsVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::OfferPaths({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			AsyncPaymentsMessage::ServeStaticInvoiceVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::ServeStaticInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			AsyncPaymentsMessage::StaticInvoicePersistedVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::StaticInvoicePersisted({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			AsyncPaymentsMessage::HeldHtlcAvailableVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::HeldHtlcAvailable({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			AsyncPaymentsMessage::ReleaseHeldHtlcVariant(orig_a) => lightning::onion_message::async_payments::AsyncPaymentsMessage::ReleaseHeldHtlc({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the AsyncPaymentsMessage into a byte array which can be read by async_payments_message_read
#[uniffi::export]
pub fn async_payments_message_write(obj: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Returns whether `tlv_type` corresponds to a TLV record for async payment messages.
#[uniffi::export]
pub fn async_payments_message_is_known_type(tlv_type: u64) -> bool {
	let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessage::is_known_type(tlv_type);
	ret
}

/// Read a AsyncPaymentsMessage from a byte array, created by async_payments_message_write, given the additional arguments its
/// deserialization requires.
#[uniffi::export]
pub fn async_payments_message_read(ser: Vec<u8>, arg_a: u64) -> Result<crate::lightning::onion_message::async_payments::AsyncPaymentsMessage, crate::lightning::ln::msgs::DecodeError> {
	let args = arg_a;
	let res: Result<lightning::onion_message::async_payments::AsyncPaymentsMessage, _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);
	match res {
		Ok(res) => Ok(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The given AsyncPaymentsMessage as an implementation of OnionMessageContents (its native implementation of the trait): an
/// [`AnyOnionMessageContents`] holding the value, usable wherever one is expected.
#[uniffi::export]
pub fn async_payments_message_as_onion_message_contents(this: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
	std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::AsyncPaymentsMessage(std::sync::Arc::new(this.into_native())) })
}

/// A request from an async recipient for [`BlindedMessagePath`]s from a static invoice server.
/// These paths will be used in the async recipient's [`Offer::paths`], so payers can request
/// [`StaticInvoice`]s from the static invoice server.
///
/// [`Offer::paths`]: crate::offers::offer::Offer::paths
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct OfferPathsRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::OfferPathsRequest>,
}
impl core::fmt::Debug for OfferPathsRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl OfferPathsRequest {
	/// Constructs a new OfferPathsRequest given each field
	#[uniffi::constructor]
	pub fn new(invoice_slot_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::OfferPathsRequest {
			invoice_slot: invoice_slot_arg,
		}) }
	}
	/// Serialize the OfferPathsRequest object into a byte array which can be read by OfferPathsRequest::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OfferPathsRequest from a byte array, created by OfferPathsRequest::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::OfferPathsRequest as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The \"slot\" in the static invoice server's database that this invoice should go into. This
	/// allows us as the recipient to replace a specific invoice that is stored by the server, which
	/// is useful for limiting the number of invoices stored by the server while also keeping all the
	/// invoices persisted with the server fresh.
	pub fn get_invoice_slot(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).invoice_slot;
		*inner_val
	}
	/// The \"slot\" in the static invoice server's database that this invoice should go into. This
	/// allows us as the recipient to replace a specific invoice that is stored by the server, which
	/// is useful for limiting the number of invoices stored by the server while also keeping all the
	/// invoices persisted with the server fresh.
	pub fn set_invoice_slot(&self, val: u16) {
		self.inner.write().unwrap().invoice_slot = val;
	}
	/// Creates a copy of this OfferPathsRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// [`BlindedMessagePath`]s to be included in an async recipient's [`Offer::paths`], sent by a
/// static invoice server in response to an [`OfferPathsRequest`].
///
/// [`Offer::paths`]: crate::offers::offer::Offer::paths
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct OfferPaths {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::OfferPaths>,
}
impl core::fmt::Debug for OfferPaths {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl OfferPaths {
	/// Constructs a new OfferPaths given each field
	#[uniffi::constructor]
	pub fn new(paths_arg: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, paths_absolute_expiry_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::OfferPaths {
			paths: paths_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			paths_absolute_expiry: paths_absolute_expiry_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the OfferPaths object into a byte array which can be read by OfferPaths::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OfferPaths from a byte array, created by OfferPaths::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::OfferPaths as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The paths that should be included in the async recipient's [`Offer::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// The returned value is a copy: changing it does not change this OfferPaths. To change this
	/// OfferPaths, pass the changed value to `set_paths`.
	pub fn get_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).paths;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The paths that should be included in the async recipient's [`Offer::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OfferPaths.
	pub fn set_paths(&self, val: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>) {
		self.inner.write().unwrap().paths = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The time as seconds since the Unix epoch at which the [`Self::paths`] expire.
	pub fn get_paths_absolute_expiry(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).paths_absolute_expiry;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The time as seconds since the Unix epoch at which the [`Self::paths`] expire.
	pub fn set_paths_absolute_expiry(&self, val: Option<u64>) {
		self.inner.write().unwrap().paths_absolute_expiry = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this OfferPaths: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

#[uniffi::export]
impl OfferPaths {
	/// This OfferPaths as an implementation of OnionMessageContents (its native implementation of the trait): an
	/// [`AnyOnionMessageContents`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_onion_message_contents(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
		std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::OfferPaths(self) })
	}
}

/// A request from an async recipient to a static invoice server that a [`StaticInvoice`] be
/// provided in response to [`InvoiceRequest`]s from payers.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ServeStaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::ServeStaticInvoice>,
}
impl core::fmt::Debug for ServeStaticInvoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ServeStaticInvoice {
	/// Constructs a new ServeStaticInvoice given each field
	#[uniffi::constructor]
	pub fn new(invoice_arg: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, forward_invoice_request_path_arg: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::ServeStaticInvoice {
			invoice: { let inner_lock = invoice_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			forward_invoice_request_path: { let inner_lock = forward_invoice_request_path_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the ServeStaticInvoice object into a byte array which can be read by ServeStaticInvoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ServeStaticInvoice from a byte array, created by ServeStaticInvoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::ServeStaticInvoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The invoice that should be served by the static invoice server. Once this invoice has been
	/// persisted, the [`Responder`] accompanying this message should be used to send
	/// [`StaticInvoicePersisted`] to the recipient to confirm that the offer corresponding to the
	/// invoice is ready to receive async payments.
	///
	/// The returned value is a copy: changing it does not change this ServeStaticInvoice. To change this
	/// ServeStaticInvoice, pass the changed value to `set_invoice`.
	pub fn get_invoice(&self) -> std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).invoice;
		std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The invoice that should be served by the static invoice server. Once this invoice has been
	/// persisted, the [`Responder`] accompanying this message should be used to send
	/// [`StaticInvoicePersisted`] to the recipient to confirm that the offer corresponding to the
	/// invoice is ready to receive async payments.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ServeStaticInvoice.
	pub fn set_invoice(&self, val: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>) {
		self.inner.write().unwrap().invoice = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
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
	///
	/// The returned value is a copy: changing it does not change this ServeStaticInvoice. To change this
	/// ServeStaticInvoice, pass the changed value to `set_forward_invoice_request_path`.
	pub fn get_forward_invoice_request_path(&self) -> std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forward_invoice_request_path;
		std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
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
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ServeStaticInvoice.
	pub fn set_forward_invoice_request_path(&self, val: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) {
		self.inner.write().unwrap().forward_invoice_request_path = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this ServeStaticInvoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

#[uniffi::export]
impl ServeStaticInvoice {
	/// This ServeStaticInvoice as an implementation of OnionMessageContents (its native implementation of the trait): an
	/// [`AnyOnionMessageContents`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_onion_message_contents(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
		std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::ServeStaticInvoice(self) })
	}
}

/// Confirmation from a static invoice server  that a [`StaticInvoice`] was persisted and the
/// corresponding [`Offer`] is ready to be used to receive async payments. Sent to an async
/// recipient in response to a [`ServeStaticInvoice`] message.
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct StaticInvoicePersisted {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::StaticInvoicePersisted>,
}
impl core::fmt::Debug for StaticInvoicePersisted {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl StaticInvoicePersisted {
	/// Constructs a new StaticInvoicePersisted given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::StaticInvoicePersisted {
		}) }
	}
	/// Serialize the StaticInvoicePersisted object into a byte array which can be read by StaticInvoicePersisted::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a StaticInvoicePersisted from a byte array, created by StaticInvoicePersisted::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::StaticInvoicePersisted as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this StaticInvoicePersisted: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An HTLC destined for the recipient of this message is being held upstream. The reply path
/// accompanying this onion message should be used to send a [`ReleaseHeldHtlc`] response, which
/// will cause the upstream HTLC to be released.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct HeldHtlcAvailable {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::HeldHtlcAvailable>,
}
impl core::fmt::Debug for HeldHtlcAvailable {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl HeldHtlcAvailable {
	/// Constructs a new HeldHtlcAvailable given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::HeldHtlcAvailable {
		}) }
	}
	/// Serialize the HeldHtlcAvailable object into a byte array which can be read by HeldHtlcAvailable::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HeldHtlcAvailable from a byte array, created by HeldHtlcAvailable::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::HeldHtlcAvailable as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this HeldHtlcAvailable: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Releases the HTLC corresponding to an inbound [`HeldHtlcAvailable`] message.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ReleaseHeldHtlc {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::async_payments::ReleaseHeldHtlc>,
}
impl core::fmt::Debug for ReleaseHeldHtlc {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ReleaseHeldHtlc {
	/// Constructs a new ReleaseHeldHtlc given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::ReleaseHeldHtlc {
		}) }
	}
	/// Serialize the ReleaseHeldHtlc object into a byte array which can be read by ReleaseHeldHtlc::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ReleaseHeldHtlc from a byte array, created by ReleaseHeldHtlc::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::async_payments::ReleaseHeldHtlc as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this ReleaseHeldHtlc: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

#[uniffi::export]
impl ReleaseHeldHtlc {
	/// This ReleaseHeldHtlc as an implementation of OnionMessageContents (its native implementation of the trait): an
	/// [`AnyOnionMessageContents`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_onion_message_contents(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
		std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::ReleaseHeldHtlc(self) })
	}
}
