// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message handling for BOLT 12 Offers.

/// A handler for an [`OnionMessage`] containing a BOLT 12 Offers message as its payload.
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
///
/// (This is the interface implementations of OffersMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyOffersMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyOffersMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait OffersMessageHandler: Send + Sync {
	/// Handles the given message by either responding with an [`Bolt12Invoice`], sending a payment,
	/// or replying with an error.
	///
	/// If the provided [`OffersContext`] is `Some`, then the message was sent to a blinded path that we
	/// created and was authenticated as such by the [`OnionMessenger`]. There is one exception to
	/// this: [`OffersContext::InvoiceRequest`].
	///
	/// In order to support offers created prior to LDK 0.2, [`OffersContext::InvoiceRequest`]s are
	/// not authenticated by the [`OnionMessenger`]. It is the responsibility of message handling code
	/// to authenticate the provided [`OffersContext`] in this case.
	///
	/// The returned [`OffersMessage`], if any, is enqueued to be sent by [`OnionMessenger`].
	///
	/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
	fn handle_message(&self, message: crate::lightning::onion_message::offers::OffersMessage, context: Option<crate::lightning::blinded_path::message::OffersContext>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOffersMessageResponseInstruction>;
	/// Releases any [`OffersMessage`]s that need to be sent.
	///
	/// Typically, this is used for messages initiating a payment flow rather than in response to
	/// another message. The latter should use the return value of [`Self::handle_message`].
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `offers_message_handler_release_pending_messages_default` with itself and its arguments.)
	fn release_pending_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions>;
}

/// A holder for a (possibly foreign-language) implementation of OffersMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct OffersMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OffersMessageHandler>,
}
impl lightning::onion_message::offers::OffersMessageHandler for OffersMessageHandlerAdapter {
	fn handle_message(&self, message: lightning::onion_message::offers::OffersMessage, context: Option<lightning::blinded_path::message::OffersContext>, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::offers::OffersMessage, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.inner.handle_message(crate::lightning::onion_message::offers::OffersMessage::from_native(&message), context.map(|inner_ret| crate::lightning::blinded_path::message::OffersContext::from_native(&inner_ret)), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a.into_native(), { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::offers::OffersMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		let mut ret = self.inner.release_pending_messages();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a.into_native(), tuple_conv_val.b.into_native()) }).collect()
	}
}

/// The implementation of OffersMessageHandler an [`AnyOffersMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`OffersMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a OffersMessageHandler is instantiated with (through the [`AnyOffersMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum OffersMessageHandlerImpl {
	/// A [`crate::lightning::ln::channelmanager::ChannelManager`]
	ChannelManager(std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>),
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A (possibly foreign-language) implementation of [`OffersMessageHandler`]
	Foreign(OffersMessageHandlerAdapter),
}
impl lightning::onion_message::offers::OffersMessageHandler for OffersMessageHandlerImpl {
	#[inline]
	fn handle_message(&self, message: lightning::onion_message::offers::OffersMessage, context: Option<lightning::blinded_path::message::OffersContext>, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::offers::OffersMessage, lightning::onion_message::messenger::ResponseInstruction)> {
		match self {
			OffersMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::offers::OffersMessageHandler::handle_message(&*this_impl.inner, message, context, responder),
			OffersMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::offers::OffersMessageHandler::handle_message(&*this_impl.inner.read().unwrap(), message, context, responder),
			OffersMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::offers::OffersMessageHandler::handle_message(this_impl, message, context, responder),
		}
	}
	#[inline]
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::offers::OffersMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		match self {
			OffersMessageHandlerImpl::ChannelManager(this_impl) => lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(&*this_impl.inner),
			OffersMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(&*this_impl.inner.read().unwrap()),
			OffersMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(this_impl),
		}
	}
}

/// Some implementation of OffersMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChannelManager`], [`IgnoringMessageHandler`]) return this from
/// their `as_offers_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`OffersMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyOffersMessageHandler` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnyOffersMessageHandler` itself right after passing it on. An implementation must not store an
/// `AnyOffersMessageHandler` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnyOffersMessageHandler` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyOffersMessageHandler {
	/// The implementation held
	pub(crate) inner: OffersMessageHandlerImpl,
}
impl core::ops::Deref for AnyOffersMessageHandler {
	type Target = OffersMessageHandlerImpl;
	fn deref(&self) -> &OffersMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyOffersMessageHandler {
	/// Wraps an implementation of the [`OffersMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyOffersMessageHandler` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn OffersMessageHandler>) -> Self {
		Self { inner: OffersMessageHandlerImpl::Foreign(OffersMessageHandlerAdapter { inner: implementation }) }
	}
	/// Handles the given message by either responding with an [`Bolt12Invoice`], sending a payment,
	/// or replying with an error.
	///
	/// If the provided [`OffersContext`] is `Some`, then the message was sent to a blinded path that we
	/// created and was authenticated as such by the [`OnionMessenger`]. There is one exception to
	/// this: [`OffersContext::InvoiceRequest`].
	///
	/// In order to support offers created prior to LDK 0.2, [`OffersContext::InvoiceRequest`]s are
	/// not authenticated by the [`OnionMessenger`]. It is the responsibility of message handling code
	/// to authenticate the provided [`OffersContext`] in this case.
	///
	/// The returned [`OffersMessage`], if any, is enqueued to be sent by [`OnionMessenger`].
	///
	/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
	pub fn handle_message(&self, message: crate::lightning::onion_message::offers::OffersMessage, context: Option<crate::lightning::blinded_path::message::OffersContext>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOffersMessageResponseInstruction> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::handle_message(&self.inner, message.into_native(), context.map(|inner_arg| inner_arg.into_native()), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageResponseInstruction { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	/// Releases any [`OffersMessage`]s that need to be sent.
	///
	/// Typically, this is used for messages initiating a payment flow rather than in response to
	/// another message. The latter should use the return value of [`Self::handle_message`].
	pub fn release_pending_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(&self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

/// rust-lightning's default implementation of `OffersMessageHandler::release_pending_messages`, for implementations of OffersMessageHandler which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `release_pending_messages` is not called).
///
/// Releases any [`OffersMessage`]s that need to be sent.
///
/// Typically, this is used for messages initiating a payment flow rather than in response to
/// another message. The latter should use the return value of [`Self::handle_message`].
#[uniffi::export]
pub fn offers_message_handler_release_pending_messages_default(this: std::sync::Arc<dyn OffersMessageHandler>) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `release_pending_messages` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(OffersMessageHandlerAdapter);
	impl lightning::onion_message::offers::OffersMessageHandler for DefaultOnly {
		fn handle_message(&self, message: lightning::onion_message::offers::OffersMessage, context: Option<lightning::blinded_path::message::OffersContext>, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::offers::OffersMessage, lightning::onion_message::messenger::ResponseInstruction)> {
			<OffersMessageHandlerAdapter as lightning::onion_message::offers::OffersMessageHandler>::handle_message(&self.0, message, context, responder)
		}
	}
	let mut default_only = DefaultOnly(OffersMessageHandlerAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::onion_message::offers::OffersMessageHandler>::release_pending_messages(&default_only);
	ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
}

/// Possible BOLT 12 Offers messages sent and received via an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(Clone, uniffi::Enum)]
pub enum OffersMessage {
	/// A request for a [`Bolt12Invoice`] for a particular [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	///
	/// (Natively the `InvoiceRequest` variant: exported as `InvoiceRequestVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	InvoiceRequestVariant(std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>),
	/// A [`Bolt12Invoice`] sent in response to an [`InvoiceRequest`] or a [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Invoice(std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>),
	/// A [`StaticInvoice`] sent in response to an [`InvoiceRequest`].
	///
	/// (Natively the `StaticInvoice` variant: exported as `StaticInvoiceVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	StaticInvoiceVariant(std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>),
	/// An error from handling an [`OffersMessage`].
	///
	/// (Natively the `InvoiceError` variant: exported as `InvoiceErrorVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	InvoiceErrorVariant(std::sync::Arc<crate::lightning::offers::invoice_error::InvoiceError>),
}
impl OffersMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::offers::OffersMessage) -> Self {
		match native {
			lightning::onion_message::offers::OffersMessage::InvoiceRequest(orig_a, ..) => OffersMessage::InvoiceRequestVariant(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(orig_a))) })),
			lightning::onion_message::offers::OffersMessage::Invoice(orig_a, ..) => OffersMessage::Invoice(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::offers::OffersMessage::StaticInvoice(orig_a, ..) => OffersMessage::StaticInvoiceVariant(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::offers::OffersMessage::InvoiceError(orig_a, ..) => OffersMessage::InvoiceErrorVariant(std::sync::Arc::new(crate::lightning::offers::invoice_error::InvoiceError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of OffersMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::offers::OffersMessage {
		match self {
			OffersMessage::InvoiceRequestVariant(orig_a) => lightning::onion_message::offers::OffersMessage::InvoiceRequest({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&**inner_lock) }),
			OffersMessage::Invoice(orig_a) => lightning::onion_message::offers::OffersMessage::Invoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			OffersMessage::StaticInvoiceVariant(orig_a) => lightning::onion_message::offers::OffersMessage::StaticInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			OffersMessage::InvoiceErrorVariant(orig_a) => lightning::onion_message::offers::OffersMessage::InvoiceError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the OffersMessage into a byte array which can be read by offers_message_read
#[uniffi::export]
pub fn offers_message_write(obj: crate::lightning::onion_message::offers::OffersMessage) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Returns whether `tlv_type` corresponds to a TLV record for Offers.
#[uniffi::export]
pub fn offers_message_is_known_type(tlv_type: u64) -> bool {
	let mut ret = lightning::onion_message::offers::OffersMessage::is_known_type(tlv_type);
	ret
}

/// Read a OffersMessage from a byte array, created by offers_message_write, given the additional arguments its
/// deserialization requires.
#[uniffi::export]
pub fn offers_message_read(ser: Vec<u8>, arg_a: u64, arg_b: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Result<crate::lightning::onion_message::offers::OffersMessage, crate::lightning::ln::msgs::DecodeError> {
	let args = (arg_a, &(Clone::clone(&*arg_b)));
	let res: Result<lightning::onion_message::offers::OffersMessage, _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);
	match res {
		Ok(res) => Ok(crate::lightning::onion_message::offers::OffersMessage::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The given OffersMessage as an implementation of OnionMessageContents (its native implementation of the trait): an
/// [`AnyOnionMessageContents`] holding the value, usable wherever one is expected.
#[uniffi::export]
pub fn offers_message_as_onion_message_contents(this: crate::lightning::onion_message::offers::OffersMessage) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
	std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::OffersMessage(std::sync::Arc::new(this.into_native())) })
}
