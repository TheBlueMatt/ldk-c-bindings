// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module defines message handling for DNSSEC proof fetching using [bLIP 32].
//!
//! It contains [`DNSResolverMessage`]s as well as a [`DNSResolverMessageHandler`] trait to handle
//! such messages using an [`OnionMessenger`].
//!
//! With the `dnssec` feature enabled, it also contains `OMNameResolver`, which does all the work
//! required to resolve BIP 353 [`HumanReadableName`]s using [bLIP 32] - sending onion messages to
//! a DNS resolver, validating the proofs, and ultimately surfacing validated data back to the
//! caller.
//!
//! [bLIP 32]: https://github.com/lightning/blips/blob/master/blip-0032.md
//! [`OnionMessenger`]: super::messenger::OnionMessenger

/// A handler for an [`OnionMessage`] containing a DNS(SEC) query or a DNSSEC proof
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
///
/// (This is the interface implementations of DNSResolverMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyDNSResolverMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyDNSResolverMessageHandler`]).
/// An implementation must not, in turn, keep alive anything which holds the implementation -
/// directly or through other objects: neither would ever be freed, nor would anything either of
/// them holds. An implementation which needs such an object holds a weak reference (of its
/// language) to the very object the application keeps, or releases its reference at shutdown. See
/// "Object lifetimes and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait DNSResolverMessageHandler: Send + Sync {
	/// Handle a [`DNSSECQuery`] message.
	///
	/// If we provide DNS resolution services to third parties, we should respond with a
	/// [`DNSSECProof`] message.
	fn handle_dnssec_query(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleDNSResolverMessageResponseInstruction>;
	/// Handle a [`DNSSECProof`] message (in response to a [`DNSSECQuery`] we presumably sent).
	///
	/// The provided [`DNSResolverContext`] was authenticated by the [`OnionMessenger`] as coming from
	/// a blinded path that we created.
	///
	/// With this, we should be able to validate the DNS record we requested.
	///
	/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
	fn handle_dnssec_proof(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>);
	/// Gets the node feature flags which this handler itself supports. Useful for setting the
	/// `dns_resolver` flag if this handler supports returning [`DNSSECProof`] messages in response
	/// to [`DNSSECQuery`] messages.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `dns_resolver_message_handler_provided_node_features_default` with itself and its arguments.)
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Release any [`DNSResolverMessage`]s that need to be sent.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `dns_resolver_message_handler_release_pending_messages_default` with itself and its arguments.)
	fn release_pending_messages(&self) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions>;
}

/// A holder for a (possibly foreign-language) implementation of DNSResolverMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct DNSResolverMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn DNSResolverMessageHandler>,
}
impl lightning::onion_message::dns_resolution::DNSResolverMessageHandler for DNSResolverMessageHandlerAdapter {
	fn handle_dnssec_query(&self, message: lightning::onion_message::dns_resolution::DNSSECQuery, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.inner.handle_dnssec_query(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECQuery { inner: std::sync::RwLock::new(message) }), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a.into_native(), { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn handle_dnssec_proof(&self, message: lightning::onion_message::dns_resolution::DNSSECProof, context: lightning::blinded_path::message::DNSResolverContext) {
		let mut ret = self.inner.handle_dnssec_proof(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECProof { inner: std::sync::RwLock::new(message) }), std::sync::Arc::new(crate::lightning::blinded_path::message::DNSResolverContext { inner: std::sync::RwLock::new(context) }));
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		let mut ret = self.inner.release_pending_messages();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a.into_native(), tuple_conv_val.b.into_native()) }).collect()
	}
}

/// The implementation of DNSResolverMessageHandler an [`AnyDNSResolverMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`DNSResolverMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a DNSResolverMessageHandler is instantiated with (through the [`AnyDNSResolverMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum DNSResolverMessageHandlerImpl {
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A (possibly foreign-language) implementation of [`DNSResolverMessageHandler`]
	Foreign(DNSResolverMessageHandlerAdapter),
}
impl lightning::onion_message::dns_resolution::DNSResolverMessageHandler for DNSResolverMessageHandlerImpl {
	#[inline]
	fn handle_dnssec_query(&self, message: lightning::onion_message::dns_resolution::DNSSECQuery, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::ResponseInstruction)> {
		match self {
			DNSResolverMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_query(&*this_impl.inner.read().unwrap(), message, responder),
			DNSResolverMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_query(this_impl, message, responder),
		}
	}
	#[inline]
	fn handle_dnssec_proof(&self, message: lightning::onion_message::dns_resolution::DNSSECProof, context: lightning::blinded_path::message::DNSResolverContext) {
		match self {
			DNSResolverMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_proof(&*this_impl.inner.read().unwrap(), message, context),
			DNSResolverMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_proof(this_impl, message, context),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			DNSResolverMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			DNSResolverMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn release_pending_messages(&self) -> Vec<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
		match self {
			DNSResolverMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::release_pending_messages(&*this_impl.inner.read().unwrap()),
			DNSResolverMessageHandlerImpl::Foreign(this_impl) => lightning::onion_message::dns_resolution::DNSResolverMessageHandler::release_pending_messages(this_impl),
		}
	}
}

/// Some implementation of DNSResolverMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`IgnoringMessageHandler`]) return this from
/// their `as_dns_resolver_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`DNSResolverMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyDNSResolverMessageHandler` keeps the implementation it holds alive, and so does whatever
/// it is passed to, for as long as that holds it: the application may release the
/// `AnyDNSResolverMessageHandler` itself right after passing it on. An implementation must not
/// store an `AnyDNSResolverMessageHandler` of itself, nor anything else which holds it - directly
/// or through other objects: neither would ever be freed. Make the `AnyDNSResolverMessageHandler`
/// where it is passed instead. An implementation which needs an object it was given to holds a weak
/// reference (of its language) to the very object the application keeps, or releases its reference
/// at shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyDNSResolverMessageHandler {
	/// The implementation held
	pub(crate) inner: DNSResolverMessageHandlerImpl,
}
impl core::ops::Deref for AnyDNSResolverMessageHandler {
	type Target = DNSResolverMessageHandlerImpl;
	fn deref(&self) -> &DNSResolverMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyDNSResolverMessageHandler {
	/// Wraps an implementation of the [`DNSResolverMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyDNSResolverMessageHandler` keeps `implementation` alive, and so does whatever
	/// it is passed to, for as long as that holds it. Do not store it in `implementation` itself, which
	/// would then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn DNSResolverMessageHandler>) -> Self {
		Self { inner: DNSResolverMessageHandlerImpl::Foreign(DNSResolverMessageHandlerAdapter { inner: implementation }) }
	}
	/// Handle a [`DNSSECQuery`] message.
	///
	/// If we provide DNS resolution services to third parties, we should respond with a
	/// [`DNSSECProof`] message.
	pub fn handle_dnssec_query(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleDNSResolverMessageResponseInstruction> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_query(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageResponseInstruction { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	/// Handle a [`DNSSECProof`] message (in response to a [`DNSSECQuery`] we presumably sent).
	///
	/// The provided [`DNSResolverContext`] was authenticated by the [`OnionMessenger`] as coming from
	/// a blinded path that we created.
	///
	/// With this, we should be able to validate the DNS record we requested.
	///
	/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
	pub fn handle_dnssec_proof(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>) {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_proof(&self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Gets the node feature flags which this handler itself supports. Useful for setting the
	/// `dns_resolver` flag if this handler supports returning [`DNSSECProof`] messages in response
	/// to [`DNSSECQuery`] messages.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Release any [`DNSResolverMessage`]s that need to be sent.
	pub fn release_pending_messages(&self) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::release_pending_messages(&self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageMessageSendInstructions { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

/// rust-lightning's default implementation of `DNSResolverMessageHandler::provided_node_features`, for implementations of DNSResolverMessageHandler which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `provided_node_features` is not called).
///
/// Gets the node feature flags which this handler itself supports. Useful for setting the
/// `dns_resolver` flag if this handler supports returning [`DNSSECProof`] messages in response
/// to [`DNSSECQuery`] messages.
#[uniffi::export]
pub fn dns_resolver_message_handler_provided_node_features_default(this: std::sync::Arc<dyn DNSResolverMessageHandler>) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `provided_node_features` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(DNSResolverMessageHandlerAdapter);
	impl lightning::onion_message::dns_resolution::DNSResolverMessageHandler for DefaultOnly {
		fn handle_dnssec_query(&self, message: lightning::onion_message::dns_resolution::DNSSECQuery, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::ResponseInstruction)> {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::handle_dnssec_query(&self.0, message, responder)
		}
		fn handle_dnssec_proof(&self, message: lightning::onion_message::dns_resolution::DNSSECProof, context: lightning::blinded_path::message::DNSResolverContext) {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::handle_dnssec_proof(&self.0, message, context)
		}
		fn release_pending_messages(&self) -> Vec<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::MessageSendInstructions)> {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::release_pending_messages(&self.0)
		}
	}
	let mut default_only = DefaultOnly(DNSResolverMessageHandlerAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::provided_node_features(&default_only);
	std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
}

/// rust-lightning's default implementation of `DNSResolverMessageHandler::release_pending_messages`, for implementations of DNSResolverMessageHandler which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `release_pending_messages` is not called).
///
/// Release any [`DNSResolverMessage`]s that need to be sent.
#[uniffi::export]
pub fn dns_resolver_message_handler_release_pending_messages_default(this: std::sync::Arc<dyn DNSResolverMessageHandler>) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `release_pending_messages` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(DNSResolverMessageHandlerAdapter);
	impl lightning::onion_message::dns_resolution::DNSResolverMessageHandler for DefaultOnly {
		fn handle_dnssec_query(&self, message: lightning::onion_message::dns_resolution::DNSSECQuery, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(lightning::onion_message::dns_resolution::DNSResolverMessage, lightning::onion_message::messenger::ResponseInstruction)> {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::handle_dnssec_query(&self.0, message, responder)
		}
		fn handle_dnssec_proof(&self, message: lightning::onion_message::dns_resolution::DNSSECProof, context: lightning::blinded_path::message::DNSResolverContext) {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::handle_dnssec_proof(&self.0, message, context)
		}
		fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
			<DNSResolverMessageHandlerAdapter as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::provided_node_features(&self.0)
		}
	}
	let mut default_only = DefaultOnly(DNSResolverMessageHandlerAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::onion_message::dns_resolution::DNSResolverMessageHandler>::release_pending_messages(&default_only);
	ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageMessageSendInstructions { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
}

/// An enum containing the possible onion messages which are used uses to request and receive
/// DNSSEC proofs.
#[derive(Clone, uniffi::Enum)]
pub enum DNSResolverMessage {
	/// A query requesting a DNSSEC proof
	///
	/// (Natively the `DNSSECQuery` variant: exported as `DNSSECQueryVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	DNSSECQueryVariant(std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>),
	/// A response containing a DNSSEC proof
	///
	/// (Natively the `DNSSECProof` variant: exported as `DNSSECProofVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	DNSSECProofVariant(std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>),
}
impl DNSResolverMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::dns_resolution::DNSResolverMessage) -> Self {
		match native {
			lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECQuery(orig_a, ..) => DNSResolverMessage::DNSSECQueryVariant(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECQuery { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECProof(orig_a, ..) => DNSResolverMessage::DNSSECProofVariant(std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECProof { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of DNSResolverMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::dns_resolution::DNSResolverMessage {
		match self {
			DNSResolverMessage::DNSSECQueryVariant(orig_a) => lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECQuery({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			DNSResolverMessage::DNSSECProofVariant(orig_a) => lightning::onion_message::dns_resolution::DNSResolverMessage::DNSSECProof({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the DNSResolverMessage into a byte array which can be read by dns_resolver_message_read
#[uniffi::export]
pub fn dns_resolver_message_write(obj: crate::lightning::onion_message::dns_resolution::DNSResolverMessage) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Returns whether `tlv_type` corresponds to a TLV record for DNS Resolvers.
#[uniffi::export]
pub fn dns_resolver_message_is_known_type(tlv_type: u64) -> bool {
	let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessage::is_known_type(tlv_type);
	ret
}

/// Read a DNSResolverMessage from a byte array, created by dns_resolver_message_write, given the additional arguments its
/// deserialization requires.
#[uniffi::export]
pub fn dns_resolver_message_read(ser: Vec<u8>, arg_a: u64) -> Result<crate::lightning::onion_message::dns_resolution::DNSResolverMessage, crate::lightning::ln::msgs::DecodeError> {
	let args = arg_a;
	let res: Result<lightning::onion_message::dns_resolution::DNSResolverMessage, _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);
	match res {
		Ok(res) => Ok(crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The given DNSResolverMessage as an implementation of OnionMessageContents (its native implementation of the trait): an
/// [`AnyOnionMessageContents`] holding the value, usable wherever one is expected.
#[uniffi::export]
pub fn dns_resolver_message_as_onion_message_contents(this: crate::lightning::onion_message::dns_resolution::DNSResolverMessage) -> std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents> {
	std::sync::Arc::new(crate::lightning::onion_message::packet::AnyOnionMessageContents { inner: crate::lightning::onion_message::packet::OnionMessageContentsImpl::DNSResolverMessage(std::sync::Arc::new(this.into_native())) })
}

/// A message which is sent to a DNSSEC prover requesting a DNSSEC proof for the given name.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct DNSSECQuery {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::DNSSECQuery>,
}
impl core::fmt::Debug for DNSSECQuery {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DNSSECQuery {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for DNSSECQuery {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl DNSSECQuery {
	/// Constructs a new DNSSECQuery given each field
	#[uniffi::constructor]
	pub fn new(a_arg: crate::custom_types::DnsName) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::dns_resolution::DNSSECQuery(
			a_arg,
		)) }
	}
	pub fn get_a(&self) -> crate::custom_types::DnsName {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: crate::custom_types::DnsName) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this DNSSECQuery: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A message which is sent in response to [`DNSSECQuery`] containing a DNSSEC proof.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct DNSSECProof {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::DNSSECProof>,
}
impl core::fmt::Debug for DNSSECProof {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DNSSECProof {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for DNSSECProof {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl DNSSECProof {
	/// Constructs a new DNSSECProof given each field
	#[uniffi::constructor]
	pub fn new(name_arg: crate::custom_types::DnsName, proof_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::dns_resolution::DNSSECProof {
			name: name_arg,
			proof: proof_arg,
		}) }
	}
	/// The name which the query was for. The proof may not contain a DNS RR for exactly this name
	/// if it contains a wildcard RR which contains this name instead.
	pub fn get_name(&self) -> crate::custom_types::DnsName {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).name;
		Clone::clone(inner_val)
	}
	/// The name which the query was for. The proof may not contain a DNS RR for exactly this name
	/// if it contains a wildcard RR which contains this name instead.
	pub fn set_name(&self, val: crate::custom_types::DnsName) {
		self.inner.write().unwrap().name = val;
	}
	/// An [RFC 9102 DNSSEC AuthenticationChain] providing a DNSSEC proof.
	///
	/// [RFC 9102 DNSSEC AuthenticationChain]: https://www.rfc-editor.org/rfc/rfc9102.html#name-dnssec-authentication-chain
	pub fn get_proof(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).proof;
		inner_val.clone()
	}
	/// An [RFC 9102 DNSSEC AuthenticationChain] providing a DNSSEC proof.
	///
	/// [RFC 9102 DNSSEC AuthenticationChain]: https://www.rfc-editor.org/rfc/rfc9102.html#name-dnssec-authentication-chain
	pub fn set_proof(&self, val: Vec<u8>) {
		self.inner.write().unwrap().proof = val;
	}
	/// Creates a copy of this DNSSECProof: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A struct containing the two parts of a BIP 353 Human Readable Name - the user and domain parts.
///
/// The `user` and `domain` parts combined cannot exceed 231 bytes in length;
/// each DNS label within them must be non-empty and no longer than 63 bytes.
///
/// If you intend to handle non-ASCII `user` or `domain` parts, you must handle [Homograph Attacks]
/// and do punycode en-/de-coding yourself. This struct will always handle only plain ASCII `user`
/// and `domain` parts.
///
/// This struct can also be used for LN-Address recipients.
///
/// [Homograph Attacks]: https://en.wikipedia.org/wiki/IDN_homograph_attack
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct HumanReadableName {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::HumanReadableName>,
}
impl core::fmt::Debug for HumanReadableName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for HumanReadableName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HumanReadableName {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for HumanReadableName {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl HumanReadableName {
	/// Serialize the HumanReadableName object into a byte array which can be read by HumanReadableName::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HumanReadableName from a byte array, created by HumanReadableName::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::dns_resolution::HumanReadableName as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this HumanReadableName: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs a new [`HumanReadableName`] from the `user` and `domain` parts. See the
	/// struct-level documentation for more on the requirements on each.
	#[uniffi::constructor]
	pub fn new(user: String, domain: String) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::onion_message::dns_resolution::HumanReadableName>::new(&user, &domain);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Constructs a new [`HumanReadableName`] from the standard encoding - `user`@`domain`.
	///
	/// If `user` includes the standard BIP 353 ₿ prefix it is automatically removed as required by
	/// BIP 353.
	#[uniffi::constructor]
	pub fn from_encoded(encoded: String) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::onion_message::dns_resolution::HumanReadableName>::from_encoded(&encoded);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Gets the `user` part of this Human Readable Name
	pub fn user(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.user();
		ret.to_owned()
	}
	/// Gets the `domain` part of this Human Readable Name
	pub fn domain(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.domain();
		ret.to_owned()
	}
}

/// A stateful resolver which maps BIP 353 Human Readable Names to URIs and BOLT12 [`Offer`]s.
///
/// It does not directly implement [`DNSResolverMessageHandler`] but implements all the core logic
/// which is required in a client which intends to.
///
/// It relies on being made aware of the passage of time with regular calls to
/// [`Self::new_best_block`] in order to time out existing queries. Queries time out after two
/// blocks.
#[derive(uniffi::Object)]
pub struct OMNameResolver {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::dns_resolution::OMNameResolver>,
}
#[uniffi::export]
impl OMNameResolver {
	/// Builds a new [`OMNameResolver`].
	#[uniffi::constructor]
	pub fn new(latest_block_time: u32, latest_block_height: u32) -> Self {
		let mut ret = <lightning::onion_message::dns_resolution::OMNameResolver>::new(latest_block_time, latest_block_height);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Builds a new [`OMNameResolver`] which will not validate the time limits on DNSSEC proofs
	/// (for builds without the \"std\" feature and until [`Self::new_best_block`] is called).
	///
	/// If possible, you should prefer [`Self::new`] so that providing stale proofs is not
	/// possible, however in no-std environments where there is some trust in the resolver used and
	/// no time source is available, this may be acceptable.
	///
	/// Note that not calling [`Self::new_best_block`] will result in requests not timing out and
	/// unresolved requests leaking memory. You must instead call
	/// [`Self::expire_pending_resolution`] as unresolved requests expire.
	#[uniffi::constructor]
	pub fn new_without_no_std_expiry_validation() -> Self {
		let mut ret = <lightning::onion_message::dns_resolution::OMNameResolver>::new_without_no_std_expiry_validation();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Informs the [`OMNameResolver`] of the passage of time in the form of a new best Bitcoin
	/// block.
	///
	/// This is used to prune stale requests (by block height) and keep track of the current time
	/// to validate that DNSSEC proofs are current.
	pub fn new_best_block(&self, height: u32, time: u32) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.new_best_block(height, time);
		ret
	}
	/// Removes any pending resolutions for the given `name` and `payment_id`.
	///
	/// Any future calls to [`Self::handle_dnssec_proof_for_offer`] or
	/// [`Self::handle_dnssec_proof_for_uri`] will no longer return a result for the given
	/// resolution.
	pub fn expire_pending_resolution(&self, name: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>, payment_id: lightning::ln::channelmanager::PaymentId) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expire_pending_resolution(&*name.inner.read().unwrap(), payment_id);
		ret
	}
	/// Begins the process of resolving a BIP 353 Human Readable Name.
	///
	/// Returns a [`DNSSECQuery`] onion message and a [`DNSResolverContext`] which should be sent
	/// to a resolver (with the context used to generate the blinded response path) on success.
	pub fn resolve_name(&self, payment_id: lightning::ln::channelmanager::PaymentId, name: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Result<crate::tuples::TupleDNSSECQueryDNSResolverContext, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.resolve_name(payment_id, { let inner_lock = name.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &(Clone::clone(&*entropy_source)));
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleDNSSECQueryDNSResolverContext { a: std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::DNSSECQuery { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::blinded_path::message::DNSResolverContext { inner: std::sync::RwLock::new(orig_b) }), } }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Handles a [`DNSSECProof`] message, attempting to verify it and match it against a pending
	/// query.
	///
	/// If verification succeeds, the resulting bitcoin: URI is parsed to find a contained
	/// [`Offer`].
	///
	/// Note that a single proof for a wildcard DNS entry may complete several requests for
	/// different [`HumanReadableName`]s.
	///
	/// If an [`Offer`] is found, it, as well as the [`PaymentId`] and original `name` passed to
	/// [`Self::resolve_name`] are returned.
	pub fn handle_dnssec_proof_for_offer(&self, msg: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>) -> Option<crate::tuples::TupleVecTupleHumanReadableNamePaymentIdOffer> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.handle_dnssec_proof_for_offer({ let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleVecTupleHumanReadableNamePaymentIdOffer { a: orig_a.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleHumanReadableNamePaymentId { a: std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }).collect(), b: std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(std::sync::Arc::new(orig_b)) }), } })
	}
	/// Handles a [`DNSSECProof`] message, attempting to verify it and match it against any pending
	/// queries.
	///
	/// If verification succeeds, all matching [`PaymentId`] and [`HumanReadableName`]s passed to
	/// [`Self::resolve_name`], as well as the resolved bitcoin: URI are returned.
	///
	/// Note that a single proof for a wildcard DNS entry may complete several requests for
	/// different [`HumanReadableName`]s.
	///
	/// This method is useful for those who handle bitcoin: URIs already, handling more than just
	/// BOLT12 [`Offer`]s.
	pub fn handle_dnssec_proof_for_uri(&self, msg: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>) -> Option<crate::tuples::TupleVecTupleHumanReadableNamePaymentIdString> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.handle_dnssec_proof_for_uri({ let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleVecTupleHumanReadableNamePaymentIdString { a: orig_a.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleHumanReadableNamePaymentId { a: std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }).collect(), b: orig_b, } })
	}
}
