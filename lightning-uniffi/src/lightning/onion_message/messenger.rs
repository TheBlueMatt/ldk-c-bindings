// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LDK sends, receives, and forwards onion messages via this [`OnionMessenger`], which lives here,
//! as well as various types, traits, and utilities that it uses.

/// A sender, receiver and forwarder of [`OnionMessage`]s.
///
/// # Handling Messages
///
/// `OnionMessenger` implements [`OnionMessageHandler`], making it responsible for either forwarding
/// messages to peers or delegating to the appropriate handler for the message type. Currently, the
/// available handlers are:
/// * [`OffersMessageHandler`], for responding to [`InvoiceRequest`]s and paying [`Bolt12Invoice`]s
/// * [`CustomOnionMessageHandler`], for handling user-defined message types
///
/// # Sending Messages
///
/// [`OnionMessage`]s are sent initially using [`OnionMessenger::send_onion_message`]. When handling
/// a message, the matched handler may return a response message which `OnionMessenger` will send
/// on its behalf.
///
/// # Example
///
/// ```
/// # extern crate bitcoin;
/// # use bitcoin::hashes::_export::_core::time::Duration;
/// # use bitcoin::hex::FromHex;
/// # use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey, self};
/// # use lightning::blinded_path::EmptyNodeIdLookUp;
/// # use lightning::blinded_path::message::{BlindedMessagePath, MessageForwardNode, MessageContext};
/// # use lightning::sign::{EntropySource, KeysManager};
/// # use lightning::ln::peer_handler::IgnoringMessageHandler;
/// # use lightning::onion_message::messenger::{Destination, MessageRouter, MessageSendInstructions, OnionMessagePath, OnionMessenger};
/// # use lightning::onion_message::packet::OnionMessageContents;
/// # use lightning::sign::{NodeSigner, ReceiveAuthKey};
/// # use lightning::util::logger::{Logger, Record};
/// # use lightning::util::ser::{Writeable, Writer};
/// # use lightning::io;
/// # use std::sync::Arc;
/// # struct FakeLogger;
/// # impl Logger for FakeLogger {
/// #     fn log(&self, record: Record) { println!(\"{:?}\" , record); }
/// # }
/// # struct FakeMessageRouter {}
/// # impl MessageRouter for FakeMessageRouter {
/// #     fn find_path(&self, sender: PublicKey, peers: Vec<PublicKey>, destination: Destination) -> Result<OnionMessagePath, ()> {
/// #         let secp_ctx = Secp256k1::new();
/// #         let node_secret = SecretKey::from_slice(&<Vec<u8>>::from_hex(\"0101010101010101010101010101010101010101010101010101010101010101\").unwrap()[..]).unwrap();
/// #         let hop_node_id1 = PublicKey::from_secret_key(&secp_ctx, &node_secret);
/// #         let hop_node_id2 = hop_node_id1;
/// #         Ok(OnionMessagePath {
/// #             intermediate_nodes: vec![hop_node_id1, hop_node_id2],
/// #             destination,
/// #             first_node_addresses: Vec::new(),
/// #         })
/// #     }
/// #     fn create_blinded_paths<T: secp256k1::Signing + secp256k1::Verification>(
/// #         &self, _recipient: PublicKey, _local_node_receive_key: ReceiveAuthKey,
/// #         _context: MessageContext, _peers: Vec<MessageForwardNode>, _secp_ctx: &Secp256k1<T>
/// #     ) -> Result<Vec<BlindedMessagePath>, ()> {
/// #         unreachable!()
/// #     }
/// # }
/// # let seed = [42u8; 32];
/// # let time = Duration::from_secs(123456);
/// # let keys_manager = KeysManager::new(&seed, time.as_secs(), time.subsec_nanos(), true);
/// # let logger = Arc::new(FakeLogger {});
/// # let node_secret = SecretKey::from_slice(&<Vec<u8>>::from_hex(\"0101010101010101010101010101010101010101010101010101010101010101\").unwrap()[..]).unwrap();
/// # let secp_ctx = Secp256k1::new();
/// # let hop_node_id1 = PublicKey::from_secret_key(&secp_ctx, &node_secret);
/// # let (hop_node_id3, hop_node_id4) = (hop_node_id1, hop_node_id1);
/// # let destination_node_id = hop_node_id1;
/// # let node_id_lookup = EmptyNodeIdLookUp {};
/// # let message_router = Arc::new(FakeMessageRouter {});
/// # let custom_message_handler = IgnoringMessageHandler {};
/// # let offers_message_handler = IgnoringMessageHandler {};
/// # let async_payments_message_handler = IgnoringMessageHandler {};
/// # let dns_resolution_message_handler = IgnoringMessageHandler {};
///
/// (documentation truncated - see the rust-lightning documentation)
#[derive(uniffi::Object)]
pub struct OnionMessenger {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::OnionMessenger<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::blinded_path::NodeIdLookUpAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::onion_message::offers::OffersMessageHandlerAdapter, crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter, crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter>>,
}
#[uniffi::export]
impl OnionMessenger {
	/// Constructs a new `OnionMessenger` to send, forward, and delegate received onion messages to
	/// their respective handlers.
	#[uniffi::constructor]
	pub fn new(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, offers_handler: std::sync::Arc<dyn crate::lightning::onion_message::offers::OffersMessageHandler>, async_payments_handler: std::sync::Arc<dyn crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>, dns_resolver: Option<std::sync::Arc<dyn crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler>>, custom_handler: Option<std::sync::Arc<dyn crate::lightning::onion_message::messenger::CustomOnionMessageHandler>>) -> Self {
		let mut ret = <lightning::onion_message::messenger::OnionMessenger<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::blinded_path::NodeIdLookUpAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::onion_message::offers::OffersMessageHandlerAdapter, crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter, crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter>>::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }, crate::lightning::sign::NodeSignerAdapter { inner: node_signer }, crate::lightning::util::logger::LoggerAdapter { inner: logger }, crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }, crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }, crate::lightning::onion_message::offers::OffersMessageHandlerAdapter { inner: offers_handler }, crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter { inner: async_payments_handler }, crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter { inner: dns_resolver.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::ln::peer_handler::IgnoringMessageHandler { inner: std::sync::RwLock::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler>) }, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter { inner: custom_handler.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::ln::peer_handler::IgnoringMessageHandler { inner: std::sync::RwLock::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::messenger::CustomOnionMessageHandler>) });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Similar to [`Self::new`], but rather than dropping onion messages that are
	/// intended to be forwarded to offline peers, we will intercept them for
	/// later forwarding.
	///
	/// If `intercept_for_unknown_scids` is set, we will additionally intercept onion messages whose
	/// next hop is a [`NextMessageHop::ShortChannelId`] that cannot be resolved to a connected
	/// peer, generating an [`Event::OnionMessageIntercepted`] with a
	/// [`NextMessageHop::ShortChannelId`] next hop. This variant of the event was introduced in
	/// LDK 0.3, so users who persist [`Event::OnionMessageIntercepted`] events and may need to
	/// downgrade to LDK 0.2 must leave this disabled.
	///
	/// Interception flow:
	/// 1. If an onion message for an offline peer or (if `intercept_for_unknown_scids` is set) an
	///    unknown SCID is received, `OnionMessenger` will generate an
	///    [`Event::OnionMessageIntercepted`]. Event handlers can then choose to persist this
	///    onion message for later forwarding, or drop it.
	/// 2. When the offline peer later comes back online, `OnionMessenger` will
	///    generate an [`Event::OnionMessagePeerConnected`]. Event handlers will
	///    then fetch all previously intercepted onion messages for this peer.
	/// 3. Once the stored onion messages are fetched, they can finally be
	///    forwarded to the now-online peer via [`Self::forward_onion_message`].
	///
	/// # Note
	///
	/// LDK will not rate limit how many [`Event::OnionMessageIntercepted`]s
	///
	/// (documentation truncated - see the rust-lightning documentation)
	#[uniffi::constructor]
	pub fn new_with_offline_peer_interception(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, offers_handler: std::sync::Arc<dyn crate::lightning::onion_message::offers::OffersMessageHandler>, async_payments_handler: std::sync::Arc<dyn crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandler>, dns_resolver: Option<std::sync::Arc<dyn crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler>>, custom_handler: Option<std::sync::Arc<dyn crate::lightning::onion_message::messenger::CustomOnionMessageHandler>>, intercept_for_unknown_scids: bool) -> Self {
		let mut ret = <lightning::onion_message::messenger::OnionMessenger<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::blinded_path::NodeIdLookUpAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::onion_message::offers::OffersMessageHandlerAdapter, crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter, crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter>>::new_with_offline_peer_interception(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }, crate::lightning::sign::NodeSignerAdapter { inner: node_signer }, crate::lightning::util::logger::LoggerAdapter { inner: logger }, crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }, crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }, crate::lightning::onion_message::offers::OffersMessageHandlerAdapter { inner: offers_handler }, crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter { inner: async_payments_handler }, crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter { inner: dns_resolver.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::ln::peer_handler::IgnoringMessageHandler { inner: std::sync::RwLock::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler>) }, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter { inner: custom_handler.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::ln::peer_handler::IgnoringMessageHandler { inner: std::sync::RwLock::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::messenger::CustomOnionMessageHandler>) }, intercept_for_unknown_scids);
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Sends an [`OnionMessage`] based on its [`MessageSendInstructions`].
	pub fn send_onion_message(&self, contents: std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>, instructions: crate::lightning::onion_message::messenger::MessageSendInstructions) -> Result<crate::lightning::onion_message::messenger::SendSuccess, crate::lightning::onion_message::messenger::SendError> {
		let mut ret = self.inner.send_onion_message(crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: contents }, instructions.into_native());
		match ret {
			Ok(res) => Ok(crate::lightning::onion_message::messenger::SendSuccess::from_native(&res)),
			Err(e) => Err(crate::lightning::onion_message::messenger::SendError::from_native(&e)),
		}
	}
	/// Forwards an [`OnionMessage`] to `peer_node_id`. Useful if we initialized
	/// the [`OnionMessenger`] with [`Self::new_with_offline_peer_interception`]
	/// and want to forward a previously intercepted onion message to a peer that
	/// has just come online.
	pub fn forward_onion_message(&self, message: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>, peer_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning::onion_message::messenger::SendError> {
		let mut ret = self.inner.forward_onion_message({ let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &peer_node_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::onion_message::messenger::SendError::from_native(&e)),
		}
	}
	/// Handles the response to an [`OnionMessage`] based on its [`ResponseInstruction`],
	/// enqueueing any response for sending.
	///
	/// This function is useful for asynchronous handling of [`OnionMessage`]s.
	/// Handlers have the option to return `None`, indicating that no immediate response should be
	/// sent. Then, they can transfer the associated [`Responder`] to another task responsible for
	/// generating the response asynchronously. Subsequently, when the response is prepared and
	/// ready for sending, that task can invoke this method to enqueue the response for delivery.
	pub fn handle_onion_message_response(&self, response: std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>, instructions: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>) -> Result<crate::lightning::onion_message::messenger::SendSuccess, crate::lightning::onion_message::messenger::SendError> {
		let mut ret = self.inner.handle_onion_message_response(crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: response }, { let inner_lock = instructions.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(crate::lightning::onion_message::messenger::SendSuccess::from_native(&res)),
			Err(e) => Err(crate::lightning::onion_message::messenger::SendError::from_native(&e)),
		}
	}
	/// Gets a [`Future`] that completes when an event is available via
	/// [`EventsProvider::process_pending_events`] or [`Self::process_pending_events_async`].
	///
	/// Note that callbacks registered on the [`Future`] MUST NOT call back into this
	/// [`OnionMessenger`] and should instead register actions to be taken later.
	///
	/// [`EventsProvider::process_pending_events`]: crate::events::EventsProvider::process_pending_events
	pub fn get_update_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut ret = self.inner.get_update_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(Some(ret)) })
	}
}

// (Reached by foreign code through the as_events_provider view below)
impl crate::lightning::events::EventsProvider for OnionMessenger {
	fn process_pending_events(&self, handler: std::sync::Arc<dyn crate::lightning::events::EventHandler>) {
		let mut ret = lightning::events::EventsProvider::process_pending_events(&*self.inner, crate::lightning::events::EventHandlerAdapter { inner: handler });
		ret
	}
}

// (Reached by foreign code through the as_base_message_handler view below)
impl crate::lightning::ln::msgs::BaseMessageHandler for OnionMessenger {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_onion_message_handler view below)
impl crate::lightning::ln::msgs::OnionMessageHandler for OnionMessenger {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn handle_onion_message(&self, peer_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>) {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::handle_onion_message(&*self.inner, peer_node_id, &*msg.inner.read().unwrap());
		ret
	}
	fn next_onion_message_for_peer(&self, peer_node_id: bitcoin::secp256k1::PublicKey) -> Option<std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>> {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::next_onion_message_for_peer(&*self.inner, peer_node_id);
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(inner_ret) }))
	}
	fn timer_tick_occurred(&self) {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::timer_tick_occurred(&*self.inner);
		ret
	}
}

#[uniffi::export]
impl OnionMessenger {
	/// This OnionMessenger as an implementation of EventsProvider (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_events_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::events::EventsProvider> {
		self
	}
	/// This OnionMessenger as an implementation of BaseMessageHandler (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_base_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::msgs::BaseMessageHandler> {
		self
	}
	/// This OnionMessenger as an implementation of OnionMessageHandler (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_onion_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::msgs::OnionMessageHandler> {
		self
	}
}

/// The `Responder` struct creates an appropriate [`ResponseInstruction`] for responding to a
/// message.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct Responder {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::Responder>,
}
impl core::fmt::Debug for Responder {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Responder {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl Responder {
	/// Serialize the Responder object into a byte array which can be read by Responder::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Responder from a byte array, created by Responder::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::onion_message::messenger::Responder as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Responder: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a [`ResponseInstruction`] for responding without including a reply path.
	///
	/// Use when the recipient doesn't need to send back a reply to us.
	pub fn respond(&self) -> std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.respond();
		std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates a [`ResponseInstruction`] for responding including a reply path.
	///
	/// Use when the recipient needs to send back a reply to us.
	pub fn respond_with_reply_path(&self, context: crate::lightning::blinded_path::message::MessageContext) -> std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.respond_with_reply_path(context.into_native());
		std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(ret) })
	}
}

/// Instructions for how and where to send the response to an onion message.
#[derive(uniffi::Object)]
pub struct ResponseInstruction {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::ResponseInstruction>,
}
#[uniffi::export]
impl ResponseInstruction {
	/// Creates a copy of this ResponseInstruction: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Converts this [`ResponseInstruction`] into a [`MessageSendInstructions`] so that it can be
	/// used to send the response via a normal message sending method.
	pub fn into_instructions(&self) -> crate::lightning::onion_message::messenger::MessageSendInstructions {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_instructions();
		crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&ret)
	}
}

/// Instructions for how and where to send a message.
#[derive(Clone, uniffi::Enum)]
pub enum MessageSendInstructions {
	/// Indicates that a message should be sent including the provided reply path for the recipient
	/// to respond.
	WithSpecifiedReplyPath {
		/// The destination where we need to send our message.
		destination: crate::lightning::onion_message::messenger::Destination,
		/// The reply path which should be included in the message.
		reply_path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>,
	},
	/// Indicates that a message should be sent including a reply path for the recipient to
	/// respond.
	WithReplyPath {
		/// The destination where we need to send our message.
		destination: crate::lightning::onion_message::messenger::Destination,
		/// The context to include in the reply path we'll give the recipient so they can respond
		/// to us.
		context: crate::lightning::blinded_path::message::MessageContext,
	},
	/// Indicates that a message should be sent without including a reply path, preventing the
	/// recipient from responding.
	WithoutReplyPath {
		/// The destination where we need to send our message.
		destination: crate::lightning::onion_message::messenger::Destination,
	},
	/// Indicates that a message is being sent as a reply to a received message.
	ForReply {
		/// The instructions provided by the [`Responder`].
		instructions: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
	},
	/// Indicates that this onion message did not originate from our node and is being forwarded
	/// through us from another node on the network to the destination.
	///
	/// We separate out this case because forwarded onion messages are treated differently from
	/// outbound onion messages initiated by our node. Outbounds are buffered internally, whereas, for
	/// DoS protection, forwards should never be buffered internally and instead will either be
	/// dropped or generate an [`Event::OnionMessageIntercepted`] if the next-hop node is
	/// disconnected.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ForwardedMessage {
		/// The destination where we need to send the forwarded onion message.
		destination: crate::lightning::onion_message::messenger::Destination,
		/// The reply path which should be included in the message, that terminates at the original
		/// sender of this forwarded message.
		reply_path: Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>,
	},
}
impl MessageSendInstructions {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::MessageSendInstructions) -> Self {
		match native {
			lightning::onion_message::messenger::MessageSendInstructions::WithSpecifiedReplyPath { destination, reply_path, .. } => MessageSendInstructions::WithSpecifiedReplyPath {
				destination: crate::lightning::onion_message::messenger::Destination::from_native(destination),
				reply_path: std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(reply_path)) }),
			},
			lightning::onion_message::messenger::MessageSendInstructions::WithReplyPath { destination, context, .. } => MessageSendInstructions::WithReplyPath {
				destination: crate::lightning::onion_message::messenger::Destination::from_native(destination),
				context: crate::lightning::blinded_path::message::MessageContext::from_native(context),
			},
			lightning::onion_message::messenger::MessageSendInstructions::WithoutReplyPath { destination, .. } => MessageSendInstructions::WithoutReplyPath {
				destination: crate::lightning::onion_message::messenger::Destination::from_native(destination),
			},
			lightning::onion_message::messenger::MessageSendInstructions::ForReply { instructions, .. } => MessageSendInstructions::ForReply {
				instructions: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(Clone::clone(instructions)) }),
			},
			lightning::onion_message::messenger::MessageSendInstructions::ForwardedMessage { destination, reply_path, .. } => MessageSendInstructions::ForwardedMessage {
				destination: crate::lightning::onion_message::messenger::Destination::from_native(destination),
				reply_path: reply_path.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MessageSendInstructions are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::MessageSendInstructions {
		match self {
			MessageSendInstructions::WithSpecifiedReplyPath { destination, reply_path, } => lightning::onion_message::messenger::MessageSendInstructions::WithSpecifiedReplyPath {
				destination: destination.into_native(),
				reply_path: { let inner_lock = reply_path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendInstructions::WithReplyPath { destination, context, } => lightning::onion_message::messenger::MessageSendInstructions::WithReplyPath {
				destination: destination.into_native(),
				context: context.into_native(),
			},
			MessageSendInstructions::WithoutReplyPath { destination, } => lightning::onion_message::messenger::MessageSendInstructions::WithoutReplyPath {
				destination: destination.into_native(),
			},
			MessageSendInstructions::ForReply { instructions, } => lightning::onion_message::messenger::MessageSendInstructions::ForReply {
				instructions: { let inner_lock = instructions.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendInstructions::ForwardedMessage { destination, reply_path, } => lightning::onion_message::messenger::MessageSendInstructions::ForwardedMessage {
				destination: destination.into_native(),
				reply_path: reply_path.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
		}
	}
}

/// A trait defining behavior for routing an [`OnionMessage`].
#[uniffi::export(with_foreign)]
pub trait MessageRouter: Send + Sync {
	/// Returns a route for sending an [`OnionMessage`] to the given [`Destination`].
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::UnitError>;
	/// Creates [`BlindedMessagePath`]s to the `recipient` node. The nodes in `peers` are assumed to
	/// be direct peers with the `recipient`.
	///
	/// While payments will fail if most of `context` is modified, modifying
	/// [`OffersContext::InvoiceRequest::payment_metadata`] prior to blinded path construction is
	/// allowed.
	///
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of MessageRouter,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct MessageRouterAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn MessageRouter>,
}
/// Transparent view through which [`MessageRouterAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct MessageRouterAdapterRef(MessageRouterAdapter);
impl core::ops::Deref for MessageRouterAdapter {
	type Target = MessageRouterAdapterRef;
	fn deref(&self) -> &MessageRouterAdapterRef {
		// SAFETY: MessageRouterAdapterRef is a repr(transparent) wrapper around MessageRouterAdapter
		unsafe { &*(self as *const MessageRouterAdapter as *const MessageRouterAdapterRef) }
	}
}
impl Clone for MessageRouterAdapterRef {
	fn clone(&self) -> Self { MessageRouterAdapterRef(self.0.clone()) }
}
impl lightning::onion_message::messenger::MessageRouter for MessageRouterAdapterRef {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: lightning::onion_message::messenger::Destination) -> Result<lightning::onion_message::messenger::OnionMessagePath, ()> {
		let mut ret = self.0.inner.find_path(sender, peers.into_iter().map(|inner_ret| inner_ret).collect(), crate::lightning::onion_message::messenger::Destination::from_native(&destination));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn create_blinded_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, context: lightning::blinded_path::message::MessageContext, peers: Vec<lightning::blinded_path::message::MessageForwardNode>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::message::BlindedMessagePath>, ()> {
		let mut ret = self.0.inner.create_blinded_paths(recipient, std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(local_node_receive_key) }), crate::lightning::blinded_path::message::MessageContext::from_native(&context), peers.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::MessageForwardNode { inner: std::sync::RwLock::new(inner_ret) })).collect());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// A [`MessageRouter`] that can only route to a directly connected [`Destination`].
///
/// [`DefaultMessageRouter`] tries to construct compact or private [`BlindedMessagePath`]s based on
/// the [`MessageContext`] given to [`MessageRouter::create_blinded_paths`]. That is, if the
/// provided context implies the path may be used in a BOLT 12 object which might appear in a QR
/// code, it reduces the amount of padding and dummy hops and prefers building compact paths when
/// short channel IDs (SCIDs) are available for intermediate peers.
///
/// # Compact Blinded Paths
///
/// Compact blinded paths use short channel IDs (SCIDs) instead of pubkeys, resulting in smaller
/// serialization. This is particularly useful when encoding data into space-constrained formats
/// such as QR codes. The SCID is communicated via a [`MessageForwardNode`], but may be `None`
/// to allow for graceful degradation.
///
/// **Note:**
/// If any SCID in the blinded path becomes invalid, the entire compact blinded path may fail to route.
/// For the immediate hop, this can happen if the corresponding channel is closed.
/// For other intermediate hops, it can happen if the channel is closed or modified (e.g., due to splicing).
///
/// # Privacy
///
/// Creating [`BlindedMessagePath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// message, and thus an `Err` is returned. The impact of this may be somewhat muted when
/// additional dummy hops are added to the blinded path, but this protection is not complete.
#[derive(uniffi::Object)]
pub struct DefaultMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter>>,
}
#[uniffi::export]
impl DefaultMessageRouter {
	/// Creates a [`DefaultMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter>>::new(std::sync::Arc::clone(&network_graph.inner), crate::lightning::sign::EntropySourceAdapter { inner: entropy_source });
		Self { inner: std::sync::Arc::new(ret) }
	}
}

// (Reached by foreign code through the as_message_router view below)
impl crate::lightning::onion_message::messenger::MessageRouter for DefaultMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl DefaultMessageRouter {
	/// This DefaultMessageRouter as an implementation of MessageRouter (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_message_router(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter> {
		self
	}
}

/// This message router is similar to [`DefaultMessageRouter`], but it always creates
/// non-compact blinded paths, using the peer's [`NodeId`]. It uses the same heuristics as
/// [`DefaultMessageRouter`] for deciding when to add additional dummy hops to the generated blinded
/// paths.
///
/// This may be useful in cases where you want a long-lived blinded path and anticipate channel(s)
/// may close, but connections to specific peers will remain stable.
///
/// This message router can only route to a directly connected [`Destination`].
///
/// # Privacy
///
/// Creating [`BlindedMessagePath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// message, and thus an `Err` is returned. The impact of this may be somewhat muted when
/// additional dummy hops are added to the blinded path, but this protection is not complete.
#[derive(uniffi::Object)]
pub struct NodeIdMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter>>,
}
#[uniffi::export]
impl NodeIdMessageRouter {
	/// Creates a [`NodeIdMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter>>::new(std::sync::Arc::clone(&network_graph.inner), crate::lightning::sign::EntropySourceAdapter { inner: entropy_source });
		Self { inner: std::sync::Arc::new(ret) }
	}
}

// (Reached by foreign code through the as_message_router view below)
impl crate::lightning::onion_message::messenger::MessageRouter for NodeIdMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl NodeIdMessageRouter {
	/// This NodeIdMessageRouter as an implementation of MessageRouter (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_message_router(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter> {
		self
	}
}

/// A special [`MessageRouter`] that performs no routing and does not create blinded paths.
/// Its purpose is to enable the creation of [`Offer`]s and [`Refund`]s without blinded paths,
/// where the user's `node_id` is used directly as the [`Destination`].
///
/// # Note
/// [`NullMessageRouter`] **must not** be used as the type parameter for [`ChannelManager`],
/// since [`ChannelManager`] requires a functioning [`MessageRouter`] to create blinded paths,
/// which are necessary for constructing reply paths in onion message communication.
/// However, [`NullMessageRouter`] *can* still be passed as an argument to [`ChannelManager`]
/// methods that accepts a [`MessageRouter`], such as [`ChannelManager::create_offer_builder_using_router`],
/// when blinded paths are not needed.
///
/// [`Offer`]: crate::offers::offer::Offer
/// [`Refund`]: crate::offers::refund::Refund
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`ChannelManager::create_offer_builder_using_router`]: crate::ln::channelmanager::ChannelManager::create_offer_builder_using_router
#[derive(uniffi::Object)]
pub struct NullMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::NullMessageRouter>,
}
#[uniffi::export]
impl NullMessageRouter {
	/// Constructs a new NullMessageRouter given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::messenger::NullMessageRouter {
		}) }
	}
}

// (Reached by foreign code through the as_message_router view below)
impl crate::lightning::onion_message::messenger::MessageRouter for NullMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner.read().unwrap(), sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::UnitError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner.read().unwrap(), recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl NullMessageRouter {
	/// This NullMessageRouter as an implementation of MessageRouter (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_message_router(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter> {
		self
	}
}

/// A path for sending an [`OnionMessage`].
#[derive(uniffi::Object)]
pub struct OnionMessagePath {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::OnionMessagePath>,
}
#[uniffi::export]
impl OnionMessagePath {
	/// Constructs a new OnionMessagePath given each field
	#[uniffi::constructor]
	pub fn new(intermediate_nodes_arg: Vec<bitcoin::secp256k1::PublicKey>, destination_arg: crate::lightning::onion_message::messenger::Destination, first_node_addresses_arg: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::onion_message::messenger::OnionMessagePath {
			intermediate_nodes: intermediate_nodes_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			destination: destination_arg.into_native(),
			first_node_addresses: first_node_addresses_arg.into_iter().map(|inner_arg| inner_arg.into_native()).collect(),
		}) }
	}
	/// Nodes on the path between the sender and the destination.
	pub fn get_intermediate_nodes(&self) -> Vec<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).intermediate_nodes;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Nodes on the path between the sender and the destination.
	pub fn set_intermediate_nodes(&self, val: Vec<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().intermediate_nodes = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// The recipient of the message.
	///
	/// The returned value is a copy: changing it does not change this OnionMessagePath. To change this
	/// OnionMessagePath, pass the changed value to `set_destination`.
	pub fn get_destination(&self) -> crate::lightning::onion_message::messenger::Destination {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).destination;
		crate::lightning::onion_message::messenger::Destination::from_native(inner_val)
	}
	/// The recipient of the message.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OnionMessagePath.
	pub fn set_destination(&self, val: crate::lightning::onion_message::messenger::Destination) {
		self.inner.write().unwrap().destination = val.into_native();
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	///
	/// The returned value is a copy: changing it does not change this OnionMessagePath. To change this
	/// OnionMessagePath, pass the changed value to `set_first_node_addresses`.
	pub fn get_first_node_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_node_addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OnionMessagePath.
	pub fn set_first_node_addresses(&self, val: Vec<crate::lightning::ln::msgs::SocketAddress>) {
		self.inner.write().unwrap().first_node_addresses = val.into_iter().map(|inner_arg| inner_arg.into_native()).collect();
	}
	/// Creates a copy of this OnionMessagePath: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the first node in the path.
	pub fn first_node(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.first_node();
		ret.map(|inner_ret| inner_ret)
	}
}

/// The destination of an onion message.
#[derive(Clone, uniffi::Enum)]
pub enum Destination {
	/// We're sending this onion message to a node.
	Node(bitcoin::secp256k1::PublicKey),
	/// We're sending this onion message to a blinded path.
	BlindedPath(std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>),
}
impl Destination {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::Destination) -> Self {
		match native {
			lightning::onion_message::messenger::Destination::Node(orig_a, ..) => Destination::Node(Clone::clone(orig_a)),
			lightning::onion_message::messenger::Destination::BlindedPath(orig_a, ..) => Destination::BlindedPath(std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Destination are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::Destination {
		match self {
			Destination::Node(orig_a) => lightning::onion_message::messenger::Destination::Node(orig_a),
			Destination::BlindedPath(orig_a) => lightning::onion_message::messenger::Destination::BlindedPath({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Attempts to resolve the [`IntroductionNode::DirectedShortChannelId`] of a
/// [`Destination::BlindedPath`] to a [`IntroductionNode::NodeId`], if applicable, using the
/// provided [`ReadOnlyNetworkGraph`].
#[uniffi::export]
pub fn destination_resolve(this: crate::lightning::onion_message::messenger::Destination, network_graph: std::sync::Arc<crate::lightning::routing::gossip::ReadOnlyNetworkGraph>) -> crate::lightning::onion_message::messenger::Destination {
	let mut this_native = this.into_native();
	let view_network_graph = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*network_graph.parent);
	lightning::onion_message::messenger::Destination::resolve(&mut this_native, &view_network_graph);
	let mut ret = this_native;
	crate::lightning::onion_message::messenger::Destination::from_native(&ret)
}

/// Result of successfully [sending an onion message].
///
/// [sending an onion message]: OnionMessenger::send_onion_message
#[derive(Clone, uniffi::Enum)]
pub enum SendSuccess {
	/// The message was buffered and will be sent once it is processed by
	/// [`OnionMessageHandler::next_onion_message_for_peer`].
	Buffered,
	/// The message was buffered and will be sent once the node is connected as a peer and it is
	/// processed by [`OnionMessageHandler::next_onion_message_for_peer`].
	BufferedAwaitingConnection(bitcoin::secp256k1::PublicKey),
}
impl SendSuccess {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::SendSuccess) -> Self {
		match native {
			lightning::onion_message::messenger::SendSuccess::Buffered => SendSuccess::Buffered,
			lightning::onion_message::messenger::SendSuccess::BufferedAwaitingConnection(orig_a, ..) => SendSuccess::BufferedAwaitingConnection(Clone::clone(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SendSuccess are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::SendSuccess {
		match self {
			SendSuccess::Buffered => lightning::onion_message::messenger::SendSuccess::Buffered,
			SendSuccess::BufferedAwaitingConnection(orig_a) => lightning::onion_message::messenger::SendSuccess::BufferedAwaitingConnection(orig_a),
		}
	}
}

/// Errors that may occur when [sending an onion message].
///
/// [sending an onion message]: OnionMessenger::send_onion_message
#[derive(Clone, uniffi::Error)]
pub enum SendError {
	/// Errored computing onion message packet keys.
	Secp256k1(crate::Secp256k1Error),
	/// Because implementations such as Eclair will drop onion messages where the message packet
	/// exceeds 32834 bytes, we refuse to send messages where the packet exceeds this size.
	TooBigPacket,
	/// The provided [`Destination`] was an invalid [`BlindedMessagePath`] due to not having any
	/// blinded hops.
	TooFewBlindedHops,
	/// The first hop is not a peer and doesn't have a known [`SocketAddress`].
	InvalidFirstHop(bitcoin::secp256k1::PublicKey),
	/// Indicates that a path could not be found by the [`MessageRouter`].
	///
	/// This occurs when either:
	/// - No path from the sender to the destination was found to send the onion message
	/// - No reply path to the sender could be created when responding to an onion message
	PathNotFound,
	/// Onion message contents must have a TLV type >= 64.
	InvalidMessage,
	/// Our next-hop peer's buffer was full or our total outbound buffer was full.
	BufferFull,
	/// Failed to retrieve our node id from the provided [`NodeSigner`].
	///
	/// [`NodeSigner`]: crate::sign::NodeSigner
	GetNodeIdFailed,
	/// The provided [`Destination`] has a blinded path with an unresolved introduction node. An
	/// attempt to resolve it in the [`MessageRouter`] when finding an [`OnionMessagePath`] likely
	/// failed.
	UnresolvedIntroductionNode,
	/// We attempted to send to a blinded path where we are the introduction node, and failed to
	/// advance the blinded path to make the second hop the new introduction node. Either
	/// [`NodeSigner::ecdh`] failed, we failed to tweak the current blinding point to get the
	/// new blinding point, or we were attempting to send to ourselves.
	BlindedPathAdvanceFailed,
}
impl SendError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::SendError) -> Self {
		match native {
			lightning::onion_message::messenger::SendError::Secp256k1(orig_a, ..) => SendError::Secp256k1(crate::Secp256k1Error::from_native(orig_a)),
			lightning::onion_message::messenger::SendError::TooBigPacket => SendError::TooBigPacket,
			lightning::onion_message::messenger::SendError::TooFewBlindedHops => SendError::TooFewBlindedHops,
			lightning::onion_message::messenger::SendError::InvalidFirstHop(orig_a, ..) => SendError::InvalidFirstHop(Clone::clone(orig_a)),
			lightning::onion_message::messenger::SendError::PathNotFound => SendError::PathNotFound,
			lightning::onion_message::messenger::SendError::InvalidMessage => SendError::InvalidMessage,
			lightning::onion_message::messenger::SendError::BufferFull => SendError::BufferFull,
			lightning::onion_message::messenger::SendError::GetNodeIdFailed => SendError::GetNodeIdFailed,
			lightning::onion_message::messenger::SendError::UnresolvedIntroductionNode => SendError::UnresolvedIntroductionNode,
			lightning::onion_message::messenger::SendError::BlindedPathAdvanceFailed => SendError::BlindedPathAdvanceFailed,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SendError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::SendError {
		match self {
			SendError::Secp256k1(orig_a) => lightning::onion_message::messenger::SendError::Secp256k1(<bitcoin::secp256k1::Error>::from(orig_a.into_native())),
			SendError::TooBigPacket => lightning::onion_message::messenger::SendError::TooBigPacket,
			SendError::TooFewBlindedHops => lightning::onion_message::messenger::SendError::TooFewBlindedHops,
			SendError::InvalidFirstHop(orig_a) => lightning::onion_message::messenger::SendError::InvalidFirstHop(orig_a),
			SendError::PathNotFound => lightning::onion_message::messenger::SendError::PathNotFound,
			SendError::InvalidMessage => lightning::onion_message::messenger::SendError::InvalidMessage,
			SendError::BufferFull => lightning::onion_message::messenger::SendError::BufferFull,
			SendError::GetNodeIdFailed => lightning::onion_message::messenger::SendError::GetNodeIdFailed,
			SendError::UnresolvedIntroductionNode => lightning::onion_message::messenger::SendError::UnresolvedIntroductionNode,
			SendError::BlindedPathAdvanceFailed => lightning::onion_message::messenger::SendError::BlindedPathAdvanceFailed,
		}
	}
}
impl core::fmt::Display for SendError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			SendError::Secp256k1 { .. } => "Secp256k1",
			SendError::TooBigPacket { .. } => "TooBigPacket",
			SendError::TooFewBlindedHops { .. } => "TooFewBlindedHops",
			SendError::InvalidFirstHop { .. } => "InvalidFirstHop",
			SendError::PathNotFound { .. } => "PathNotFound",
			SendError::InvalidMessage { .. } => "InvalidMessage",
			SendError::BufferFull { .. } => "BufferFull",
			SendError::GetNodeIdFailed { .. } => "GetNodeIdFailed",
			SendError::UnresolvedIntroductionNode { .. } => "UnresolvedIntroductionNode",
			SendError::BlindedPathAdvanceFailed { .. } => "BlindedPathAdvanceFailed",
		})
	}
}
impl core::fmt::Debug for SendError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for SendError {}

/// Handler for custom onion messages. If you are using [`SimpleArcOnionMessenger`],
/// [`SimpleRefOnionMessenger`], or prefer to ignore inbound custom onion messages,
/// [`IgnoringMessageHandler`] must be provided to [`OnionMessenger::new`]. Otherwise, a custom
/// implementation of this trait must be provided, with [`CustomMessage`] specifying the supported
/// message types.
///
/// See [`OnionMessenger`] for example usage.
///
/// [`IgnoringMessageHandler`]: crate::ln::peer_handler::IgnoringMessageHandler
/// [`CustomMessage`]: Self::CustomMessage
#[uniffi::export(with_foreign)]
pub trait CustomOnionMessageHandler: Send + Sync {
	/// Called with the custom message that was received, returning a response to send, if any.
	///
	/// If the provided `context` is `Some`, then the message was sent to a blinded path that we
	/// created and was authenticated as such by the [`OnionMessenger`].
	///
	/// The returned [`Self::CustomMessage`], if any, is enqueued to be sent by [`OnionMessenger`].
	fn handle_custom_message(&self, message: std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>, context: Option<Vec<u8>>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOnionMessageContentsResponseInstruction>;
	/// Read a custom message of type `message_type` from `buffer`, returning `Ok(None)` if the
	/// message type is unknown.
	fn read_custom_message(&self, message_type: u64, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>>, crate::lightning::ln::msgs::DecodeError>;
	/// Releases any [`Self::CustomMessage`]s that need to be sent.
	///
	/// Typically, this is used for messages initiating a message flow rather than in response to
	/// another message. The latter should use the return value of [`Self::handle_custom_message`].
	fn release_pending_custom_messages(&self) -> Vec<crate::tuples::TupleOnionMessageContentsMessageSendInstructions>;
}

/// A holder for a (possibly foreign-language) implementation of CustomOnionMessageHandler,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct CustomOnionMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn CustomOnionMessageHandler>,
}
/// Transparent view through which [`CustomOnionMessageHandlerAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct CustomOnionMessageHandlerAdapterRef(CustomOnionMessageHandlerAdapter);
impl core::ops::Deref for CustomOnionMessageHandlerAdapter {
	type Target = CustomOnionMessageHandlerAdapterRef;
	fn deref(&self) -> &CustomOnionMessageHandlerAdapterRef {
		// SAFETY: CustomOnionMessageHandlerAdapterRef is a repr(transparent) wrapper around CustomOnionMessageHandlerAdapter
		unsafe { &*(self as *const CustomOnionMessageHandlerAdapter as *const CustomOnionMessageHandlerAdapterRef) }
	}
}
impl Clone for CustomOnionMessageHandlerAdapterRef {
	fn clone(&self) -> Self { CustomOnionMessageHandlerAdapterRef(self.0.clone()) }
}
impl lightning::onion_message::messenger::CustomOnionMessageHandler for CustomOnionMessageHandlerAdapterRef {
	type CustomMessage = crate::lightning::onion_message::packet::OnionMessageContentsAdapter;
	fn handle_custom_message(&self, message: crate::lightning::onion_message::packet::OnionMessageContentsAdapter, context: Option<Vec<u8>>, responder: Option<lightning::onion_message::messenger::Responder>) -> Option<(crate::lightning::onion_message::packet::OnionMessageContentsAdapter, lightning::onion_message::messenger::ResponseInstruction)> {
		let mut ret = self.0.inner.handle_custom_message(message.inner, context.map(|inner_ret| inner_ret), responder.map(|inner_ret| std::sync::Arc::new(crate::lightning::onion_message::messenger::Responder { inner: std::sync::RwLock::new(inner_ret) })));
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; (crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: tuple_conv_val.a }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })
	}
	fn read_custom_message<R: lightning::io::Read>(&self, message_type: u64, buffer: &mut R) -> Result<Option<crate::lightning::onion_message::packet::OnionMessageContentsAdapter>, lightning::ln::msgs::DecodeError> {
		let mut ret = self.0.inner.read_custom_message(message_type, { let mut buf = Vec::new(); let _ = buffer.read_to_limit(&mut buf, u64::MAX); buf });
		match ret {
			Ok(res) => Ok(res.map(|inner_arg| crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: inner_arg })),
			Err(e) => Err(e.into_native()),
		}
	}
	fn release_pending_custom_messages(&self) -> Vec<(crate::lightning::onion_message::packet::OnionMessageContentsAdapter, lightning::onion_message::messenger::MessageSendInstructions)> {
		let mut ret = self.0.inner.release_pending_custom_messages();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: tuple_conv_val.a }, tuple_conv_val.b.into_native()) }).collect()
	}
}

/// A processed incoming onion message, containing either a Forward (another onion message)
/// or a Receive payload with decrypted contents.
#[derive(Clone, uniffi::Enum)]
pub enum PeeledOnion {
	/// Forwarded onion, with the next node id and a new onion
	Forward(crate::lightning::blinded_path::message::NextMessageHop, std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>),
	/// Received offers onion message, with decrypted contents, context, and reply path
	Offers(crate::lightning::onion_message::offers::OffersMessage, Option<crate::lightning::blinded_path::message::OffersContext>, Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>),
	/// Received async payments onion message, with decrypted contents, context, and reply path
	AsyncPayments(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage, crate::lightning::blinded_path::message::AsyncPaymentsContext, Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>),
	/// Received DNS resolver onion message, with decrypted contents, context, and reply path
	DNSResolver(crate::lightning::onion_message::dns_resolution::DNSResolverMessage, Option<std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>>, Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>),
	/// Received custom onion message, with decrypted contents, context, and reply path
	Custom(Option<std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>>, Option<Vec<u8>>, Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>),
}
impl PeeledOnion {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::PeeledOnion<crate::lightning::onion_message::packet::OnionMessageContentsAdapter>) -> Self {
		match native {
			lightning::onion_message::messenger::PeeledOnion::Forward(orig_a, orig_b, ..) => PeeledOnion::Forward(crate::lightning::blinded_path::message::NextMessageHop::from_native(orig_a), std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(Clone::clone(orig_b)) })),
			lightning::onion_message::messenger::PeeledOnion::Offers(orig_a, orig_b, orig_c, ..) => PeeledOnion::Offers(crate::lightning::onion_message::offers::OffersMessage::from_native(orig_a), orig_b.as_ref().map(|inner_val| crate::lightning::blinded_path::message::OffersContext::from_native(inner_val)), orig_c.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))),
			lightning::onion_message::messenger::PeeledOnion::AsyncPayments(orig_a, orig_b, orig_c, ..) => PeeledOnion::AsyncPayments(crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(orig_a), crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(orig_b), orig_c.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))),
			lightning::onion_message::messenger::PeeledOnion::DNSResolver(orig_a, orig_b, orig_c, ..) => PeeledOnion::DNSResolver(crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(orig_a), orig_b.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::DNSResolverContext { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })), orig_c.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))),
			lightning::onion_message::messenger::PeeledOnion::Custom(orig_a, orig_b, orig_c, ..) => PeeledOnion::Custom(Some(std::sync::Arc::clone(&orig_a.inner)), orig_b.as_ref().map(|inner_val| inner_val.clone()), orig_c.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PeeledOnion are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::PeeledOnion<crate::lightning::onion_message::packet::OnionMessageContentsAdapter> {
		match self {
			PeeledOnion::Forward(orig_a, orig_b) => lightning::onion_message::messenger::PeeledOnion::Forward(orig_a.into_native(), { let inner_lock = orig_b.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			PeeledOnion::Offers(orig_a, orig_b, orig_c) => lightning::onion_message::messenger::PeeledOnion::Offers(orig_a.into_native(), orig_b.map(|inner_arg| inner_arg.into_native()), orig_c.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })),
			PeeledOnion::AsyncPayments(orig_a, orig_b, orig_c) => lightning::onion_message::messenger::PeeledOnion::AsyncPayments(orig_a.into_native(), orig_b.into_native(), orig_c.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })),
			PeeledOnion::DNSResolver(orig_a, orig_b, orig_c) => lightning::onion_message::messenger::PeeledOnion::DNSResolver(orig_a.into_native(), orig_b.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), orig_c.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })),
			PeeledOnion::Custom(orig_a, orig_b, orig_c) => lightning::onion_message::messenger::PeeledOnion::Custom(crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: orig_a.unwrap_or_else(|| std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(lightning::onion_message::async_payments::ReleaseHeldHtlc {}) }) as std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>) }, orig_b.map(|inner_arg| inner_arg), orig_c.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })),
		}
	}
}

/// Creates an [`OnionMessage`] with the given `contents` for sending to the destination of
/// `path`, first calling [`Destination::resolve`] on `path.destination` with the given
/// [`ReadOnlyNetworkGraph`].
///
/// Returns the node id of the peer to send the message to, the message itself, and any addresses
/// needed to connect to the first node.
#[uniffi::export]
pub fn create_onion_message_resolving_destination(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, network_graph: std::sync::Arc<crate::lightning::routing::gossip::ReadOnlyNetworkGraph>, path: std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, contents: std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>, reply_path: Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>) -> Result<crate::tuples::TuplePublicKeyOnionMessageVecSocketAddress, crate::lightning::onion_message::messenger::SendError> {
	let view_network_graph = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*network_graph.parent);
	let mut ret = lightning::onion_message::messenger::create_onion_message_resolving_destination(&(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), &(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), &(crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }), &view_network_graph, &bitcoin::secp256k1::global::SECP256K1, { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) }, crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: contents }, reply_path.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
	match ret {
		Ok(res) => Ok({ let (orig_a, orig_b, orig_c) = res; crate::tuples::TuplePublicKeyOnionMessageVecSocketAddress { a: orig_a, b: std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(orig_b) }), c: orig_c.into_iter().map(|inner_ret| crate::lightning::ln::msgs::SocketAddress::from_native(&inner_ret)).collect(), } }),
		Err(e) => Err(crate::lightning::onion_message::messenger::SendError::from_native(&e)),
	}
}

/// Creates an [`OnionMessage`] with the given `contents` for sending to the destination of
/// `path`.
///
/// Returns the node id of the peer to send the message to, the message itself, and any addresses
/// needed to connect to the first node.
///
/// Returns [`SendError::UnresolvedIntroductionNode`] if:
/// - `destination` contains a blinded path with an [`IntroductionNode::DirectedShortChannelId`],
/// - unless it can be resolved by [`NodeIdLookUp::next_node_id`].
/// Use [`create_onion_message_resolving_destination`] instead to resolve the introduction node
/// first with a [`ReadOnlyNetworkGraph`].
#[uniffi::export]
pub fn create_onion_message(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, path: std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, contents: std::sync::Arc<dyn crate::lightning::onion_message::packet::OnionMessageContents>, reply_path: Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>) -> Result<crate::tuples::TuplePublicKeyOnionMessageVecSocketAddress, crate::lightning::onion_message::messenger::SendError> {
	let mut ret = lightning::onion_message::messenger::create_onion_message(&(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), &(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), &(crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }), &bitcoin::secp256k1::global::SECP256K1, { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) }, crate::lightning::onion_message::packet::OnionMessageContentsAdapter { inner: contents }, reply_path.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
	match ret {
		Ok(res) => Ok({ let (orig_a, orig_b, orig_c) = res; crate::tuples::TuplePublicKeyOnionMessageVecSocketAddress { a: orig_a, b: std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(orig_b) }), c: orig_c.into_iter().map(|inner_ret| crate::lightning::ln::msgs::SocketAddress::from_native(&inner_ret)).collect(), } }),
		Err(e) => Err(crate::lightning::onion_message::messenger::SendError::from_native(&e)),
	}
}

/// Decode one layer of an incoming [`OnionMessage`].
///
/// Returns either the next layer of the onion for forwarding or the decrypted content for the
/// receiver.
#[uniffi::export]
pub fn peel_onion_message(msg: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, custom_handler: std::sync::Arc<dyn crate::lightning::onion_message::messenger::CustomOnionMessageHandler>) -> Result<crate::lightning::onion_message::messenger::PeeledOnion, crate::UnitError> {
	let mut ret = lightning::onion_message::messenger::peel_onion_message(&*msg.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1, crate::lightning::sign::NodeSignerAdapter { inner: node_signer }, crate::lightning::util::logger::LoggerAdapter { inner: logger }, crate::lightning::onion_message::messenger::CustomOnionMessageHandlerAdapter { inner: custom_handler });
	match ret {
		Ok(res) => Ok(crate::lightning::onion_message::messenger::PeeledOnion::from_native(&res)),
		Err(()) => Err(crate::UnitError::Unit),
	}
}
