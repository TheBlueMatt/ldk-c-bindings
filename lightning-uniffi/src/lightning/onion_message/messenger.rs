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
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>,
}
#[uniffi::export]
impl OnionMessenger {
	/// Constructs a new `OnionMessenger` to send, forward, and delegate received onion messages to
	/// their respective handlers.
	#[uniffi::constructor]
	pub fn new(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, offers_handler: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, async_payments_handler: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, dns_resolver: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, custom_handler: std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>) -> Self {
		let mut ret = <lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>::new(std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), std::sync::Arc::new(crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }), std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }), std::sync::Arc::clone(&offers_handler.inner), std::sync::Arc::clone(&async_payments_handler.inner), std::sync::Arc::clone(&dns_resolver.inner), { let _ = custom_handler; std::sync::Arc::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Similar to [`Self::new`], but rather than dropping onion messages that are
	/// intended to be forwarded to offline peers, we will intercept them for
	/// later forwarding.
	///
	/// Interception flow:
	/// 1. If an onion message for an offline peer is received, `OnionMessenger` will
	///    generate an [`Event::OnionMessageIntercepted`]. Event handlers can
	///    then choose to persist this onion message for later forwarding, or drop
	///    it.
	/// 2. When the offline peer later comes back online, `OnionMessenger` will
	///    generate an [`Event::OnionMessagePeerConnected`]. Event handlers will
	///    then fetch all previously intercepted onion messages for this peer.
	/// 3. Once the stored onion messages are fetched, they can finally be
	///    forwarded to the now-online peer via [`Self::forward_onion_message`].
	///
	/// # Note
	///
	/// LDK will not rate limit how many [`Event::OnionMessageIntercepted`]s
	/// are generated, so it is the caller's responsibility to limit how many
	/// onion messages are persisted and only persist onion messages for relevant
	/// peers.
	#[uniffi::constructor]
	pub fn new_with_offline_peer_interception(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, offers_handler: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, async_payments_handler: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, dns_resolver: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, custom_handler: std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>) -> Self {
		let mut ret = <lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<lightning::sign::InMemorySigner, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>::new_with_offline_peer_interception(std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), std::sync::Arc::new(crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup }), std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }), std::sync::Arc::clone(&offers_handler.inner), std::sync::Arc::clone(&async_payments_handler.inner), std::sync::Arc::clone(&dns_resolver.inner), { let _ = custom_handler; std::sync::Arc::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Forwards an [`OnionMessage`] to `peer_node_id`. Useful if we initialized
	/// the [`OnionMessenger`] with [`Self::new_with_offline_peer_interception`]
	/// and want to forward a previously intercepted onion message to a peer that
	/// has just come online.
	pub fn forward_onion_message(&self, message: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>, peer_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.forward_onion_message({ let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &peer_node_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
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
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(ret) })
	}
}

use crate::lightning::events::EventsProvider;
/// OnionMessenger can be used directly anywhere an implementation of EventsProvider is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EventsProvider for OnionMessenger {
	fn process_pending_events(&self, handler: std::sync::Arc<dyn crate::lightning::events::EventHandler>) {
		let mut ret = lightning::events::EventsProvider::process_pending_events(&*self.inner, std::sync::Arc::new(crate::lightning::events::EventHandlerAdapter { inner: handler }));
		ret
	}
}

/// The `Responder` struct creates an appropriate [`ResponseInstruction`] for responding to a
/// message.
#[derive(uniffi::Object)]
pub struct Responder {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::Responder>,
}
#[uniffi::export]
impl Responder {
	/// Serialize the Responder object into a byte array which can be read by Responder::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Responder from a byte array, created by Responder::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::messenger::Responder as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Responder { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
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
	pub fn respond_with_reply_path(&self, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>) -> std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.respond_with_reply_path({ let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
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
	/// Converts this [`ResponseInstruction`] into a [`MessageSendInstructions`] so that it can be
	/// used to send the response via a normal message sending method.
	pub fn into_instructions(&self) -> std::sync::Arc<crate::lightning::onion_message::messenger::MessageSendInstructions> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_instructions();
		std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageSendInstructions { inner: std::sync::RwLock::new(ret) })
	}
}

/// Instructions for how and where to send a message.
#[derive(uniffi::Object)]
pub struct MessageSendInstructions {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::MessageSendInstructions>,
}
#[uniffi::export]
impl MessageSendInstructions {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::onion_message::messenger::MessageSendInstructions::WithSpecifiedReplyPath { .. } => "WithSpecifiedReplyPath".to_owned(),
			lightning::onion_message::messenger::MessageSendInstructions::WithReplyPath { .. } => "WithReplyPath".to_owned(),
			lightning::onion_message::messenger::MessageSendInstructions::WithoutReplyPath { .. } => "WithoutReplyPath".to_owned(),
			lightning::onion_message::messenger::MessageSendInstructions::ForReply { .. } => "ForReply".to_owned(),
			lightning::onion_message::messenger::MessageSendInstructions::ForwardedMessage { .. } => "ForwardedMessage".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the destination of a WithSpecifiedReplyPath, or None for other variants
	pub fn with_specified_reply_path_destination(&self) -> Option<crate::lightning::onion_message::messenger::Destination> {
		if let lightning::onion_message::messenger::MessageSendInstructions::WithSpecifiedReplyPath { destination, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::onion_message::messenger::Destination::from_native(destination))
		} else { None }
	}
	/// Returns the reply_path of a WithSpecifiedReplyPath, or None for other variants
	pub fn with_specified_reply_path_reply_path(&self) -> Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		if let lightning::onion_message::messenger::MessageSendInstructions::WithSpecifiedReplyPath { reply_path, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(reply_path)) }))
		} else { None }
	}
	/// Returns the destination of a WithReplyPath, or None for other variants
	pub fn with_reply_path_destination(&self) -> Option<crate::lightning::onion_message::messenger::Destination> {
		if let lightning::onion_message::messenger::MessageSendInstructions::WithReplyPath { destination, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::onion_message::messenger::Destination::from_native(destination))
		} else { None }
	}
	/// Returns the context of a WithReplyPath, or None for other variants
	pub fn with_reply_path_context(&self) -> Option<std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>> {
		if let lightning::onion_message::messenger::MessageSendInstructions::WithReplyPath { context, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::blinded_path::message::MessageContext { inner: std::sync::RwLock::new(Clone::clone(context)) }))
		} else { None }
	}
	/// Returns the destination of a WithoutReplyPath, or None for other variants
	pub fn without_reply_path_destination(&self) -> Option<crate::lightning::onion_message::messenger::Destination> {
		if let lightning::onion_message::messenger::MessageSendInstructions::WithoutReplyPath { destination, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::onion_message::messenger::Destination::from_native(destination))
		} else { None }
	}
	/// Returns the instructions of a ForReply, or None for other variants
	pub fn for_reply_instructions(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>> {
		if let lightning::onion_message::messenger::MessageSendInstructions::ForReply { instructions, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(Clone::clone(instructions)) }))
		} else { None }
	}
	/// Returns the destination of a ForwardedMessage, or None for other variants
	pub fn forwarded_message_destination(&self) -> Option<crate::lightning::onion_message::messenger::Destination> {
		if let lightning::onion_message::messenger::MessageSendInstructions::ForwardedMessage { destination, .. } = &*self.inner.read().unwrap() {
			Some(crate::lightning::onion_message::messenger::Destination::from_native(destination))
		} else { None }
	}
	/// Returns the reply_path of a ForwardedMessage, or None for other variants
	pub fn forwarded_message_reply_path(&self) -> Option<Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>> {
		if let lightning::onion_message::messenger::MessageSendInstructions::ForwardedMessage { reply_path, .. } = &*self.inner.read().unwrap() {
			Some(reply_path.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
}

/// A trait defining behavior for routing an [`OnionMessage`].
#[uniffi::export(with_foreign)]
pub trait MessageRouter: Send + Sync {
	/// Returns a route for sending an [`OnionMessage`] to the given [`Destination`].
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError>;
	/// Creates [`BlindedMessagePath`]s to the `recipient` node. The nodes in `peers` are assumed to
	/// be direct peers with the `recipient`.
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of MessageRouter,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct MessageRouterAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn MessageRouter>,
}
impl lightning::onion_message::messenger::MessageRouter for MessageRouterAdapter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: lightning::onion_message::messenger::Destination) -> Result<lightning::onion_message::messenger::OnionMessagePath, ()> {
		let mut ret = self.inner.find_path(sender, peers.into_iter().map(|inner_ret| inner_ret).collect(), crate::lightning::onion_message::messenger::Destination::from_native(&destination));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(_) => Err(()),
		}
	}
	fn create_blinded_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, context: lightning::blinded_path::message::MessageContext, peers: Vec<lightning::blinded_path::message::MessageForwardNode>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::message::BlindedMessagePath>, ()> {
		let mut ret = self.inner.create_blinded_paths(recipient, std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(local_node_receive_key) }), std::sync::Arc::new(crate::lightning::blinded_path::message::MessageContext { inner: std::sync::RwLock::new(context) }), peers.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::MessageForwardNode { inner: std::sync::RwLock::new(inner_ret) })).collect());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(_) => Err(()),
		}
	}
}

/// A [`MessageRouter`] that can only route to a directly connected [`Destination`].
///
/// [`DefaultMessageRouter`] constructs compact [`BlindedMessagePath`]s on a best-effort basis.
/// That is, if appropriate SCID information is available for the intermediate peers, it will
/// default to creating compact paths.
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
/// message, and thus an `Err` is returned.
#[derive(uniffi::Object)]
pub struct DefaultMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>,
}
#[uniffi::export]
impl DefaultMessageRouter {
	/// Creates a [`DefaultMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>::new(std::sync::Arc::clone(&network_graph.inner), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// DefaultMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for DefaultMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// This message router is similar to [`DefaultMessageRouter`], but it always creates
/// full-length blinded paths, using the peer's [`NodeId`].
///
/// This message router can only route to a directly connected [`Destination`].
///
/// # Privacy
///
/// Creating [`BlindedMessagePath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// message, and thus an `Err` is returned.
#[derive(uniffi::Object)]
pub struct NodeIdMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>,
}
#[uniffi::export]
impl NodeIdMessageRouter {
	/// Creates a [`NodeIdMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>::new(std::sync::Arc::clone(&network_graph.inner), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// NodeIdMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for NodeIdMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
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

/// NullMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for NullMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner.read().unwrap(), sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner.read().unwrap(), recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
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
	pub fn new(intermediate_nodes_arg: Vec<bitcoin::secp256k1::PublicKey>, destination_arg: crate::lightning::onion_message::messenger::Destination, first_node_addresses_arg: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: std::sync::RwLock::new(lightning::onion_message::messenger::OnionMessagePath {
			intermediate_nodes: intermediate_nodes_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			destination: destination_arg.into_native(),
			first_node_addresses: first_node_addresses_arg.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?,
		}) })
	}
	/// Nodes on the path between the sender and the destination.
	pub fn get_intermediate_nodes(&self) -> Vec<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.intermediate_nodes;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Nodes on the path between the sender and the destination.
	pub fn set_intermediate_nodes(&self, val: Vec<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().intermediate_nodes = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// The recipient of the message.
	pub fn get_destination(&self) -> crate::lightning::onion_message::messenger::Destination {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.destination;
		crate::lightning::onion_message::messenger::Destination::from_native(inner_val)
	}
	/// The recipient of the message.
	pub fn set_destination(&self, val: crate::lightning::onion_message::messenger::Destination) {
		self.inner.write().unwrap().destination = val.into_native();
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	pub fn get_first_node_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.first_node_addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	pub fn set_first_node_addresses(&self, val: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().first_node_addresses = val.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?;
		Ok(())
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
#[derive(uniffi::Object)]
pub struct SendError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::SendError>,
}
#[uniffi::export]
impl SendError {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::onion_message::messenger::SendError::Secp256k1(..) => "Secp256k1".to_owned(),
			lightning::onion_message::messenger::SendError::TooBigPacket => "TooBigPacket".to_owned(),
			lightning::onion_message::messenger::SendError::TooFewBlindedHops => "TooFewBlindedHops".to_owned(),
			lightning::onion_message::messenger::SendError::InvalidFirstHop(..) => "InvalidFirstHop".to_owned(),
			lightning::onion_message::messenger::SendError::PathNotFound => "PathNotFound".to_owned(),
			lightning::onion_message::messenger::SendError::InvalidMessage => "InvalidMessage".to_owned(),
			lightning::onion_message::messenger::SendError::BufferFull => "BufferFull".to_owned(),
			lightning::onion_message::messenger::SendError::GetNodeIdFailed => "GetNodeIdFailed".to_owned(),
			lightning::onion_message::messenger::SendError::UnresolvedIntroductionNode => "UnresolvedIntroductionNode".to_owned(),
			lightning::onion_message::messenger::SendError::BlindedPathAdvanceFailed => "BlindedPathAdvanceFailed".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a InvalidFirstHop, or None for other variants
	pub fn invalid_first_hop_a(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::onion_message::messenger::SendError::InvalidFirstHop(a, ..) = &*self.inner.read().unwrap() {
			Some(Clone::clone(a))
		} else { None }
	}
}
