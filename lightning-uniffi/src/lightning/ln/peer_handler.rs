// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Top level peer message handling and socket handling logic lives here.
//!
//! Instead of actually servicing sockets ourselves we require that you implement the
//! SocketDescriptor interface and use that to receive actions which you should perform on the
//! socket, and call into PeerManager with bytes read from the socket. The PeerManager will then
//! call into the provided message handlers (probably a ChannelManager and P2PGossipSync) with
//! messages they should handle, and encoding/sending response messages.

/// A dummy struct which implements `RoutingMessageHandler` without storing any routing information
/// or doing any processing. You can provide one of these as the route_handler in a MessageHandler.
#[derive(uniffi::Object)]
pub struct IgnoringMessageHandler {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::IgnoringMessageHandler>,
}
#[uniffi::export]
impl IgnoringMessageHandler {
	/// Constructs a new IgnoringMessageHandler given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::peer_handler::IgnoringMessageHandler {
		}) }
	}
}

use crate::lightning::onion_message::offers::OffersMessageHandler;
/// IgnoringMessageHandler can be used directly anywhere an implementation of OffersMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl OffersMessageHandler for IgnoringMessageHandler {
	fn handle_message(&self, message: crate::lightning::onion_message::offers::OffersMessage, context: Option<crate::lightning::blinded_path::message::OffersContext>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOffersMessageResponseInstruction> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::handle_message(&*self.inner.read().unwrap(), message.into_native(), context.map(|inner_arg| inner_arg.into_native()), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageResponseInstruction { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn offers_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(&*self.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandler;
/// IgnoringMessageHandler can be used directly anywhere an implementation of AsyncPaymentsMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl AsyncPaymentsMessageHandler for IgnoringMessageHandler {
	fn handle_offer_paths_request(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOfferPathsResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOfferPathsResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleServeStaticInvoiceResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleServeStaticInvoiceResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_serve_static_invoice(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret
	}
	fn handle_static_invoice_persisted(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	fn handle_held_htlc_available(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleReleaseHeldHtlcResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleReleaseHeldHtlcResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_release_held_htlc(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	fn async_payments_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(&*self.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler;
/// IgnoringMessageHandler can be used directly anywhere an implementation of DNSResolverMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl DNSResolverMessageHandler for IgnoringMessageHandler {
	fn handle_dnssec_query(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleDNSResolverMessageResponseInstruction> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_query(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageResponseInstruction { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_dnssec_proof(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>) {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_proof(&*self.inner.read().unwrap(), { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	fn d_n_s_resolver_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::release_pending_messages(&*self.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageMessageSendInstructions { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::ln::msgs::BaseMessageHandler;
/// IgnoringMessageHandler can be used directly anywhere an implementation of BaseMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl BaseMessageHandler for IgnoringMessageHandler {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner.read().unwrap(), their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner.read().unwrap(), their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::LdkError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner.read().unwrap(), their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// A dummy struct which implements `ChannelMessageHandler` without having any channels.
/// You can provide one of these as the route_handler in a MessageHandler.
#[derive(uniffi::Object)]
pub struct ErroringMessageHandler {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::ErroringMessageHandler>,
}
#[uniffi::export]
impl ErroringMessageHandler {
	/// Constructs a new ErroringMessageHandler
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::ln::peer_handler::ErroringMessageHandler>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// ErroringMessageHandler can be used directly anywhere an implementation of BaseMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl BaseMessageHandler for ErroringMessageHandler {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner.read().unwrap(), their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner.read().unwrap(), their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::LdkError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner.read().unwrap(), their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// Provides references to trait impls which handle different types of messages.
///
/// Note that this object is consumed (and cannot be used again) when passed to a
/// native function taking it.
#[derive(uniffi::Object)]
pub struct MessageHandler {
	/// The underlying native Rust object, taken when consumed
	pub(crate) inner: std::sync::Mutex<Option<lightning::ln::peer_handler::MessageHandler<std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::routing::utxo::UtxoLookupAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::onion_message::offers::OffersMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>, std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>>>>,
}
#[uniffi::export]
impl MessageHandler {
	/// Constructs a new MessageHandler given each field
	#[uniffi::constructor]
	pub fn new(chan_handler: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, route_handler: std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>, onion_message_handler: std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessenger>, custom_message_handler: std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>, send_only_message_handler: std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>) -> Self {
		Self { inner: std::sync::Mutex::new(Some(lightning::ln::peer_handler::MessageHandler {
			chan_handler: std::sync::Arc::clone(&chan_handler.inner),
			route_handler: std::sync::Arc::clone(&route_handler.inner),
			onion_message_handler: std::sync::Arc::clone(&onion_message_handler.inner),
			custom_message_handler: { let _ = custom_message_handler; std::sync::Arc::new(lightning::ln::peer_handler::IgnoringMessageHandler {}) },
			send_only_message_handler: std::sync::Arc::clone(&send_only_message_handler.inner),
		})) }
	}
}

/// Provides an object which can be used to send data to and which uniquely identifies a connection
/// to a remote host. You will need to be able to generate multiple of these which meet Eq and
/// implement Hash to meet the PeerManager API.
///
/// For efficiency, [`Clone`] should be relatively cheap for this type.
///
/// Two descriptors may compare equal (by [`cmp::Eq`] and [`hash::Hash`]) as long as the original
/// has been disconnected, the [`PeerManager`] has been informed of the disconnection (either by it
/// having triggered the disconnection or a call to [`PeerManager::socket_disconnected`]), and no
/// further calls to the [`PeerManager`] related to the original socket occur. This allows you to
/// use a file descriptor for your SocketDescriptor directly, however for simplicity you may wish
/// to simply use another value which is guaranteed to be globally unique instead.
#[uniffi::export(with_foreign)]
pub trait SocketDescriptor: Send + Sync {
	/// Attempts to send some data from the given slice to the peer.
	///
	/// Returns the amount of data which was sent, possibly 0 if the socket has since disconnected.
	/// Note that in the disconnected case, [`PeerManager::socket_disconnected`] must still be
	/// called and further write attempts may occur until that time.
	///
	/// If the returned size is smaller than `data.len()`, a
	/// [`PeerManager::write_buffer_space_avail`] call must be made the next time more data can be
	/// written.
	///
	/// If `continue_read` is *not* set, further [`PeerManager::read_event`] calls should be
	/// avoided until another call is made with it set. This allows us to pause read if there are
	/// too many outgoing messages queued for a peer to avoid DoS issues where a peer fills our
	/// buffer by sending us messages that need response without reading the responses.
	///
	/// Note that calls may be made with an empty `data` to update the `continue_read` flag.
	fn send_data(&self, data: Vec<u8>, continue_read: bool) -> u64;
	/// Disconnect the socket pointed to by this SocketDescriptor.
	///
	/// You do *not* need to call [`PeerManager::socket_disconnected`] with this socket after this
	/// call (doing so is a noop).
	fn disconnect_socket(&self);
	/// Checks if two objects are equal given this object and another SocketDescriptor
	fn eq(&self, other: std::sync::Arc<dyn SocketDescriptor>) -> bool;
	/// Calculate a succinct non-cryptographic hash for the object.
	/// This is used, for example, for inclusion of this object in a hash map.
	fn hash(&self) -> u64;
}

/// A holder for a (possibly foreign-language) implementation of SocketDescriptor,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct SocketDescriptorAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SocketDescriptor>,
}
impl core::cmp::PartialEq for SocketDescriptorAdapter {
	fn eq(&self, other: &Self) -> bool { self.inner.eq(std::sync::Arc::clone(&other.inner)) }
}
impl core::cmp::Eq for SocketDescriptorAdapter {}
impl core::hash::Hash for SocketDescriptorAdapter {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) { hasher.write_u64(self.inner.hash()) }
}
impl lightning::ln::peer_handler::SocketDescriptor for SocketDescriptorAdapter {
	fn send_data(&mut self, data: &[u8], continue_read: bool) -> usize {
		let mut ret = self.inner.send_data(data.iter().map(|inner_val| *inner_val).collect(), continue_read);
		ret as usize
	}
	fn disconnect_socket(&mut self) {
		let mut ret = self.inner.disconnect_socket();
		ret
	}
}

/// Details of a connected peer as returned by [`PeerManager::list_peers`].
#[derive(uniffi::Object)]
pub struct PeerDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::PeerDetails>,
}
#[uniffi::export]
impl PeerDetails {
	/// Constructs a new PeerDetails given each field
	#[uniffi::constructor]
	pub fn new(counterparty_node_id_arg: bitcoin::secp256k1::PublicKey, socket_address_arg: Option<crate::lightning::ln::msgs::SocketAddress>, init_features_arg: std::sync::Arc<crate::lightning_types::features::InitFeatures>, is_inbound_connection_arg: bool) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: std::sync::RwLock::new(lightning::ln::peer_handler::PeerDetails {
			counterparty_node_id: counterparty_node_id_arg,
			socket_address: socket_address_arg.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).transpose()?,
			init_features: { let inner_lock = init_features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			is_inbound_connection: is_inbound_connection_arg,
		}) })
	}
	/// The node id of the peer.
	///
	/// For outbound connections, this [`PublicKey`] will be the same as the `their_node_id` parameter
	/// passed in to [`PeerManager::new_outbound_connection`].
	pub fn get_counterparty_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.counterparty_node_id;
		Clone::clone(inner_val)
	}
	/// The node id of the peer.
	///
	/// For outbound connections, this [`PublicKey`] will be the same as the `their_node_id` parameter
	/// passed in to [`PeerManager::new_outbound_connection`].
	pub fn set_counterparty_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().counterparty_node_id = val;
	}
	/// The socket address the peer provided in the initial handshake.
	///
	/// Will only be `Some` if an address had been previously provided to
	/// [`PeerManager::new_outbound_connection`] or [`PeerManager::new_inbound_connection`].
	pub fn get_socket_address(&self) -> Option<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.socket_address;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val))
	}
	/// The socket address the peer provided in the initial handshake.
	///
	/// Will only be `Some` if an address had been previously provided to
	/// [`PeerManager::new_outbound_connection`] or [`PeerManager::new_inbound_connection`].
	pub fn set_socket_address(&self, val: Option<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().socket_address = val.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).transpose()?;
		Ok(())
	}
	/// The features the peer provided in the initial handshake.
	pub fn get_init_features(&self) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.init_features;
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The features the peer provided in the initial handshake.
	pub fn set_init_features(&self, val: std::sync::Arc<crate::lightning_types::features::InitFeatures>) {
		self.inner.write().unwrap().init_features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Indicates the direction of the peer connection.
	///
	/// Will be `true` for inbound connections, and `false` for outbound connections.
	pub fn get_is_inbound_connection(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.is_inbound_connection;
		*inner_val
	}
	/// Indicates the direction of the peer connection.
	///
	/// Will be `true` for inbound connections, and `false` for outbound connections.
	pub fn set_is_inbound_connection(&self, val: bool) {
		self.inner.write().unwrap().is_inbound_connection = val;
	}
}

/// Error for PeerManager errors. If you get one of these, you must disconnect the socket and
/// generate no further read_event/write_buffer_space_avail/socket_disconnected calls for the
/// descriptor.
#[derive(uniffi::Object)]
pub struct PeerHandleError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::PeerHandleError>,
}
#[uniffi::export]
impl PeerHandleError {
	/// Constructs a new PeerHandleError given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::peer_handler::PeerHandleError {
		}) }
	}
	/// Get the string representation of a PeerHandleError
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
}

/// A PeerManager manages a set of peers, described by their [`SocketDescriptor`] and marshalls
/// socket events into messages which it passes on to its [`MessageHandler`].
///
/// Locks are taken internally, so you must never assume that reentrancy from a
/// [`SocketDescriptor`] call back into [`PeerManager`] methods will not deadlock.
///
/// Calls to [`read_event`] will decode relevant messages and pass them to the
/// [`ChannelMessageHandler`], likely doing message processing in-line. Thus, the primary form of
/// parallelism in Rust-Lightning is in calls to [`read_event`]. Note, however, that calls to any
/// [`PeerManager`] functions related to the same connection must occur only in serial, making new
/// calls only after previous ones have returned.
///
/// Rather than using a plain [`PeerManager`], it is preferable to use either a [`SimpleArcPeerManager`]
/// a [`SimpleRefPeerManager`], for conciseness. See their documentation for more details, but
/// essentially you should default to using a [`SimpleRefPeerManager`], and use a
/// [`SimpleArcPeerManager`] when you require a `PeerManager` with a static lifetime, such as when
/// you're using lightning-net-tokio.
///
/// [`read_event`]: PeerManager::read_event
#[derive(uniffi::Object)]
pub struct PeerManager {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::ln::peer_handler::PeerManager<crate::lightning::ln::peer_handler::SocketDescriptorAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::routing::utxo::UtxoLookupAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::onion_message::offers::OffersMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>>>,
}
#[uniffi::export]
impl PeerManager {
	/// Constructs a new `PeerManager` with the given message handlers.
	///
	/// `ephemeral_random_data` is used to derive per-connection ephemeral keys and must be
	/// cryptographically secure random bytes.
	///
	/// `current_time` is used as an always-increasing counter that survives across restarts and is
	/// incremented irregularly internally. In general it is best to simply use the current UNIX
	/// timestamp, however if it is not available a persistent counter that increases once per
	/// minute should suffice.
	#[uniffi::constructor]
	pub fn new(message_handler: std::sync::Arc<crate::lightning::ln::peer_handler::MessageHandler>, current_time: u32, ephemeral_random_data: Vec<u8>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::peer_handler::PeerManager<crate::lightning::ln::peer_handler::SocketDescriptorAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::routing::utxo::UtxoLookupAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<lightning::onion_message::messenger::OnionMessenger<std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::blinded_path::NodeIdLookUpAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::onion_message::offers::OffersMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandlerAdapter>, std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandlerAdapter>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<lightning::ln::peer_handler::IgnoringMessageHandler>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter, std::sync::Arc<crate::lightning::chain::FilterAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::chain::chainmonitor::PersistAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>>>::new(message_handler.inner.lock().unwrap().take().expect("MessageHandler was already moved into a consumer"), current_time, &(ephemeral_random_data.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }));
		Ok(Self { inner: std::sync::Arc::new(ret) })
	}
	/// Returns a list of [`PeerDetails`] for connected peers that have completed the initial
	/// handshake.
	pub fn list_peers(&self) -> Vec<std::sync::Arc<crate::lightning::ln::peer_handler::PeerDetails>> {
		let mut ret = self.inner.list_peers();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::peer_handler::PeerDetails { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Returns the [`PeerDetails`] of a connected peer that has completed the initial handshake.
	///
	/// Will return `None` if the peer is unknown or it hasn't completed the initial handshake.
	pub fn peer_by_node_id(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> Option<std::sync::Arc<crate::lightning::ln::peer_handler::PeerDetails>> {
		let mut ret = self.inner.peer_by_node_id(&their_node_id);
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::peer_handler::PeerDetails { inner: std::sync::RwLock::new(inner_ret) }))
	}
	/// Indicates a new outbound connection has been established to a node with the given `node_id`
	/// and an optional remote network address.
	///
	/// The remote network address adds the option to report a remote IP address back to a connecting
	/// peer using the init message.
	/// The user should pass the remote network address of the host they are connected to.
	///
	/// If an `Err` is returned here you must disconnect the connection immediately.
	///
	/// Returns a small number of bytes to send to the remote node (currently always 50).
	///
	/// Panics if descriptor is duplicative with some other descriptor which has not yet been
	/// [`socket_disconnected`].
	///
	/// [`socket_disconnected`]: PeerManager::socket_disconnected
	pub fn new_outbound_connection(&self, their_node_id: bitcoin::secp256k1::PublicKey, descriptor: std::sync::Arc<dyn crate::lightning::ln::peer_handler::SocketDescriptor>, remote_network_address: Option<crate::lightning::ln::msgs::SocketAddress>) -> Result<Vec<u8>, crate::LdkError> {
		let mut ret = self.inner.new_outbound_connection(their_node_id, crate::lightning::ln::peer_handler::SocketDescriptorAdapter { inner: descriptor }, remote_network_address.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).transpose()?);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Indicates a new inbound connection has been established to a node with an optional remote
	/// network address.
	///
	/// The remote network address adds the option to report a remote IP address back to a connecting
	/// peer using the init message.
	/// The user should pass the remote network address of the host they are connected to.
	///
	/// May refuse the connection by returning an Err, but will never write bytes to the remote end
	/// (outbound connector always speaks first). If an `Err` is returned here you must disconnect
	/// the connection immediately.
	///
	/// Panics if descriptor is duplicative with some other descriptor which has not yet been
	/// [`socket_disconnected`].
	///
	/// [`socket_disconnected`]: PeerManager::socket_disconnected
	pub fn new_inbound_connection(&self, descriptor: std::sync::Arc<dyn crate::lightning::ln::peer_handler::SocketDescriptor>, remote_network_address: Option<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.new_inbound_connection(crate::lightning::ln::peer_handler::SocketDescriptorAdapter { inner: descriptor }, remote_network_address.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).transpose()?);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Indicates that there is room to write data to the given socket descriptor.
	///
	/// May return an Err to indicate that the connection should be closed.
	///
	/// May call [`send_data`] on the descriptor passed in (or an equal descriptor) before
	/// returning. Thus, be very careful with reentrancy issues! The invariants around calling
	/// [`write_buffer_space_avail`] in case a write did not fully complete must still hold - be
	/// ready to call [`write_buffer_space_avail`] again if a write call generated here isn't
	/// sufficient!
	///
	/// [`send_data`]: SocketDescriptor::send_data
	/// [`write_buffer_space_avail`]: PeerManager::write_buffer_space_avail
	pub fn write_buffer_space_avail(&self, descriptor: std::sync::Arc<dyn crate::lightning::ln::peer_handler::SocketDescriptor>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.write_buffer_space_avail(&mut (crate::lightning::ln::peer_handler::SocketDescriptorAdapter { inner: descriptor }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Indicates that data was read from the given socket descriptor.
	///
	/// May return an Err to indicate that the connection should be closed.
	///
	/// Will *not* call back into [`send_data`] on any descriptors to avoid reentrancy complexity.
	/// Thus, however, you should call [`process_events`] after any `read_event` to generate
	/// [`send_data`] calls to handle responses. This is also important to give [`send_data`] calls
	/// a chance to pause reads if too many messages have been queued in response allowing a peer
	/// to bloat our memory.
	///
	/// In order to avoid processing too many messages at once per peer, `data` should be on the
	/// order of 4KiB.
	///
	/// [`send_data`]: SocketDescriptor::send_data
	/// [`process_events`]: PeerManager::process_events
	pub fn read_event(&self, peer_descriptor: std::sync::Arc<dyn crate::lightning::ln::peer_handler::SocketDescriptor>, data: Vec<u8>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.read_event(&mut (crate::lightning::ln::peer_handler::SocketDescriptorAdapter { inner: peer_descriptor }), &data);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Checks for any events generated by our handlers and processes them. Includes sending most
	/// response messages as well as messages generated by calls to handler functions directly (eg
	/// functions like [`ChannelManager::process_pending_htlc_forwards`] or [`send_payment`]).
	///
	/// May call [`send_data`] on [`SocketDescriptor`]s. Thus, be very careful with reentrancy
	/// issues!
	///
	/// This should be called any time we may have messages to send. It is automatically called by
	/// [`lightning-net-tokio`] after processing incoming messages, and by
	/// [`lightning-background-processor`] when channel state has changed. Therefore, If you are not
	/// using both [`lightning-net-tokio`] and [`lightning-background-processor`], you may need to call
	/// this function manually to prevent messages from being delayed.
	///
	/// Note that if there are any other calls to this function waiting on lock(s) this may return
	/// without doing any work. All available events that need handling will be handled before the
	/// other calls return.
	///
	/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
	/// [`ChannelManager::process_pending_htlc_forwards`]: crate::ln::channelmanager::ChannelManager::process_pending_htlc_forwards
	/// [`send_data`]: SocketDescriptor::send_data
	/// [`lightning-net-tokio`]: https://docs.rs/lightning-net-tokio/latest/lightning_net_tokio
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn process_events(&self) {
		let mut ret = self.inner.process_events();
		ret
	}
	/// Indicates that the given socket descriptor's connection is now closed.
	pub fn socket_disconnected(&self, descriptor: std::sync::Arc<dyn crate::lightning::ln::peer_handler::SocketDescriptor>) {
		let mut ret = self.inner.socket_disconnected(&(crate::lightning::ln::peer_handler::SocketDescriptorAdapter { inner: descriptor }));
		ret
	}
	/// Disconnect a peer given its node id.
	///
	/// If a peer is connected, this will call [`disconnect_socket`] on the descriptor for the
	/// peer. Thus, be very careful about reentrancy issues.
	///
	/// [`disconnect_socket`]: SocketDescriptor::disconnect_socket
	pub fn disconnect_by_node_id(&self, node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.disconnect_by_node_id(node_id);
		ret
	}
	/// Disconnects all currently-connected peers. This is useful on platforms where there may be
	/// an indication that TCP sockets have stalled even if we weren't around to time them out
	/// using regular ping/pongs.
	pub fn disconnect_all_peers(&self) {
		let mut ret = self.inner.disconnect_all_peers();
		ret
	}
	/// Send pings to each peer and disconnect those which did not respond to the last round of
	/// pings.
	///
	/// This may be called on any timescale you want, however, roughly once every ten seconds is
	/// preferred. The call rate determines both how often we send a ping to our peers and how much
	/// time they have to respond before we disconnect them.
	///
	/// May call [`send_data`] on all [`SocketDescriptor`]s. Thus, be very careful with reentrancy
	/// issues!
	///
	/// [`send_data`]: SocketDescriptor::send_data
	pub fn timer_tick_occurred(&self) {
		let mut ret = self.inner.timer_tick_occurred();
		ret
	}
	/// Generates a signed node_announcement from the given arguments, sending it to all connected
	/// peers. Note that peers will likely ignore this message unless we have at least one public
	/// channel which has at least six confirmations on-chain.
	///
	/// `rgb` is a node \"color\" and `alias` is a printable human-readable string to describe this
	/// node to humans. They carry no in-protocol meaning.
	///
	/// `addresses` represent the set (possibly empty) of socket addresses on which this node
	/// accepts incoming connections. These will be included in the node_announcement, publicly
	/// tying these addresses together and to this node. If you wish to preserve user privacy,
	/// addresses should likely contain only Tor Onion addresses.
	///
	/// Panics if `addresses` is absurdly large (more than 100).
	///
	/// [`get_and_clear_pending_msg_events`]: BaseMessageHandler::get_and_clear_pending_msg_events
	pub fn broadcast_node_announcement(&self, rgb: Vec<u8>, alias: Vec<u8>, addresses: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.broadcast_node_announcement(rgb.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?, alias.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?, addresses.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?);
		let _ = ret;
		Ok(())
	}
}
