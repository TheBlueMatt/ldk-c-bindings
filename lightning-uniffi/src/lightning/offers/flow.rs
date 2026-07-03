// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Provides data structures and functions for creating and managing Offers messages,
//! facilitating communication, and handling BOLT12 messages and payments.

/// A BOLT12 offers code and flow utility provider, which facilitates
/// BOLT12 builder generation and onion message handling.
///
/// [`OffersMessageFlow`] is parameterized by a [`MessageRouter`], which is responsible
/// for finding message paths when initiating and retrying onion messages.
#[derive(uniffi::Object)]
pub struct OffersMessageFlow {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::offers::flow::OffersMessageFlow<std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl OffersMessageFlow {
	/// Creates a new [`OffersMessageFlow`]
	#[uniffi::constructor]
	pub fn new(chain_hash: bitcoin::constants::ChainHash, best_block: std::sync::Arc<crate::lightning::chain::BestBlock>, our_network_pubkey: bitcoin::secp256k1::PublicKey, current_timestamp: u32, inbound_payment_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, receive_auth_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::offers::flow::OffersMessageFlow<std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::new(chain_hash, { let inner_lock = best_block.inner.read().unwrap(); Clone::clone(&*inner_lock) }, our_network_pubkey, current_timestamp, { let inner_lock = inbound_payment_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = receive_auth_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }));
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Sets the [`BlindedMessagePath`]s that we will use as an async recipient to interactively build
	/// [`Offer`]s with a static invoice server, so the server can serve [`StaticInvoice`]s to payers
	/// on our behalf when we're offline.
	///
	/// This method will also send out messages initiating async offer creation to the static invoice
	/// server, if any peers are connected.
	///
	/// This method only needs to be called once when the server first takes on the recipient as a
	/// client, or when the paths change, e.g. if the paths are set to expire at a particular time.
	pub fn set_paths_to_static_invoice_server(&self, paths_to_static_invoice_server: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.set_paths_to_static_invoice_server(paths_to_static_invoice_server.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Notifies the [`OffersMessageFlow`] that a new block has been observed.
	///
	/// This allows the flow to keep in sync with the latest block timestamp,
	/// which may be used for time-sensitive operations.
	///
	/// Must be called whenever a new chain tip becomes available. May be skipped
	/// for intermediary blocks.
	pub fn best_block_updated(&self, header: bitcoin::block::Header, height: u32) {
		let mut ret = self.inner.best_block_updated(&header, height);
		ret
	}
	/// [`BlindedMessagePath`]s for an async recipient to communicate with this node and interactively
	/// build [`Offer`]s and [`StaticInvoice`]s for receiving async payments.
	///
	/// If `relative_expiry` is unset, the [`BlindedMessagePath`]s will never expire.
	///
	/// Returns the paths that the recipient should be configured with via
	/// [`Self::set_paths_to_static_invoice_server`].
	///
	/// Errors if blinded path creation fails or the provided `recipient_id` is larger than 1KiB.
	pub fn blinded_paths_for_async_recipient(&self, recipient_id: Vec<u8>, relative_expiry: Option<std::time::Duration>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = self.inner.blinded_paths_for_async_recipient(recipient_id, relative_expiry.map(|inner_arg| inner_arg), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Verifies an [`InvoiceRequest`] using the provided [`OffersContext`] or the [`InvoiceRequest::metadata`].
	///
	/// - If an [`OffersContext::InvoiceRequest`] with a `nonce` is provided, verification is performed using recipient context data.
	/// - If no context is provided but the [`InvoiceRequest`] contains [`Offer`] metadata, verification is performed using that metadata.
	/// - If neither is available, verification fails.
	///
	/// # Errors
	///
	/// Returns an error if:
	/// - Both [`OffersContext`] and [`InvoiceRequest`] metadata are absent or invalid.
	/// - The verification process (via recipient context data or metadata) fails.
	pub fn verify_invoice_request(&self, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, context: Option<crate::lightning::blinded_path::message::OffersContext>) -> Result<crate::lightning::offers::flow::InvreqResponseInstructions, crate::LdkError> {
		let mut ret = self.inner.verify_invoice_request({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.map(|inner_arg| inner_arg.into_native()));
		match ret {
			Ok(res) => Ok(crate::lightning::offers::flow::InvreqResponseInstructions::from_native(&res)),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Verifies the provided [`AsyncPaymentsContext`] for an inbound [`HeldHtlcAvailable`] message.
	///
	/// Because blinded path contexts are verified as a part of onion message processing, this only
	/// validates that the context is not yet expired based on `path_absolute_expiry`.
	///
	/// # Errors
	///
	/// Returns `Err(())` if:
	/// - The inbound payment context has expired.
	pub fn verify_inbound_async_payment_context(&self, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.verify_inbound_async_payment_context(context.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a response for the provided [`VerifiedInvoiceRequest`].
	///
	/// A response can be either an [`OffersMessage::Invoice`] with additional [`MessageContext`],
	/// or an [`OffersMessage::InvoiceError`], depending on the [`InvoiceRequest`].
	///
	/// An [`OffersMessage::InvoiceError`] will be generated if:
	/// - We fail to generate valid payment paths to include in the [`Bolt12Invoice`].
	/// - We fail to generate a valid signed [`Bolt12Invoice`] for the [`InvoiceRequest`].
	pub fn create_response_for_invoice_request(&self, signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, router: std::sync::Arc<dyn crate::lightning::routing::router::Router>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::VerifiedInvoiceRequest>, amount_msats: u64, payment_hash: lightning_types::payment::PaymentHash, payment_secret: lightning_types::payment::PaymentSecret, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>) -> crate::tuples::TupleOffersMessageOptionMessageContext {
		let mut ret = self.inner.create_response_for_invoice_request(&(std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: signer })), &(std::sync::Arc::new(crate::lightning::routing::router::RouterAdapter { inner: router })), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) }, amount_msats, payment_hash, payment_secret, usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		{ let (orig_a, orig_b) = ret; crate::tuples::TupleOffersMessageOptionMessageContext { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: orig_b.map(|inner_ret| crate::lightning::blinded_path::message::MessageContext::from_native(&inner_ret)), } }
	}
	/// Enqueues the created [`InvoiceRequest`] to be sent to the counterparty.
	///
	/// # Payment
	///
	/// The provided `payment_id` is used to create a unique [`MessageContext`] for the
	/// blinded paths sent to the counterparty. This allows them to respond with an invoice,
	/// over those blinded paths, which can be verified against the intended outbound payment,
	/// ensuring the invoice corresponds to a payment we actually want to make.
	///
	/// # Nonce
	/// The nonce is used to create a unique [`MessageContext`] for the reply paths.
	/// These will be used to verify the corresponding [`Bolt12Invoice`] when it is received.
	///
	/// Note: The provided [`Nonce`] MUST be the same as the [`Nonce`] used for creating the
	/// [`InvoiceRequest`] to ensure correct verification of the corresponding [`Bolt12Invoice`].
	///
	/// See [`OffersMessageFlow::create_invoice_request_builder`] for more details.
	///
	/// # Peers
	///
	/// The user must provide a list of [`MessageForwardNode`] that will be used to generate
	/// valid reply paths for the counterparty to send back the corresponding [`Bolt12Invoice`]
	/// or [`InvoiceError`].
	///
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_invoice_request(&self, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, payment_id: lightning::ln::channelmanager::PaymentId, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.enqueue_invoice_request({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_id, { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Enqueues the created [`Bolt12Invoice`] corresponding to a [`Refund`] to be sent
	/// to the counterparty.
	///
	/// # Peers
	///
	/// The user must provide a list of [`MessageForwardNode`] that will be used to generate valid
	/// reply paths for the counterparty to send back the corresponding [`InvoiceError`] if we fail
	/// to create blinded reply paths
	///
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, refund: std::sync::Arc<crate::lightning::offers::refund::Refund>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.enqueue_invoice({ let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &*refund.inner.read().unwrap(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Forwards a [`StaticInvoice`] over the provided [`Responder`] in response to an
	/// [`InvoiceRequest`] that we as a static invoice server received on behalf of an often-offline
	/// recipient.
	pub fn enqueue_static_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.enqueue_static_invoice({ let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Forwards an [`InvoiceRequest`] to the specified [`BlindedMessagePath`]. If we receive an
	/// invoice request as a static invoice server on behalf of an often-offline recipient this
	/// can be used to forward the request to give the recipient a chance to provide an
	/// invoice if the recipient is online. The reply_path [`Responder`] provided is the path to
	/// the sender where the recipient can send the invoice.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
	/// [`Responder`]: crate::onion_message::messenger::Responder
	pub fn enqueue_invoice_request_to_forward(&self, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, destination: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>, reply_path: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) {
		let mut ret = self.inner.enqueue_invoice_request_to_forward({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = destination.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = reply_path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Enqueues `held_htlc_available` onion messages to be sent to the payee via the reply paths
	/// contained within the provided [`StaticInvoice`].
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_held_htlc_available(&self, invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, reply_path_params: crate::lightning::offers::flow::HeldHtlcReplyPath) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.enqueue_held_htlc_available(&*invoice.inner.read().unwrap(), reply_path_params.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// If we are holding an HTLC on behalf of an often-offline sender, this method allows us to
	/// create a path for the sender to use as the reply path when they send the recipient a
	/// [`HeldHtlcAvailable`] onion message, so the recipient's [`ReleaseHeldHtlc`] response will be
	/// received to our node.
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	pub fn path_for_release_held_htlc(&self, intercept_id: lightning::ln::channelmanager::InterceptId, prev_outbound_scid_alias: u64, htlc_id: u64, entropy: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath> {
		let mut ret = self.inner.path_for_release_held_htlc(intercept_id, prev_outbound_scid_alias, htlc_id, std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy }));
		std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(ret) })
	}
	/// Enqueues the created [`DNSSECQuery`] to be sent to the counterparty.
	///
	/// # Peers
	///
	/// The user must provide a list of [`MessageForwardNode`] that will be used to generate
	/// valid reply paths for the counterparty to send back the corresponding response for
	/// the [`DNSSECQuery`] message.
	///
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_dns_onion_message(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>, dns_resolvers: Vec<crate::lightning::onion_message::messenger::Destination>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.enqueue_dns_onion_message({ let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, dns_resolvers.into_iter().map(|inner_arg| inner_arg.into_native()).collect(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets the enqueued [`OffersMessage`] with their corresponding [`MessageSendInstructions`].
	pub fn release_pending_offers_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
		let mut ret = self.inner.release_pending_offers_messages();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
	/// Gets the enqueued [`AsyncPaymentsMessage`] with their corresponding [`MessageSendInstructions`].
	pub fn release_pending_async_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
		let mut ret = self.inner.release_pending_async_messages();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
	/// Gets the enqueued [`DNSResolverMessage`] with their corresponding [`MessageSendInstructions`].
	pub fn release_pending_dns_messages(&self) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions> {
		let mut ret = self.inner.release_pending_dns_messages();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageMessageSendInstructions { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
	/// Retrieve an [`Offer`] for receiving async payments as an often-offline recipient. Will only
	/// return an offer if [`Self::set_paths_to_static_invoice_server`] was called and we succeeded in
	/// interactively building a [`StaticInvoice`] with the static invoice server.
	///
	/// Returns the requested offer as well as a bool indicating whether the cache needs to be
	/// persisted using [`Self::writeable_async_receive_offer_cache`].
	pub fn get_async_receive_offer(&self) -> Result<crate::tuples::TupleOfferBool, crate::LdkError> {
		let mut ret = self.inner.get_async_receive_offer();
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleOfferBool { a: std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sends out [`OfferPathsRequest`] and [`ServeStaticInvoice`] onion messages if we are an
	/// often-offline recipient and are configured to interactively build offers and static invoices
	/// with a static invoice server.
	///
	/// # Usage
	///
	/// This method should be called on peer connection and once per minute or so, to keep the offers
	/// cache updated. When calling this method once per minute, SHOULD set `timer_tick_occurred` so
	/// the cache can self-regulate the number of messages sent out.
	///
	/// Errors if we failed to create blinded reply paths when sending an [`OfferPathsRequest`] message.
	pub fn check_refresh_async_receive_offer_cache(&self, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, entropy: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, router: std::sync::Arc<dyn crate::lightning::routing::router::Router>, timer_tick_occurred: bool) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.check_refresh_async_receive_offer_cache(peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy }), std::sync::Arc::new(crate::lightning::routing::router::RouterAdapter { inner: router }), timer_tick_occurred);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Handles an incoming [`OfferPathsRequest`] onion message from an often-offline recipient who
	/// wants us (the static invoice server) to serve [`StaticInvoice`]s to payers on their behalf.
	/// Sends out [`OfferPaths`] onion messages in response.
	pub fn handle_offer_paths_request(&self, request: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Option<crate::tuples::TupleOfferPathsMessageContext> {
		let mut ret = self.inner.handle_offer_paths_request(&*request.inner.read().unwrap(), context.into_native(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOfferPathsMessageContext { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(orig_a) }), b: crate::lightning::blinded_path::message::MessageContext::from_native(&orig_b), } })
	}
	/// Handles an incoming [`OfferPaths`] message from the static invoice server, sending out
	/// [`ServeStaticInvoice`] onion messages in response if we've built a new async receive offer and
	/// need the corresponding [`StaticInvoice`] to be persisted by the static invoice server.
	///
	/// Returns `None` if we have enough offers cached already, verification of `message` fails, or we
	/// fail to create blinded paths.
	pub fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, entropy: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, router: std::sync::Arc<dyn crate::lightning::routing::router::Router>) -> Option<crate::tuples::TupleServeStaticInvoiceMessageContext> {
		let mut ret = self.inner.handle_offer_paths({ let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), { let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy }), std::sync::Arc::new(crate::lightning::routing::router::RouterAdapter { inner: router }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleServeStaticInvoiceMessageContext { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(orig_a) }), b: crate::lightning::blinded_path::message::MessageContext::from_native(&orig_b), } })
	}
	/// Verifies an incoming [`ServeStaticInvoice`] onion message from an often-offline recipient who
	/// wants us as a static invoice server to serve the [`ServeStaticInvoice::invoice`] to payers on
	/// their behalf.
	///
	/// On success, returns `(recipient_id, invoice_slot)` for use in persisting and later retrieving
	/// the static invoice from the database.
	///
	/// Errors if the [`ServeStaticInvoice::invoice`] is expired or larger than
	/// [`MAX_STATIC_INVOICE_SIZE_BYTES`].
	///
	/// [`ServeStaticInvoice::invoice`]: crate::onion_message::async_payments::ServeStaticInvoice::invoice
	pub fn verify_serve_static_invoice_message(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> Result<crate::tuples::TupleBytesU16, crate::LdkError> {
		let mut ret = self.inner.verify_serve_static_invoice_message(&*message.inner.read().unwrap(), context.into_native());
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleBytesU16 { a: orig_a, b: orig_b, } }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Indicates that a [`ServeStaticInvoice::invoice`] has been persisted and is ready to be served
	/// to payers on behalf of an often-offline recipient. This method must be called after persisting
	/// a [`StaticInvoice`] to confirm to the recipient that their corresponding [`Offer`] is ready to
	/// receive async payments.
	pub fn static_invoice_persisted(&self, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) {
		let mut ret = self.inner.static_invoice_persisted({ let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Handles an incoming [`StaticInvoicePersisted`] onion message from the static invoice server.
	/// Returns a bool indicating whether the async receive offer cache needs to be re-persisted using
	/// [`Self::writeable_async_receive_offer_cache`].
	///
	/// [`StaticInvoicePersisted`]: crate::onion_message::async_payments::StaticInvoicePersisted
	pub fn handle_static_invoice_persisted(&self, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> bool {
		let mut ret = self.inner.handle_static_invoice_persisted(context.into_native());
		ret
	}
	/// Get the encoded [`AsyncReceiveOfferCache`] for persistence.
	pub fn writeable_async_receive_offer_cache(&self) -> Vec<u8> {
		let mut ret = self.inner.writeable_async_receive_offer_cache();
		ret
	}
}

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
			lightning::offers::flow::InvreqResponseInstructions::SendInvoice(orig_a, ..) => InvreqResponseInstructions::SendInvoice(std::sync::Arc::new(crate::lightning::offers::invoice_request::VerifiedInvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, .. } => InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				invoice_request: std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(invoice_request)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InvreqResponseInstructions are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::flow::InvreqResponseInstructions {
		match self {
			InvreqResponseInstructions::SendInvoice(orig_a) => lightning::offers::flow::InvreqResponseInstructions::SendInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, } => lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				invoice_request: { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) },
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
				peers: peers.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::MessageForwardNode { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
			},
			lightning::offers::flow::HeldHtlcReplyPath::ToCounterparty { path, .. } => HeldHtlcReplyPath::ToCounterparty {
				path: std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(path)) }),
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
				peers: peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			},
			HeldHtlcReplyPath::ToCounterparty { path, } => lightning::offers::flow::HeldHtlcReplyPath::ToCounterparty {
				path: { let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}
