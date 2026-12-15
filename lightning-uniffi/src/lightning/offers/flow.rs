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
///
/// An OffersMessageFlow keeps the trait implementations it is given alive for as long as it holds
/// them. An implementation given to an OffersMessageFlow must not, in turn, keep that
/// OffersMessageFlow alive - directly or through other objects: neither would ever be freed. An
/// implementation which needs the OffersMessageFlow holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object)]
pub struct OffersMessageFlow {
	/// The underlying native Rust object, shared with the views borrowing from it. It cannot
	/// be copied, so what mutates this object needs the value to itself: it panics while a
	/// view of this object is alive (see `crate::write_unshared`)
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>>,
}
#[uniffi::export]
impl OffersMessageFlow {
	/// Creates a new [`OffersMessageFlow`]
	///
	/// The returned OffersMessageFlow keeps the implementations passed as `message_router` and `logger`
	/// alive for as long as it holds them.
	#[uniffi::constructor]
	pub fn new(chain_hash: bitcoin::constants::ChainHash, best_block: std::sync::Arc<crate::lightning::chain::BlockLocator>, our_network_pubkey: bitcoin::secp256k1::PublicKey, current_timestamp: u32, inbound_payment_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, receive_auth_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, message_router: std::sync::Arc<crate::lightning::onion_message::messenger::AnyMessageRouter>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Self {
		let mut ret = <lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>::new(chain_hash, { let inner_lock = best_block.inner.read().unwrap(); Clone::clone(&*inner_lock) }, our_network_pubkey, current_timestamp, { let inner_lock = inbound_payment_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = receive_auth_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, Clone::clone(&**bitcoin::secp256k1::global::SECP256K1), Clone::clone(&*message_router), Clone::clone(&*logger));
		Self { inner: std::sync::RwLock::new(std::sync::Arc::new(ret)) }
	}
	/// If we are an async recipient, on startup we'll interactively build offers and static invoices
	/// with an always-online node that will serve static invoices on our behalf. Once the offer is
	/// built and the static invoice is confirmed as persisted by the server, the underlying
	/// [`AsyncReceiveOfferCache`] should be persisted using
	/// [`Self::writeable_async_receive_offer_cache`] so we remember the offers we've built.
	pub fn with_async_payments_offers_cache(&self, async_receive_offer_cache: std::sync::Arc<crate::lightning::offers::async_receive_offer_cache::AsyncReceiveOfferCache>) {
		let moved_async_receive_offer_cache: lightning::offers::async_receive_offer_cache::AsyncReceiveOfferCache = async_receive_offer_cache.inner.write().unwrap().take().expect("AsyncReceiveOfferCache was consumed by an earlier call and can no longer be used");
		let mut this_guard = crate::write_unshared(&self.inner, "OffersMessageFlow");
		let mut this_lock = &mut *this_guard;
		let mut ret = this_lock.with_async_payments_offers_cache(moved_async_receive_offer_cache);
		ret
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
	pub fn set_paths_to_static_invoice_server(&self, paths_to_static_invoice_server: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.set_paths_to_static_invoice_server(paths_to_static_invoice_server.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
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
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.best_block_updated(&header, height);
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
	pub fn blinded_paths_for_async_recipient(&self, recipient_id: Vec<u8>, relative_expiry: Option<std::time::Duration>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.blinded_paths_for_async_recipient(recipient_id, relative_expiry.map(|inner_arg| inner_arg), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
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
	pub fn verify_invoice_request(&self, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, context: Option<crate::lightning::blinded_path::message::OffersContext>) -> Result<crate::lightning::offers::flow::InvreqResponseInstructions, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_invoice_request({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&**inner_lock) }, context.map(|inner_arg| inner_arg.into_native()));
		match ret {
			Ok(res) => Ok(crate::lightning::offers::flow::InvreqResponseInstructions::from_native(&res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Verifies a [`Bolt12Invoice`] using the invoice's payer metadata, returning the
	/// corresponding [`PaymentId`] if successful.
	///
	/// - If an [`OffersContext::OutboundPaymentForOffer`] or
	///   [`OffersContext::OutboundPaymentForRefund`] is provided, the extracted [`PaymentId`] must
	///   also match the context's `payment_id`.
	/// - If no context is provided, the invoice must correspond to a [`Refund`] without blinded
	///   paths.
	/// - If neither condition is met, verification fails.
	///
	/// Verification also fails if the invoice is for a chain other than the one we operate on.
	pub fn verify_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, context: Option<crate::lightning::blinded_path::message::OffersContext>) -> Result<lightning::ln::channelmanager::PaymentId, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_bolt12_invoice(&*invoice.inner.read().unwrap(), context.map(|inner_arg| inner_arg.into_native()).as_ref());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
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
	pub fn verify_inbound_async_payment_context(&self, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_inbound_async_payment_context(context.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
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
	/// See [`OffersMessageFlow::create_invoice_request_builder`] for more details.
	///
	/// # Peers
	///
	/// The user must provide a list of [`MessageForwardNode`] that will be used to generate
	/// valid reply paths for the counterparty to send back the corresponding [`Bolt12Invoice`]
	/// or [`InvoiceError`].
	///
	/// [`InvoiceError`]: crate::offers::invoice_error::InvoiceError
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_invoice_request(&self, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, payment_id: lightning::ln::channelmanager::PaymentId, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.enqueue_invoice_request({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&**inner_lock) }, payment_id, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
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
	/// [`InvoiceError`]: crate::offers::invoice_error::InvoiceError
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, refund: std::sync::Arc<crate::lightning::offers::refund::Refund>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.enqueue_invoice({ let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &**refund.inner.read().unwrap(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Forwards a [`StaticInvoice`] over the provided [`Responder`] in response to an
	/// [`InvoiceRequest`] that we as a static invoice server received on behalf of an often-offline
	/// recipient.
	pub fn enqueue_static_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.enqueue_static_invoice({ let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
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
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.enqueue_invoice_request_to_forward({ let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&**inner_lock) }, { let inner_lock = destination.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = reply_path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Enqueues `held_htlc_available` onion messages to be sent to the payee via the reply paths
	/// contained within the provided [`StaticInvoice`].
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
	pub fn enqueue_held_htlc_available(&self, invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, reply_path_params: crate::lightning::offers::flow::HeldHtlcReplyPath) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.enqueue_held_htlc_available(&*invoice.inner.read().unwrap(), reply_path_params.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// If we are holding an HTLC on behalf of an often-offline sender, this method allows us to
	/// create a path for the sender to use as the reply path when they send the recipient a
	/// [`HeldHtlcAvailable`] onion message, so the recipient's [`ReleaseHeldHtlc`] response will be
	/// received to our node.
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	pub fn path_for_release_held_htlc(&self, intercept_id: lightning::ln::channelmanager::InterceptId, prev_outbound_scid_alias: u64, htlc_id: u64, entropy: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.path_for_release_held_htlc(intercept_id, prev_outbound_scid_alias, htlc_id, Clone::clone(&*entropy));
		std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the enqueued [`OffersMessage`] with their corresponding [`MessageSendInstructions`].
	pub fn release_pending_offers_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.release_pending_offers_messages();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
	/// Gets the enqueued [`AsyncPaymentsMessage`] with their corresponding [`MessageSendInstructions`].
	pub fn release_pending_async_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.release_pending_async_messages();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
	/// Retrieve an [`Offer`] for receiving async payments as an often-offline recipient. Will only
	/// return an offer if [`Self::set_paths_to_static_invoice_server`] was called and we succeeded in
	/// interactively building a [`StaticInvoice`] with the static invoice server.
	///
	/// Returns the requested offer as well as a bool indicating whether the cache needs to be
	/// persisted using [`Self::writeable_async_receive_offer_cache`].
	pub fn get_async_receive_offer(&self) -> Result<crate::tuples::TupleOfferBool, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_async_receive_offer();
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleOfferBool { a: std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(std::sync::Arc::new(orig_a)) }), b: orig_b, } }),
			Err(()) => Err(crate::UnitError::Unit),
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
	pub fn check_refresh_async_receive_offer_cache(&self, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, router: std::sync::Arc<crate::lightning::routing::router::AnyRouter>, timer_tick_occurred: bool) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.check_refresh_async_receive_offer_cache(peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), Clone::clone(&*router), timer_tick_occurred);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Handles an incoming [`OfferPathsRequest`] onion message from an often-offline recipient who
	/// wants us (the static invoice server) to serve [`StaticInvoice`]s to payers on their behalf.
	/// Sends out [`OfferPaths`] onion messages in response.
	pub fn handle_offer_paths_request(&self, request: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Option<crate::tuples::TupleOfferPathsMessageContext> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.handle_offer_paths_request(&*request.inner.read().unwrap(), context.into_native(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOfferPathsMessageContext { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(orig_a) }), b: crate::lightning::blinded_path::message::MessageContext::from_native(&orig_b), } })
	}
	/// Handles an incoming [`OfferPaths`] message from the static invoice server, sending out
	/// [`ServeStaticInvoice`] onion messages in response if we've built a new async receive offer and
	/// need the corresponding [`StaticInvoice`] to be persisted by the static invoice server.
	///
	/// Returns `None` if we have enough offers cached already, verification of `message` fails, or we
	/// fail to create blinded paths.
	pub fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, entropy: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, router: std::sync::Arc<crate::lightning::routing::router::AnyRouter>) -> Option<crate::tuples::TupleServeStaticInvoiceMessageContext> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.handle_offer_paths({ let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), { let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), Clone::clone(&*entropy), Clone::clone(&*router));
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
	pub fn verify_serve_static_invoice_message(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> Result<crate::tuples::TupleBytesU16, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_serve_static_invoice_message(&*message.inner.read().unwrap(), context.into_native());
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleBytesU16 { a: orig_a, b: orig_b, } }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Indicates that a [`ServeStaticInvoice::invoice`] has been persisted and is ready to be served
	/// to payers on behalf of an often-offline recipient. This method must be called after persisting
	/// a [`StaticInvoice`] to confirm to the recipient that their corresponding [`Offer`] is ready to
	/// receive async payments.
	pub fn static_invoice_persisted(&self, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.static_invoice_persisted({ let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Handles an incoming [`StaticInvoicePersisted`] onion message from the static invoice server.
	/// Returns a bool indicating whether the async receive offer cache needs to be re-persisted using
	/// [`Self::writeable_async_receive_offer_cache`].
	///
	/// [`StaticInvoicePersisted`]: crate::onion_message::async_payments::StaticInvoicePersisted
	pub fn handle_static_invoice_persisted(&self, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.handle_static_invoice_persisted(context.into_native());
		ret
	}
	/// Get the encoded [`AsyncReceiveOfferCache`] for persistence.
	pub fn writeable_async_receive_offer_cache(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.writeable_async_receive_offer_cache();
		ret
	}
	/// Creates an [`OfferBuilder`] such that the [`Offer`] it builds is recognized by the
	/// [`OffersMessageFlow`], and any corresponding [`InvoiceRequest`] can be verified using
	/// [`Self::verify_invoice_request`].
	///
	/// # Privacy
	///
	/// Uses [`MessageRouter`] provided at construction to construct a [`BlindedMessagePath`] for
	/// the offer. See the documentation of the selected [`MessageRouter`] for details on how it
	/// selects blinded paths including privacy implications and reliability tradeoffs.
	///
	/// Also uses a derived signing pubkey in the offer for recipient privacy.
	///
	/// # Limitations
	///
	/// If [`DefaultMessageRouter`] is used to parameterize the [`OffersMessageFlow`], a direct
	/// connection to the introduction node in the responding [`InvoiceRequest`]'s reply path is
	/// required. See the [`DefaultMessageRouter`] documentation for more details.
	///
	/// # Errors
	///
	/// Returns an error if the parameterized [`Router`] is unable to create a blinded path for the offer.
	///
	/// [`DefaultMessageRouter`]: crate::onion_message::messenger::DefaultMessageRouter
	///
	/// The returned OfferBuilderDerivedMetadata is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_offer_builder(&self, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<std::sync::Arc<crate::lightning::offers::offer::OfferBuilderDerivedMetadata>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::offer::OfferBuilderDerivedMetadataLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_offer_builder(Clone::clone(&*entropy_source), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::offer::OfferBuilderDerivedMetadata { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Same as [`Self::create_offer_builder`], but allows specifying a custom [`MessageRouter`]
	/// instead of using the one provided via the [`OffersMessageFlow`] parameterization.
	///
	/// This gives users full control over how the [`BlindedMessagePath`] is constructed,
	/// including the option to omit it entirely.
	///
	/// See [`Self::create_offer_builder`] for more details on usage.
	///
	/// The returned OfferBuilderDerivedMetadata is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_offer_builder_using_router(&self, router: std::sync::Arc<crate::lightning::onion_message::messenger::AnyMessageRouter>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<std::sync::Arc<crate::lightning::offers::offer::OfferBuilderDerivedMetadata>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::offer::OfferBuilderDerivedMetadataLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_offer_builder_using_router(Clone::clone(&*router), Clone::clone(&*entropy_source), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::offer::OfferBuilderDerivedMetadata { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Create an offer for receiving async payments as an often-offline recipient.
	///
	/// Because we may be offline when the payer attempts to request an invoice, you MUST:
	/// 1. Provide at least 1 [`BlindedMessagePath`] terminating at an always-online node that will
	///    serve the [`StaticInvoice`] created from this offer on our behalf.
	/// 2. Use [`Self::create_static_invoice_builder`] to create a [`StaticInvoice`] from this
	///    [`Offer`] plus the returned [`Nonce`], and provide the static invoice to the
	///    aforementioned always-online node.
	///
	/// The returned OfferBuilderDerivedMetadata is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_async_receive_offer_builder(&self, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, message_paths_to_always_online_node: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>) -> Result<crate::tuples::TupleOfferBuilderDerivedMetadataNonce, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::offer::OfferBuilderDerivedMetadataLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_async_receive_offer_builder(Clone::clone(&*entropy_source), message_paths_to_always_online_node.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret { Ok(view_val) => { let (view_elem_a, view_elem_b) = view_val; let view_rest = (std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: std::sync::RwLock::new(view_elem_b) }),); match Ok::<_, core::convert::Infallible>((view_elem_a, ())) { Ok((view_guard, view_extra)) => Ok((view_guard, (view_rest, view_extra))), Err(view_fail) => Err((view_rest, view_fail)) } }.map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::offer::OfferBuilderDerivedMetadata { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| { let (view_rest, view_res) = match view_res { Ok((view_obj, (view_rest, view_extra))) => (view_rest, Ok((view_obj, view_extra))), Err((view_rest, view_fail)) => (view_rest, Err(view_fail)) }; let view_inner = match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }; crate::tuples::TupleOfferBuilderDerivedMetadataNonce { a: view_inner, b: view_rest.0, } })
	}
	/// Creates an [`OfferBuilder`] such that the [`Offer`] it builds is recognized by any
	/// [`OffersMessageFlow`] using the same [`ExpandedKey`] (provided in the constructor as
	/// `inbound_payment_key`), and any corresponding [`InvoiceRequest`] can be verified using
	/// [`Self::verify_invoice_request`].
	///
	/// See [`Self::create_offer_builder`] for more details on privacy and limitations.
	///
	/// [`ExpandedKey`]: inbound_payment::ExpandedKey
	///
	/// The returned OfferBuilderDerivedMetadata is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_phantom_offer_builder(&self, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, per_node_peers: Vec<crate::tuples::TuplePublicKeyVecMessageForwardNode>, path_count_limit: u64) -> Result<std::sync::Arc<crate::lightning::offers::offer::OfferBuilderDerivedMetadata>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::offer::OfferBuilderDerivedMetadataLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_phantom_offer_builder(Clone::clone(&*entropy_source), per_node_peers.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()) }).collect(), path_count_limit as usize);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::offer::OfferBuilderDerivedMetadata { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates a [`RefundBuilder`] such that the [`Refund`] it builds is recognized by the
	/// [`OffersMessageFlow`], and any corresponding [`Bolt12Invoice`] received for the refund
	/// can be verified using [`Self::verify_bolt12_invoice`].
	///
	/// # Privacy
	///
	/// Uses [`MessageRouter`] provided at construction to construct a [`BlindedMessagePath`] for
	/// the refund. See the documentation of the selected [`MessageRouter`] for details on how it
	/// selects blinded paths including privacy implications and reliability tradeoffs.
	///
	/// The builder will have the provided expiration set. Any changes to the expiration on the
	/// returned builder will not be honored by [`OffersMessageFlow`]. For non-`std`, the highest seen
	/// block time minus two hours is used for the current time when determining if the refund has
	/// expired.
	///
	/// The refund can be revoked by the user prior to receiving the invoice.
	/// If abandoned, or if an invoice is not received before expiration, the payment will fail
	/// with an [`Event::PaymentFailed`].
	///
	/// If `max_total_routing_fee_msat` is not specified, the default from
	/// [`RouteParameters::from_payment_params_and_value`] is applied.
	///
	/// Also uses a derived payer id in the refund for payer privacy.
	///
	/// # Errors
	///
	/// Returns an error if:
	/// - A duplicate `payment_id` is provided, given the caveats in the aforementioned link.
	/// - `amount_msats` is invalid, or
	///
	/// (documentation truncated - see the rust-lightning documentation)
	///
	/// The returned RefundBuilderAll is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_refund_builder(&self, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, amount_msats: u64, absolute_expiry: std::time::Duration, payment_id: lightning::ln::channelmanager::PaymentId, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<std::sync::Arc<crate::lightning::offers::refund::RefundBuilderAll>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::refund::RefundBuilderAllLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_refund_builder(Clone::clone(&*entropy_source), amount_msats, absolute_expiry, payment_id, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::refund::RefundBuilderAll { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Same as [`Self::create_refund_builder`] but allows specifying a custom [`MessageRouter`]
	/// instead of using the one provided via the [`OffersMessageFlow`] parameterization.
	///
	/// This gives users full control over how the [`BlindedMessagePath`] is constructed,
	/// including the option to omit it entirely.
	///
	/// See [`Self::create_refund_builder`] for more details on usage.
	///
	/// # Errors
	///
	/// In addition to the errors documented in [`Self::create_refund_builder`], this method will
	/// return an error if the provided [`MessageRouter`] fails to construct a valid
	/// [`BlindedMessagePath`] for the refund.
	///
	/// [`Refund`]: crate::offers::refund::Refund
	/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`Event::PaymentFailed`]: crate::events::Event::PaymentFailed
	/// [`RouteParameters::from_payment_params_and_value`]: crate::routing::router::RouteParameters::from_payment_params_and_value
	///
	/// The returned RefundBuilderAll is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn create_refund_builder_using_router(&self, router: std::sync::Arc<crate::lightning::onion_message::messenger::AnyMessageRouter>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, amount_msats: u64, absolute_expiry: std::time::Duration, payment_id: lightning::ln::channelmanager::PaymentId, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<std::sync::Arc<crate::lightning::offers::refund::RefundBuilderAll>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::refund::RefundBuilderAllLifetime>::try_new(view_owner, |view_this: &lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>| {
			let mut ret = view_this.create_refund_builder_using_router(Clone::clone(&*router), Clone::clone(&*entropy_source), amount_msats, absolute_expiry, payment_id, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::refund::RefundBuilderAll { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceRequestBuilder`] such that the [`InvoiceRequest`] it builds is recognized
	/// by the [`OffersMessageFlow`], and any corresponding [`Bolt12Invoice`] received in response
	/// can be verified using [`Self::verify_bolt12_invoice`].
	///
	/// # Nonce
	/// The nonce is used to create a unique [`InvoiceRequest::payer_metadata`] for the invoice request.
	/// These will be used to verify the corresponding [`Bolt12Invoice`] when it is received.
	///
	/// The returned InvoiceRequestBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	/// It borrows from `offer` as well, as passed: it keeps that alive like this object, and
	/// later changes to it do not show through either.
	pub fn create_invoice_request_builder(&self, offer: std::sync::Arc<crate::lightning::offers::offer::Offer>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_id: lightning::ln::channelmanager::PaymentId) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner_0 = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_owner_1 = std::sync::Arc::clone(&*offer.inner.read().unwrap());
		let view_owner = std::sync::Arc::new((view_owner_0, view_owner_1));
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice_request::InvoiceRequestBuilderLifetime>::try_new(view_owner, |view_owners: &(std::sync::Arc<lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning::offers::offer::Offer>)| {
			let view_this = &*view_owners.0;
			let mut ret = view_this.create_invoice_request_builder(&*view_owners.1, { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_id);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequestBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates a [`StaticInvoiceBuilder`] from the corresponding [`Offer`] and [`Nonce`] that were
	/// created via [`Self::create_async_receive_offer_builder`].
	///
	/// The returned StaticInvoiceBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	/// It borrows from `offer` as well, as passed: it keeps that alive like this object, and
	/// later changes to it do not show through either.
	pub fn create_static_invoice_builder(&self, router: std::sync::Arc<crate::lightning::routing::router::AnyRouter>, offer: std::sync::Arc<crate::lightning::offers::offer::Offer>, offer_nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_secret: lightning_types::payment::PaymentSecret, relative_expiry_secs: u32, usable_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, payment_metadata: Option<std::collections::HashMap<u64, Vec<u8>>>) -> Result<std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoiceBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner_0 = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_owner_1 = std::sync::Arc::clone(&*offer.inner.read().unwrap());
		let view_owner = std::sync::Arc::new((view_owner_0, view_owner_1));
		let view_res = crate::OwnedGuard::<crate::lightning::offers::static_invoice::StaticInvoiceBuilderLifetime>::try_new(view_owner, |view_owners: &(std::sync::Arc<lightning::offers::flow::OffersMessageFlow<crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning::offers::offer::Offer>)| {
			let view_this = &*view_owners.0;
			let mut ret = view_this.create_static_invoice_builder(&(Clone::clone(&*router)), &*view_owners.1, { let inner_lock = offer_nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_secret, relative_expiry_secs, usable_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_metadata.map(|inner_arg| inner_arg.into_iter().map(|(map_key, map_val)| (map_key, map_val)).collect()));
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoiceBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

/// Instructions for how to respond to an `InvoiceRequest`.
#[derive(Clone, uniffi::Enum)]
pub enum InvreqResponseInstructions {
	/// We are the recipient of this payment, and a [`Bolt12Invoice`] should be sent in response to
	/// the invoice request since it is now verified.
	SendInvoice(crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer),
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
			lightning::offers::flow::InvreqResponseInstructions::SendInvoice(orig_a, ..) => InvreqResponseInstructions::SendInvoice(crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::from_native(orig_a)),
			lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, .. } => InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				invoice_request: std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(invoice_request))) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InvreqResponseInstructions are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::flow::InvreqResponseInstructions {
		match self {
			InvreqResponseInstructions::SendInvoice(orig_a) => lightning::offers::flow::InvreqResponseInstructions::SendInvoice(orig_a.into_native()),
			InvreqResponseInstructions::SendStaticInvoice { recipient_id, invoice_slot, invoice_request, } => lightning::offers::flow::InvreqResponseInstructions::SendStaticInvoice {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				invoice_request: { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&**inner_lock) },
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

/// The maximum size of a received [`StaticInvoice`] before we'll fail verification in
/// [`OffersMessageFlow::verify_serve_static_invoice_message].
///
/// (The native constant `lightning::offers::flow::MAX_STATIC_INVOICE_SIZE_BYTES`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_static_invoice_size_bytes() -> u64 {
	let mut ret = lightning::offers::flow::MAX_STATIC_INVOICE_SIZE_BYTES;
	ret as u64
}
