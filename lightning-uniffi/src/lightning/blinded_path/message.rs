// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and methods for constructing [`BlindedMessagePath`]s to send a message over.

/// A blinded path to be used for sending or receiving a message, hiding the identity of the
/// recipient.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct BlindedMessagePath {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::message::BlindedMessagePath>,
}
impl core::fmt::Debug for BlindedMessagePath {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for BlindedMessagePath {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for BlindedMessagePath {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl BlindedMessagePath {
	/// Serialize the BlindedMessagePath object into a byte array which can be read by BlindedMessagePath::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedMessagePath from a byte array, created by BlindedMessagePath::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::blinded_path::message::BlindedMessagePath as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this BlindedMessagePath: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a one-hop blinded path for a message.
	///
	/// `compact_padding` selects between space-inefficient padding which better hides contents and
	/// a space-constrained padding which does very little to hide the contents, especially for the
	/// last hop. It should only be set when the blinded path needs to be as compact as possible.
	#[uniffi::constructor]
	pub fn one_hop(recipient_node_id: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, compact_padding: bool, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Self {
		let mut ret = <lightning::blinded_path::message::BlindedMessagePath>::one_hop(recipient_node_id, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), compact_padding, Clone::clone(&*entropy_source), &bitcoin::secp256k1::global::SECP256K1);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a path for an onion message, to be forwarded along `node_pks`.
	///
	/// `compact_padding` selects between space-inefficient padding which better hides contents and
	/// a space-constrained padding which does very little to hide the contents, especially for the
	/// last hop. It should only be set when the blinded path needs to be as compact as possible.
	#[uniffi::constructor]
	pub fn new(intermediate_nodes: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, recipient_node_id: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, compact_padding: bool, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Self {
		let mut ret = <lightning::blinded_path::message::BlindedMessagePath>::new(&intermediate_nodes.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()[..], recipient_node_id, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), compact_padding, Clone::clone(&*entropy_source), &bitcoin::secp256k1::global::SECP256K1);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Same as [`BlindedMessagePath::new`], but allows specifying a number of dummy hops.
	///
	/// `compact_padding` selects between space-inefficient padding which better hides contents and
	/// a space-constrained padding which does very little to hide the contents, especially for the
	/// last hop. It should only be set when the blinded path needs to be as compact as possible.
	///
	/// Note: At most [`MAX_DUMMY_HOPS_COUNT`] dummy hops can be added to the blinded path.
	#[uniffi::constructor]
	pub fn new_with_dummy_hops(intermediate_nodes: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>, recipient_node_id: bitcoin::secp256k1::PublicKey, dummy_hop_count: u64, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: crate::lightning::blinded_path::message::MessageContext, compact_padding: bool, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Self {
		let mut ret = <lightning::blinded_path::message::BlindedMessagePath>::new_with_dummy_hops(&intermediate_nodes.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()[..], recipient_node_id, dummy_hop_count as usize, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), compact_padding, Clone::clone(&*entropy_source), &bitcoin::secp256k1::global::SECP256K1);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Attempts to a use a compact representation for the [`IntroductionNode`] by using a directed
	/// short channel id from a channel in `network_graph` leading to the introduction node.
	///
	/// While this may result in a smaller encoding, there is a trade off in that the path may
	/// become invalid if the channel is closed or hasn't been propagated via gossip. Therefore,
	/// calling this may not be suitable for long-lived blinded paths.
	pub fn use_compact_introduction_node(&self, network_graph: std::sync::Arc<crate::lightning::routing::gossip::ReadOnlyNetworkGraph>) {
		let view_network_graph = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>::read_only(&*network_graph.parent);
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.use_compact_introduction_node(&view_network_graph);
		ret
	}
	/// Returns the introduction [`NodeId`] of the blinded path, if it is publicly reachable (i.e.,
	/// it is found in the network graph).
	///
	/// The returned value is a copy: changing it does not change this BlindedMessagePath.
	pub fn public_introduction_node_id(&self, network_graph: std::sync::Arc<crate::lightning::routing::gossip::ReadOnlyNetworkGraph>) -> Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>> {
		let view_network_graph = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>::read_only(&*network_graph.parent);
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.public_introduction_node_id(&view_network_graph);
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The [`IntroductionNode`] of the blinded path.
	pub fn introduction_node(&self) -> crate::lightning::blinded_path::IntroductionNode {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.introduction_node();
		crate::lightning::blinded_path::IntroductionNode::from_native(ret)
	}
	/// Used by the [`IntroductionNode`] to decrypt its [`encrypted_payload`] to forward the message.
	///
	/// [`encrypted_payload`]: BlindedHop::encrypted_payload
	pub fn blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.blinding_point();
		ret
	}
	/// The [`BlindedHop`]s within the blinded path.
	///
	/// The returned value is a copy: changing it does not change this BlindedMessagePath.
	pub fn blinded_hops(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.blinded_hops();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::BlindedHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Advance the blinded onion message path by one hop, making the second hop into the new
	/// introduction node.
	///
	/// Will only modify `self` when returning `Ok`.
	pub fn advance_path_by_one(&self, node_signer: std::sync::Arc<crate::lightning::sign::AnyNodeSigner>, node_id_lookup: std::sync::Arc<crate::lightning::blinded_path::AnyNodeIdLookUp>) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.advance_path_by_one(&(Clone::clone(&*node_signer)), &(Clone::clone(&*node_id_lookup)), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates a new [`BlindedMessagePath`] from its constituent parts.
	///
	/// Useful when you need to reconstruct a blinded path from previously serialized components.
	///
	/// Parameters:
	/// * `introduction_node_id`: The public key of the introduction node in the path
	/// * `blinding_point`: The public key used for blinding the path
	/// * `blinded_hops`: The encrypted routing information for each hop in the path
	#[uniffi::constructor]
	pub fn from_blinded_path(introduction_node_id: bitcoin::secp256k1::PublicKey, blinding_point: bitcoin::secp256k1::PublicKey, blinded_hops: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>) -> Self {
		let mut ret = <lightning::blinded_path::message::BlindedMessagePath>::from_blinded_path(introduction_node_id, blinding_point, blinded_hops.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// The next hop to forward an onion message along its path.
///
/// Note that payment blinded paths always specify their next hop using an explicit node id.
#[derive(Clone, uniffi::Enum)]
pub enum NextMessageHop {
	/// The node id of the next hop.
	NodeId(bitcoin::secp256k1::PublicKey),
	/// The short channel id leading to the next hop.
	ShortChannelId(u64),
}
impl NextMessageHop {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::message::NextMessageHop) -> Self {
		match native {
			lightning::blinded_path::message::NextMessageHop::NodeId(orig_a, ..) => NextMessageHop::NodeId(Clone::clone(orig_a)),
			lightning::blinded_path::message::NextMessageHop::ShortChannelId(orig_a, ..) => NextMessageHop::ShortChannelId(*orig_a),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NextMessageHop are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::message::NextMessageHop {
		match self {
			NextMessageHop::NodeId(orig_a) => lightning::blinded_path::message::NextMessageHop::NodeId(orig_a),
			NextMessageHop::ShortChannelId(orig_a) => lightning::blinded_path::message::NextMessageHop::ShortChannelId(orig_a),
		}
	}
}

/// Serialize the NextMessageHop into a byte array which can be read by next_message_hop_read
#[uniffi::export]
pub fn next_message_hop_write(obj: crate::lightning::blinded_path::message::NextMessageHop) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a NextMessageHop from a byte array, created by next_message_hop_write
#[uniffi::export]
pub fn next_message_hop_read(ser: Vec<u8>) -> Result<crate::lightning::blinded_path::message::NextMessageHop, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::blinded_path::message::NextMessageHop as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::blinded_path::message::NextMessageHop::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// An intermediate node, and possibly a short channel id leading to the next node.
///
/// Note:
/// [`MessageForwardNode`] must represent a node that supports [`supports_onion_messages`]
/// in order to be included in valid blinded paths for onion messaging.
///
/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct MessageForwardNode {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::message::MessageForwardNode>,
}
impl core::fmt::Debug for MessageForwardNode {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for MessageForwardNode {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for MessageForwardNode {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl MessageForwardNode {
	/// Constructs a new MessageForwardNode given each field
	#[uniffi::constructor]
	pub fn new(node_id_arg: bitcoin::secp256k1::PublicKey, short_channel_id_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::message::MessageForwardNode {
			node_id: node_id_arg,
			short_channel_id: short_channel_id_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// This node's pubkey.
	pub fn get_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id;
		Clone::clone(inner_val)
	}
	/// This node's pubkey.
	pub fn set_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().node_id = val;
	}
	/// The channel between `node_id` and the next hop. If set, the constructed [`BlindedHop`]'s
	/// `encrypted_payload` will use this instead of the next [`MessageForwardNode::node_id`] for a
	/// more compact representation.
	pub fn get_short_channel_id(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The channel between `node_id` and the next hop. If set, the constructed [`BlindedHop`]'s
	/// `encrypted_payload` will use this instead of the next [`MessageForwardNode::node_id`] for a
	/// more compact representation.
	pub fn set_short_channel_id(&self, val: Option<u64>) {
		self.inner.write().unwrap().short_channel_id = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this MessageForwardNode: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Additional data included by the recipient in a [`BlindedMessagePath`].
///
/// This data is encrypted by the recipient and will be given to the corresponding message handler
/// when handling a message sent over the [`BlindedMessagePath`]. The recipient can use this data to
/// authenticate the message or for further processing if needed.
#[derive(Clone, uniffi::Enum)]
pub enum MessageContext {
	/// Context specific to an [`OffersMessage`].
	///
	/// [`OffersMessage`]: crate::onion_message::offers::OffersMessage
	Offers(crate::lightning::blinded_path::message::OffersContext),
	/// Context specific to an [`AsyncPaymentsMessage`].
	///
	/// [`AsyncPaymentsMessage`]: crate::onion_message::async_payments::AsyncPaymentsMessage
	AsyncPayments(crate::lightning::blinded_path::message::AsyncPaymentsContext),
	/// Represents a context for a blinded path used in a reply path when requesting a DNSSEC proof
	/// in a [`DNSResolverMessage`].
	///
	/// [`DNSResolverMessage`]: crate::onion_message::dns_resolution::DNSResolverMessage
	DNSResolver(std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>),
	/// Context specific to a [`CustomOnionMessageHandler::CustomMessage`].
	///
	/// [`CustomOnionMessageHandler::CustomMessage`]: crate::onion_message::messenger::CustomOnionMessageHandler::CustomMessage
	Custom(Vec<u8>),
}
impl MessageContext {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::message::MessageContext) -> Self {
		match native {
			lightning::blinded_path::message::MessageContext::Offers(orig_a, ..) => MessageContext::Offers(crate::lightning::blinded_path::message::OffersContext::from_native(orig_a)),
			lightning::blinded_path::message::MessageContext::AsyncPayments(orig_a, ..) => MessageContext::AsyncPayments(crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(orig_a)),
			lightning::blinded_path::message::MessageContext::DNSResolver(orig_a, ..) => MessageContext::DNSResolver(std::sync::Arc::new(crate::lightning::blinded_path::message::DNSResolverContext { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::blinded_path::message::MessageContext::Custom(orig_a, ..) => MessageContext::Custom(orig_a.clone()),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MessageContext are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::message::MessageContext {
		match self {
			MessageContext::Offers(orig_a) => lightning::blinded_path::message::MessageContext::Offers(orig_a.into_native()),
			MessageContext::AsyncPayments(orig_a) => lightning::blinded_path::message::MessageContext::AsyncPayments(orig_a.into_native()),
			MessageContext::DNSResolver(orig_a) => lightning::blinded_path::message::MessageContext::DNSResolver({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			MessageContext::Custom(orig_a) => lightning::blinded_path::message::MessageContext::Custom(orig_a),
		}
	}
}

/// Serialize the MessageContext into a byte array which can be read by message_context_read
#[uniffi::export]
pub fn message_context_write(obj: crate::lightning::blinded_path::message::MessageContext) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a MessageContext from a byte array, created by message_context_write
#[uniffi::export]
pub fn message_context_read(ser: Vec<u8>) -> Result<crate::lightning::blinded_path::message::MessageContext, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::blinded_path::message::MessageContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::blinded_path::message::MessageContext::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Contains data specific to an [`OffersMessage`].
///
/// [`OffersMessage`]: crate::onion_message::offers::OffersMessage
#[derive(Clone, uniffi::Enum)]
pub enum OffersContext {
	/// Context used by a [`BlindedMessagePath`] within an [`Offer`].
	///
	/// This variant is intended to be received when handling an [`InvoiceRequest`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	InvoiceRequest {
		/// A nonce used for authenticating that an [`InvoiceRequest`] is for a valid [`Offer`] and
		/// for deriving the offer's signing keys.
		///
		/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
		/// [`Offer`]: crate::offers::offer::Offer
		nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>,
		/// Additional data about this payment which is not used in LDK and can be used for any
		/// purpose.
		///
		/// This is analogous to the BOLT 11 [`RecipientOnionFields::payment_metadata`] (which is
		/// provided to payers via [`Bolt11Invoice::payment_metadata`]) and can be used any time data
		/// needs to be \"stored\" by a payment recipient for their own internal use, provided back to
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_metadata: Option<std::collections::HashMap<u64, Vec<u8>>>,
	},
	/// Context used by a [`BlindedMessagePath`] within the [`Offer`] of an async recipient.
	///
	/// This variant is received by the static invoice server when handling an [`InvoiceRequest`] on
	/// behalf of said async recipient.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	StaticInvoiceRequested {
		/// An identifier for the async recipient for whom we as a static invoice server are serving
		/// [`StaticInvoice`]s. Used paired with the
		/// [`OffersContext::StaticInvoiceRequested::invoice_slot`] when looking up a corresponding
		/// [`StaticInvoice`] to return to the payer if the recipient is offline. This id was previously
		///
		/// (documentation truncated - see the rust-lightning documentation)
		recipient_id: Vec<u8>,
		/// The slot number for a specific [`StaticInvoice`] that the recipient previously
		/// requested be served on their behalf. Useful when paired with the
		/// [`OffersContext::StaticInvoiceRequested::recipient_id`] to pull that specific invoice from
		/// the database when payers send an [`InvoiceRequest`]. This id was previously
		///
		/// (documentation truncated - see the rust-lightning documentation)
		invoice_slot: u16,
		/// The time as duration since the Unix epoch at which this path expires and messages sent over
		/// it should be ignored.
		///
		/// Useful to timeout async recipients that are no longer supported as clients.
		path_absolute_expiry: std::time::Duration,
	},
	/// Context used by a [`BlindedMessagePath`] within a [`Refund`].
	///
	/// This variant is intended to be received when handling a [`Bolt12Invoice`] or an
	/// [`InvoiceError`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceError`]: crate::offers::invoice_error::InvoiceError
	OutboundPaymentForRefund {
		/// Payment ID used when creating a [`Refund`].
		///
		/// When a [`Bolt12Invoice`] is received, the payment id recovered from its payer metadata
		/// must equal this one, confirming the invoice arrived over the blinded path included in the
		/// refund for this payment. Without that check, an attacker holding that path could deliver
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_id: lightning::ln::channelmanager::PaymentId,
	},
	/// Context used by a [`BlindedMessagePath`] as a reply path for an [`InvoiceRequest`].
	///
	/// This variant is intended to be received when handling a [`Bolt12Invoice`] or an
	/// [`InvoiceError`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceError`]: crate::offers::invoice_error::InvoiceError
	OutboundPaymentForOffer {
		/// Payment ID used when creating an [`InvoiceRequest`].
		///
		/// When a [`Bolt12Invoice`] is received, the payment id recovered from its payer metadata
		/// must equal this one, confirming the invoice arrived over the reply path created for this
		/// payment. Without that check, an attacker holding this reply path could deliver a
		///
		/// (documentation truncated - see the rust-lightning documentation)
		payment_id: lightning::ln::channelmanager::PaymentId,
	},
	/// Context used by a [`BlindedMessagePath`] as a reply path for a [`Bolt12Invoice`].
	///
	/// This variant is intended to be received when handling an [`InvoiceError`].
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceError`]: crate::offers::invoice_error::InvoiceError
	InboundPayment {
		/// The same payment hash as [`Bolt12Invoice::payment_hash`].
		///
		/// [`Bolt12Invoice::payment_hash`]: crate::offers::invoice::Bolt12Invoice::payment_hash
		payment_hash: lightning_types::payment::PaymentHash,
	},
}
impl OffersContext {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::message::OffersContext) -> Self {
		match native {
			lightning::blinded_path::message::OffersContext::InvoiceRequest { nonce, payment_metadata, .. } => OffersContext::InvoiceRequest {
				nonce: std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: std::sync::RwLock::new(Clone::clone(nonce)) }),
				payment_metadata: payment_metadata.as_ref().map(|inner_val| inner_val.iter().map(|(map_key, map_val)| (*map_key, map_val.clone())).collect()),
			},
			lightning::blinded_path::message::OffersContext::StaticInvoiceRequested { recipient_id, invoice_slot, path_absolute_expiry, .. } => OffersContext::StaticInvoiceRequested {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				path_absolute_expiry: *path_absolute_expiry,
			},
			lightning::blinded_path::message::OffersContext::OutboundPaymentForRefund { payment_id, .. } => OffersContext::OutboundPaymentForRefund {
				payment_id: Clone::clone(payment_id),
			},
			lightning::blinded_path::message::OffersContext::OutboundPaymentForOffer { payment_id, .. } => OffersContext::OutboundPaymentForOffer {
				payment_id: Clone::clone(payment_id),
			},
			lightning::blinded_path::message::OffersContext::InboundPayment { payment_hash, .. } => OffersContext::InboundPayment {
				payment_hash: Clone::clone(payment_hash),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of OffersContext are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::message::OffersContext {
		match self {
			OffersContext::InvoiceRequest { nonce, payment_metadata, } => lightning::blinded_path::message::OffersContext::InvoiceRequest {
				nonce: { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				payment_metadata: payment_metadata.map(|inner_arg| inner_arg.into_iter().map(|(map_key, map_val)| (map_key, map_val)).collect()),
			},
			OffersContext::StaticInvoiceRequested { recipient_id, invoice_slot, path_absolute_expiry, } => lightning::blinded_path::message::OffersContext::StaticInvoiceRequested {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				path_absolute_expiry: path_absolute_expiry,
			},
			OffersContext::OutboundPaymentForRefund { payment_id, } => lightning::blinded_path::message::OffersContext::OutboundPaymentForRefund {
				payment_id: payment_id,
			},
			OffersContext::OutboundPaymentForOffer { payment_id, } => lightning::blinded_path::message::OffersContext::OutboundPaymentForOffer {
				payment_id: payment_id,
			},
			OffersContext::InboundPayment { payment_hash, } => lightning::blinded_path::message::OffersContext::InboundPayment {
				payment_hash: payment_hash,
			},
		}
	}
}

/// Serialize the OffersContext into a byte array which can be read by offers_context_read
#[uniffi::export]
pub fn offers_context_write(obj: crate::lightning::blinded_path::message::OffersContext) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a OffersContext from a byte array, created by offers_context_write
#[uniffi::export]
pub fn offers_context_read(ser: Vec<u8>) -> Result<crate::lightning::blinded_path::message::OffersContext, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::blinded_path::message::OffersContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::blinded_path::message::OffersContext::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Contains data specific to an [`AsyncPaymentsMessage`].
///
/// [`AsyncPaymentsMessage`]: crate::onion_message::async_payments::AsyncPaymentsMessage
#[derive(Clone, uniffi::Enum)]
pub enum AsyncPaymentsContext {
	/// Context used by a [`BlindedMessagePath`] provided out-of-band to an async recipient, where the
	/// context is provided back to the static invoice server in corresponding [`OfferPathsRequest`]s.
	///
	/// [`OfferPathsRequest`]: crate::onion_message::async_payments::OfferPathsRequest
	OfferPathsRequest {
		/// An identifier for the async recipient that is requesting blinded paths to include in their
		/// [`Offer::paths`]. This ID will be surfaced when the async recipient eventually sends a
		/// corresponding [`ServeStaticInvoice`] message, and can be used to rate limit the recipient.
		///
		/// [`Offer::paths`]: crate::offers::offer::Offer::paths
		///
		/// (documentation truncated - see the rust-lightning documentation)
		recipient_id: Vec<u8>,
		/// An optional field indicating the time as duration since the Unix epoch at which this path
		/// expires and messages sent over it should be ignored.
		///
		/// Useful to timeout async recipients that are no longer supported as clients.
		path_absolute_expiry: Option<std::time::Duration>,
	},
	/// Context used by a reply path to an [`OfferPathsRequest`], provided back to us as an async
	/// recipient in corresponding [`OfferPaths`] messages from the static invoice server.
	///
	/// [`OfferPathsRequest`]: crate::onion_message::async_payments::OfferPathsRequest
	/// [`OfferPaths`]: crate::onion_message::async_payments::OfferPaths
	OfferPaths {
		/// The \"slot\" in the static invoice server's database that the invoice corresponding to these
		/// offer paths should go into, originally set by us in [`OfferPathsRequest::invoice_slot`]. This
		/// value allows us as the recipient to replace a specific invoice that is stored by the server,
		/// which is useful for limiting the number of invoices stored by the server while also keeping
		///
		/// (documentation truncated - see the rust-lightning documentation)
		invoice_slot: u16,
		/// The time as duration since the Unix epoch at which this path expires and messages sent over
		/// it should be ignored.
		///
		/// This avoids the situation where the [`OfferPaths`] message is very delayed and thus
		/// outdated.
		///
		/// [`OfferPaths`]: crate::onion_message::async_payments::OfferPaths
		path_absolute_expiry: std::time::Duration,
	},
	/// Context used by a reply path to an [`OfferPaths`] message, provided back to us as the static
	/// invoice server in corresponding [`ServeStaticInvoice`] messages.
	///
	/// [`OfferPaths`]: crate::onion_message::async_payments::OfferPaths
	/// [`ServeStaticInvoice`]: crate::onion_message::async_payments::ServeStaticInvoice
	ServeStaticInvoice {
		/// An identifier for the async recipient that is requesting that a [`StaticInvoice`] be served
		/// on their behalf.
		///
		/// Useful when surfaced alongside the below `invoice_slot` when payers send an
		/// [`InvoiceRequest`], to pull the specific static invoice from the database.
		///
		/// Also useful to rate limit the invoices being persisted on behalf of a particular recipient.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		recipient_id: Vec<u8>,
		/// The slot number for the specific [`StaticInvoice`] that the recipient is requesting be
		/// served on their behalf. Useful when surfaced alongside the above `recipient_id` when payers
		/// send an [`InvoiceRequest`], to pull the specific static invoice from the database. This id
		/// will be provided back to us as the static invoice server via
		///
		/// (documentation truncated - see the rust-lightning documentation)
		invoice_slot: u16,
		/// The time as duration since the Unix epoch at which this path expires and messages sent over
		/// it should be ignored.
		///
		/// Useful to timeout async recipients that are no longer supported as clients.
		path_absolute_expiry: std::time::Duration,
	},
	/// Context used by a reply path to a [`ServeStaticInvoice`] message, provided back to us in
	/// corresponding [`StaticInvoicePersisted`] messages.
	///
	/// [`ServeStaticInvoice`]: crate::onion_message::async_payments::ServeStaticInvoice
	/// [`StaticInvoicePersisted`]: crate::onion_message::async_payments::StaticInvoicePersisted
	StaticInvoicePersisted {
		/// The id of the offer in the cache corresponding to the [`StaticInvoice`] that has been
		/// persisted. This invoice is now ready to be provided by the static invoice server in response
		/// to [`InvoiceRequest`]s, so the corresponding offer can be marked as ready to receive
		/// payments.
		///
		/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
		///
		/// (documentation truncated - see the rust-lightning documentation)
		offer_id: std::sync::Arc<crate::lightning::offers::offer::OfferId>,
		/// The time as duration since the Unix epoch at which the invoice corresponding to this path
		/// was created. Useful to know when an invoice needs replacement.
		invoice_created_at: std::time::Duration,
	},
	/// Context contained within the reply [`BlindedMessagePath`] we put in outbound
	/// [`HeldHtlcAvailable`] messages, provided back to us in corresponding [`ReleaseHeldHtlc`]
	/// messages if we are an always-online sender paying an async recipient.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	OutboundPayment {
		/// ID used when payment to the originating [`Offer`] was initiated. Useful for us to identify
		/// which of our pending outbound payments should be released to its often-offline payee.
		///
		/// [`Offer`]: crate::offers::offer::Offer
		payment_id: lightning::ln::channelmanager::PaymentId,
	},
	/// Context contained within the [`BlindedMessagePath`]s we put in static invoices, provided back
	/// to us in corresponding [`HeldHtlcAvailable`] messages.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	InboundPayment {
		/// The time as duration since the Unix epoch at which this path expires and messages sent over
		/// it should be ignored. Without this, anyone with the path corresponding to this context is
		/// able to trivially ask if we're online forever.
		path_absolute_expiry: std::time::Duration,
	},
	/// Context contained within the reply [`BlindedMessagePath`] put in outbound
	/// [`HeldHtlcAvailable`] messages, provided back to the async sender's always-online counterparty
	/// in corresponding [`ReleaseHeldHtlc`] messages.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	ReleaseHeldHtlc {
		/// An identifier for the HTLC that should be released by us as the sender's always-online
		/// channel counterparty to the often-offline recipient.
		intercept_id: lightning::ln::channelmanager::InterceptId,
		/// The short channel id alias corresponding to the to-be-released inbound HTLC, to help locate
		/// the HTLC internally if the [`ReleaseHeldHtlc`] races our node decoding the held HTLC's
		/// onion.
		///
		/// We use the outbound scid alias because it is stable even if the channel splices, unlike
		/// regular short channel ids.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		prev_outbound_scid_alias: u64,
		/// The id of the to-be-released HTLC, to help locate the HTLC internally if the
		/// [`ReleaseHeldHtlc`] races our node decoding the held HTLC's onion.
		///
		/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
		htlc_id: u64,
	},
}
impl AsyncPaymentsContext {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::message::AsyncPaymentsContext) -> Self {
		match native {
			lightning::blinded_path::message::AsyncPaymentsContext::OfferPathsRequest { recipient_id, path_absolute_expiry, .. } => AsyncPaymentsContext::OfferPathsRequest {
				recipient_id: recipient_id.clone(),
				path_absolute_expiry: path_absolute_expiry.as_ref().map(|inner_val| *inner_val),
			},
			lightning::blinded_path::message::AsyncPaymentsContext::OfferPaths { invoice_slot, path_absolute_expiry, .. } => AsyncPaymentsContext::OfferPaths {
				invoice_slot: *invoice_slot,
				path_absolute_expiry: *path_absolute_expiry,
			},
			lightning::blinded_path::message::AsyncPaymentsContext::ServeStaticInvoice { recipient_id, invoice_slot, path_absolute_expiry, .. } => AsyncPaymentsContext::ServeStaticInvoice {
				recipient_id: recipient_id.clone(),
				invoice_slot: *invoice_slot,
				path_absolute_expiry: *path_absolute_expiry,
			},
			lightning::blinded_path::message::AsyncPaymentsContext::StaticInvoicePersisted { offer_id, invoice_created_at, .. } => AsyncPaymentsContext::StaticInvoicePersisted {
				offer_id: std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(Clone::clone(offer_id)) }),
				invoice_created_at: *invoice_created_at,
			},
			lightning::blinded_path::message::AsyncPaymentsContext::OutboundPayment { payment_id, .. } => AsyncPaymentsContext::OutboundPayment {
				payment_id: Clone::clone(payment_id),
			},
			lightning::blinded_path::message::AsyncPaymentsContext::InboundPayment { path_absolute_expiry, .. } => AsyncPaymentsContext::InboundPayment {
				path_absolute_expiry: *path_absolute_expiry,
			},
			lightning::blinded_path::message::AsyncPaymentsContext::ReleaseHeldHtlc { intercept_id, prev_outbound_scid_alias, htlc_id, .. } => AsyncPaymentsContext::ReleaseHeldHtlc {
				intercept_id: Clone::clone(intercept_id),
				prev_outbound_scid_alias: *prev_outbound_scid_alias,
				htlc_id: *htlc_id,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of AsyncPaymentsContext are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::message::AsyncPaymentsContext {
		match self {
			AsyncPaymentsContext::OfferPathsRequest { recipient_id, path_absolute_expiry, } => lightning::blinded_path::message::AsyncPaymentsContext::OfferPathsRequest {
				recipient_id: recipient_id,
				path_absolute_expiry: path_absolute_expiry.map(|inner_arg| inner_arg),
			},
			AsyncPaymentsContext::OfferPaths { invoice_slot, path_absolute_expiry, } => lightning::blinded_path::message::AsyncPaymentsContext::OfferPaths {
				invoice_slot: invoice_slot,
				path_absolute_expiry: path_absolute_expiry,
			},
			AsyncPaymentsContext::ServeStaticInvoice { recipient_id, invoice_slot, path_absolute_expiry, } => lightning::blinded_path::message::AsyncPaymentsContext::ServeStaticInvoice {
				recipient_id: recipient_id,
				invoice_slot: invoice_slot,
				path_absolute_expiry: path_absolute_expiry,
			},
			AsyncPaymentsContext::StaticInvoicePersisted { offer_id, invoice_created_at, } => lightning::blinded_path::message::AsyncPaymentsContext::StaticInvoicePersisted {
				offer_id: { let inner_lock = offer_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				invoice_created_at: invoice_created_at,
			},
			AsyncPaymentsContext::OutboundPayment { payment_id, } => lightning::blinded_path::message::AsyncPaymentsContext::OutboundPayment {
				payment_id: payment_id,
			},
			AsyncPaymentsContext::InboundPayment { path_absolute_expiry, } => lightning::blinded_path::message::AsyncPaymentsContext::InboundPayment {
				path_absolute_expiry: path_absolute_expiry,
			},
			AsyncPaymentsContext::ReleaseHeldHtlc { intercept_id, prev_outbound_scid_alias, htlc_id, } => lightning::blinded_path::message::AsyncPaymentsContext::ReleaseHeldHtlc {
				intercept_id: intercept_id,
				prev_outbound_scid_alias: prev_outbound_scid_alias,
				htlc_id: htlc_id,
			},
		}
	}
}

/// Serialize the AsyncPaymentsContext into a byte array which can be read by async_payments_context_read
#[uniffi::export]
pub fn async_payments_context_write(obj: crate::lightning::blinded_path::message::AsyncPaymentsContext) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a AsyncPaymentsContext from a byte array, created by async_payments_context_write
#[uniffi::export]
pub fn async_payments_context_read(ser: Vec<u8>) -> Result<crate::lightning::blinded_path::message::AsyncPaymentsContext, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::blinded_path::message::AsyncPaymentsContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::blinded_path::message::AsyncPaymentsContext::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Contains a simple nonce for use in a blinded path's context.
///
/// Such a context is required when receiving a [`DNSSECProof`] message.
///
/// [`DNSSECProof`]: crate::onion_message::dns_resolution::DNSSECProof
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct DNSResolverContext {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::message::DNSResolverContext>,
}
impl core::fmt::Debug for DNSResolverContext {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DNSResolverContext {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for DNSResolverContext {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl DNSResolverContext {
	/// Constructs a new DNSResolverContext given each field
	#[uniffi::constructor]
	pub fn new(nonce_arg: crate::custom_types::Bytes16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::message::DNSResolverContext {
			nonce: nonce_arg.0,
		}) }
	}
	/// Serialize the DNSResolverContext object into a byte array which can be read by DNSResolverContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a DNSResolverContext from a byte array, created by DNSResolverContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::blinded_path::message::DNSResolverContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// A nonce which uniquely describes a DNS resolution, useful for looking up metadata about the
	/// request.
	pub fn get_nonce(&self) -> crate::custom_types::Bytes16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).nonce;
		crate::custom_types::Bytes16(*inner_val)
	}
	/// A nonce which uniquely describes a DNS resolution, useful for looking up metadata about the
	/// request.
	pub fn set_nonce(&self, val: crate::custom_types::Bytes16) {
		self.inner.write().unwrap().nonce = val.0;
	}
	/// Creates a copy of this DNSResolverContext: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The maximum number of dummy hops that can be added to a blinded path.
/// This is to prevent paths from becoming too long and potentially causing
/// issues with message processing or routing.
///
/// (The native constant `lightning::blinded_path::message::MAX_DUMMY_HOPS_COUNT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_dummy_hops_count() -> u64 {
	let mut ret = lightning::blinded_path::message::MAX_DUMMY_HOPS_COUNT;
	ret as u64
}
