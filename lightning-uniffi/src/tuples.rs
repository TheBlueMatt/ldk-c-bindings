// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Records mapping the native tuple types which appear in mapped signatures,
//! named after their element types with the elements as fields a, b, c...

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleAsyncPaymentsMessageMessageSendInstructions {
	/// The tuple's first element
	pub a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage,
	/// The tuple's second element
	pub b: crate::lightning::onion_message::messenger::MessageSendInstructions,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBlockHashU32 {
	/// The tuple's first element
	pub a: bitcoin::hash_types::BlockHash,
	/// The tuple's second element
	pub b: u32,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBlockLocatorChannelManager {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::chain::BlockLocator>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBlockLocatorChannelMonitor {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::chain::BlockLocator>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBlockLocatorOutputSweeperSync {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::chain::BlockLocator>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::util::sweep::OutputSweeperSync>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBoolBool {
	/// The tuple's first element
	pub a: bool,
	/// The tuple's second element
	pub b: bool,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleBytesU16 {
	/// The tuple's first element
	pub a: Vec<u8>,
	/// The tuple's second element
	pub b: u16,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>,
	/// The tuple's second element
	pub b: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>,
	/// The tuple's third element
	pub c: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleChannelIdOptionU128 {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	/// The tuple's second element
	pub b: Option<u128>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleChannelIdPublicKey {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	/// The tuple's second element
	pub b: bitcoin::secp256k1::PublicKey,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleChannelIdU64 {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	/// The tuple's second element
	pub b: u64,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleChannelIdVecU64 {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	/// The tuple's second element
	pub b: Vec<u64>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleDNSResolverMessageMessageSendInstructions {
	/// The tuple's first element
	pub a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage,
	/// The tuple's second element
	pub b: crate::lightning::onion_message::messenger::MessageSendInstructions,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleDNSResolverMessageResponseInstruction {
	/// The tuple's first element
	pub a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleDNSSECQueryDNSResolverContext {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleDirectedChannelInfoNodeId {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::routing::gossip::DirectedChannelInfo>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleECDSASignatureVecECDSASignature {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::ecdsa::Signature,
	/// The tuple's second element
	pub b: Vec<bitcoin::secp256k1::ecdsa::Signature>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleHumanReadableNamePaymentId {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>,
	/// The tuple's second element
	pub b: lightning::ln::channelmanager::PaymentId,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleNodeIdNodeId {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOfferBool {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::offers::offer::Offer>,
	/// The tuple's second element
	pub b: bool,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOfferBuilderDerivedMetadataNonce {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::offers::offer::OfferBuilderDerivedMetadata>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::offers::nonce::Nonce>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOfferPathsMessageContext {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>,
	/// The tuple's second element
	pub b: crate::lightning::blinded_path::message::MessageContext,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOfferPathsResponseInstruction {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOffersMessageMessageSendInstructions {
	/// The tuple's first element
	pub a: crate::lightning::onion_message::offers::OffersMessage,
	/// The tuple's second element
	pub b: crate::lightning::onion_message::messenger::MessageSendInstructions,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOffersMessageResponseInstruction {
	/// The tuple's first element
	pub a: crate::lightning::onion_message::offers::OffersMessage,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOnionMessageContentsMessageSendInstructions {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents>,
	/// The tuple's second element
	pub b: crate::lightning::onion_message::messenger::MessageSendInstructions,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOnionMessageContentsResponseInstruction {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::packet::AnyOnionMessageContents>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOnionPacketU64U32 {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::ln::msgs::OnionPacket>,
	/// The tuple's second element
	pub b: u64,
	/// The tuple's third element
	pub c: u32,
}

/// A mapping of a native 4-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOutPointChannelIdVecMonitorEventPublicKey {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
	/// The tuple's third element
	pub c: Vec<std::sync::Arc<crate::lightning::chain::channelmonitor::MonitorEvent>>,
	/// The tuple's fourth element
	pub d: bitcoin::secp256k1::PublicKey,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleOutPointScriptBuf {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>,
	/// The tuple's second element
	pub b: bitcoin::script::ScriptBuf,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePaymentHashPaymentId {
	/// The tuple's first element
	pub a: lightning_types::payment::PaymentHash,
	/// The tuple's second element
	pub b: lightning::ln::channelmanager::PaymentId,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePaymentHashPaymentSecretOptionBytes {
	/// The tuple's first element
	pub a: lightning_types::payment::PaymentHash,
	/// The tuple's second element
	pub b: lightning_types::payment::PaymentSecret,
	/// The tuple's third element
	pub c: Option<Vec<u8>>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePaymentPreimageOptionBytes {
	/// The tuple's first element
	pub a: lightning_types::payment::PaymentPreimage,
	/// The tuple's second element
	pub b: Option<Vec<u8>>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePaymentSecretOptionBytes {
	/// The tuple's first element
	pub a: lightning_types::payment::PaymentSecret,
	/// The tuple's second element
	pub b: Option<Vec<u8>>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePsbtU64 {
	/// The tuple's first element
	pub a: bitcoin::psbt::Psbt,
	/// The tuple's second element
	pub b: u64,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePublicKeyChannelId {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::PublicKey,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePublicKeyOnionMessageVecSocketAddress {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::PublicKey,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>,
	/// The tuple's third element
	pub c: Vec<crate::lightning::ln::msgs::SocketAddress>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePublicKeyType {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::PublicKey,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::ln::wire::AnyType>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePublicKeyVecChannelDetails {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::PublicKey,
	/// The tuple's second element
	pub b: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TuplePublicKeyVecMessageForwardNode {
	/// The tuple's first element
	pub a: bitcoin::secp256k1::PublicKey,
	/// The tuple's second element
	pub b: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleRawBolt11InvoiceBytesBolt11InvoiceSignature {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>,
	/// The tuple's second element
	pub b: crate::custom_types::Bytes32,
	/// The tuple's third element
	pub c: std::sync::Arc<crate::lightning_invoice::Bolt11InvoiceSignature>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleReleaseHeldHtlcResponseInstruction {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleServeStaticInvoiceMessageContext {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>,
	/// The tuple's second element
	pub b: crate::lightning::blinded_path::message::MessageContext,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleServeStaticInvoiceResponseInstruction {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleStringString {
	/// The tuple's first element
	pub a: String,
	/// The tuple's second element
	pub b: String,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleStringStringString {
	/// The tuple's first element
	pub a: String,
	/// The tuple's second element
	pub b: String,
	/// The tuple's third element
	pub c: String,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleTransactionTransactionType {
	/// The tuple's first element
	pub a: bitcoin::transaction::Transaction,
	/// The tuple's second element
	pub b: crate::lightning::chain::chaininterface::TransactionType,
}

/// A mapping of a native 3-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleTxidU32OptionBlockHash {
	/// The tuple's first element
	pub a: bitcoin::hash_types::Txid,
	/// The tuple's second element
	pub b: u32,
	/// The tuple's third element
	pub c: Option<bitcoin::hash_types::BlockHash>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleTxidVecTupleU32ScriptBuf {
	/// The tuple's first element
	pub a: bitcoin::hash_types::Txid,
	/// The tuple's second element
	pub b: Vec<crate::tuples::TupleU32ScriptBuf>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleTxidVecTupleU32TxOut {
	/// The tuple's first element
	pub a: bitcoin::hash_types::Txid,
	/// The tuple's second element
	pub b: Vec<crate::tuples::TupleU32TxOut>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU16Array32U16Array32 {
	/// The tuple's first element
	pub a: crate::custom_types::U16Array32,
	/// The tuple's second element
	pub b: crate::custom_types::U16Array32,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU32ScriptBuf {
	/// The tuple's first element
	pub a: u32,
	/// The tuple's second element
	pub b: bitcoin::script::ScriptBuf,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU32TxOut {
	/// The tuple's first element
	pub a: u32,
	/// The tuple's second element
	pub b: bitcoin::transaction::TxOut,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU64BlindedMessagePath {
	/// The tuple's first element
	pub a: u64,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU64Bytes {
	/// The tuple's first element
	pub a: u64,
	/// The tuple's second element
	pub b: Vec<u8>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU64Transaction {
	/// The tuple's first element
	pub a: u64,
	/// The tuple's second element
	pub b: bitcoin::transaction::Transaction,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU64U16 {
	/// The tuple's first element
	pub a: u64,
	/// The tuple's second element
	pub b: u16,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleU64U64 {
	/// The tuple's first element
	pub a: u64,
	/// The tuple's second element
	pub b: u64,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleUnsignedStaticInvoiceKeypair {
	/// The tuple's first element
	pub a: std::sync::Arc<crate::lightning::offers::static_invoice::UnsignedStaticInvoice>,
	/// The tuple's second element
	pub b: bitcoin::secp256k1::Keypair,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleVecTupleHumanReadableNamePaymentIdOffer {
	/// The tuple's first element
	pub a: Vec<crate::tuples::TupleHumanReadableNamePaymentId>,
	/// The tuple's second element
	pub b: std::sync::Arc<crate::lightning::offers::offer::Offer>,
}

/// A mapping of a native 2-element tuple type (see the field types)
#[derive(Clone, uniffi::Record)]
pub struct TupleVecTupleHumanReadableNamePaymentIdString {
	/// The tuple's first element
	pub a: Vec<crate::tuples::TupleHumanReadableNamePaymentId>,
	/// The tuple's second element
	pub b: String,
}

/// A mapping of a native Result type (see the variants' field types)
#[derive(Clone, uniffi::Enum)]
pub enum ResultPublicKeySecp256k1Error {
	/// The successful result
	Ok { value: bitcoin::secp256k1::PublicKey },
	/// The error
	Err { error: crate::Secp256k1Error },
}

/// A mapping of a native Result type (see the variants' field types)
#[derive(Clone, uniffi::Enum)]
pub enum ResultTxOutUtxoLookupError {
	/// The successful result
	Ok { value: bitcoin::transaction::TxOut },
	/// The error
	Err { error: crate::lightning::routing::utxo::UtxoLookupError },
}
