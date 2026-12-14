// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! What one call through a trait slot costs natively (see `benches/TRAIT-SLOTS.md`). The same
//! cheap native trait method is called
//!  * on the native object directly,
//!  * through the trait's handle holding the native object (the dispatch enum's `match`, plus
//!    taking the object's lock where the object holds its native value behind one), which is
//!    what native code a handle was given to does, and
//!  * through the handle holding an implementation of the mapped uniffi trait written in Rust
//!    (which forwards to the same native object): the adapter's conversions and a `dyn` call,
//!    ie what any foreign implementation costs before the foreign language itself.
//!
//! Like `scoring_bench`, it is an example rather than a `[[bench]]` target so that the manifest
//! needs no entry for it.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use lightning::ln::msgs::RoutingMessageHandler;
use lightning::sign::{NodeSigner, Recipient};

use ldk_uniffi::lightning::ln::msgs as u_msgs;
use ldk_uniffi::lightning::routing::gossip as u_gossip;
use ldk_uniffi::lightning::sign as u_sign;
use ldk_uniffi::lightning::util::logger as u_logger;

const CALLS: usize = 5_000_000;
const ROUNDS: usize = 7;

struct NoLog;
impl u_logger::Logger for NoLog {
	fn log(&self, _record: Arc<u_logger::Record>) {}
}

/// An implementation of the mapped `NodeSigner` trait in Rust, answering `get_node_id` from a
/// native KeysManager's handle (nothing else is called here). The handle's methods are called by
/// path, as the native trait - whose methods have the same names - is in scope in this file.
struct ForwardingSigner(Arc<u_sign::AnyNodeSigner>);
impl u_sign::NodeSigner for ForwardingSigner {
	fn get_expanded_key(&self) -> Arc<ldk_uniffi::lightning::ln::inbound_payment::ExpandedKey> { u_sign::AnyNodeSigner::get_expanded_key(&self.0) }
	fn get_peer_storage_key(&self) -> Arc<u_sign::PeerStorageKey> { u_sign::AnyNodeSigner::get_peer_storage_key(&self.0) }
	fn get_receive_auth_key(&self) -> Arc<u_sign::ReceiveAuthKey> { u_sign::AnyNodeSigner::get_receive_auth_key(&self.0) }
	fn get_node_id(&self, recipient: u_sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::get_node_id(&self.0, recipient) }
	fn ecdh(&self, recipient: u_sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::ecdh(&self.0, recipient, other_key, tweak) }
	fn sign_invoice(&self, invoice: Arc<ldk_uniffi::lightning_invoice::RawBolt11Invoice>, recipient: u_sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::sign_invoice(&self.0, invoice, recipient) }
	fn sign_bolt12_invoice(&self, invoice: Arc<ldk_uniffi::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::sign_bolt12_invoice(&self.0, invoice) }
	fn sign_gossip_message(&self, msg: u_msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::sign_gossip_message(&self.0, msg) }
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, ldk_uniffi::UnitError> { u_sign::AnyNodeSigner::sign_message(&self.0, msg) }
}

/// The best time per call, in nanoseconds, over ROUNDS rounds of CALLS calls
fn time<F: FnMut() -> bool>(mut call: F) -> f64 {
	let mut best = f64::MAX;
	for _ in 0..ROUNDS {
		let start = Instant::now();
		let mut ok = 0usize;
		for _ in 0..CALLS {
			if call() { ok += 1; }
		}
		black_box(ok);
		best = best.min(start.elapsed().as_secs_f64() * 1e9 / CALLS as f64);
	}
	best
}

fn main() {
	let seed = [42u8; 32];

	// A value object (its mapped object holds the native value behind an RwLock): KeysManager
	// as a NodeSigner, whose get_node_id returns a stored key
	let native_km = lightning::sign::KeysManager::new(&seed, 1, 2, true);
	let km = Arc::new(u_sign::KeysManager::new(ldk_uniffi::custom_types::Bytes32(seed), 1, 2, true));
	let handle: Arc<u_sign::AnyNodeSigner> = Arc::clone(&km).as_node_signer();
	let foreign = Arc::new(u_sign::AnyNodeSigner::new(Arc::new(ForwardingSigner(Arc::clone(&handle))) as Arc<dyn u_sign::NodeSigner>));
	assert_eq!(native_km.get_node_id(Recipient::Node), NodeSigner::get_node_id(&**handle, Recipient::Node));
	assert_eq!(native_km.get_node_id(Recipient::Node), NodeSigner::get_node_id(&**foreign, Recipient::Node));
	let native = time(|| black_box(&native_km).get_node_id(black_box(Recipient::Node)).is_ok());
	let through_handle = time(|| NodeSigner::get_node_id(&**black_box(&handle), black_box(Recipient::Node)).is_ok());
	let through_foreign = time(|| NodeSigner::get_node_id(&**black_box(&foreign), black_box(Recipient::Node)).is_ok());
	println!("NodeSigner::get_node_id on a KeysManager (a value object, behind its lock)");
	println!("  native object                                  {:7.1} ns", native);
	println!("  handle holding the native object               {:7.1} ns  ({:+.1} ns: match + read lock)", through_handle, through_handle - native);
	println!("  handle holding a Rust impl of the uniffi trait {:7.1} ns  ({:+.1} ns: conversions + dyn call, then the above)", through_foreign, through_foreign - through_handle);

	// An Arc-held generic object: P2PGossipSync as a RoutingMessageHandler, whose
	// processing_queue_high only looks at a counter (behind a native mutex)
	let logger = || Arc::new(u_logger::AnyLogger::new(Arc::new(NoLog) as Arc<dyn u_logger::Logger>));
	let graph = Arc::new(u_gossip::NetworkGraph::new(bitcoin::Network::Regtest, logger()));
	let gossip = Arc::new(u_gossip::P2PGossipSync::new(Arc::clone(&graph), None, logger()));
	let gossip_handle: Arc<u_msgs::AnyRoutingMessageHandler> = Arc::clone(&gossip).as_routing_message_handler();
	// (the same instantiation, built natively, for the baseline)
	let native_graph = Arc::new(lightning::routing::gossip::NetworkGraph::new(bitcoin::Network::Regtest, u_logger::AnyLogger::new(Arc::new(NoLog) as Arc<dyn u_logger::Logger>)));
	let native_gossip = lightning::routing::gossip::P2PGossipSync::<_, ldk_uniffi::lightning::routing::utxo::AnyUtxoLookup, _>::new(
		native_graph, None, u_logger::AnyLogger::new(Arc::new(NoLog) as Arc<dyn u_logger::Logger>));
	let native = time(|| !black_box(&native_gossip).processing_queue_high());
	let through_handle = time(|| !RoutingMessageHandler::processing_queue_high(&**black_box(&gossip_handle)));
	println!("RoutingMessageHandler::processing_queue_high on a P2PGossipSync (held in an Arc)");
	println!("  native object                                  {:7.1} ns", native);
	println!("  handle holding the native object               {:7.1} ns  ({:+.1} ns: match)", through_handle, through_handle - native);
}
