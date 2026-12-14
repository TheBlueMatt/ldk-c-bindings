// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Route-finding benchmark for the scorer mapping (see `benches/SCORING.md` for how to run it,
//! what it measures and the recorded results). It is an example rather than a `[[bench]]` target
//! so that the manifest needs no entry for it: examples are auto-discovered, and only an explicit
//! `cargo run --example scoring_bench` builds it.
//!
//! It builds a synthetic network graph and a "warmed up" `ProbabilisticScorer` through public
//! API, then finds the same routes
//!  * with plain rust-lightning (`native` rows), and
//!  * through the uniffi-exported Rust API of this crate, as the foreign-language bindings call
//!    it but without the FFI crossing itself (`uniffi` rows),
//! with rust-lightning's own scorers and with a trivial scorer implementing the mapped `Score`
//! trait in Rust, which pays the adapter's per-call conversions but no foreign-language call.
//! If `LDK_SCORING_BENCH_DIR` is set, the graph, scorer state and queries are also written
//! there for `benches/scoring.py`, which runs the same queries from Python.

use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::Network;

use lightning::ln::msgs::UnsignedChannelUpdate;
use lightning::routing::gossip::{NetworkGraph, NodeId};
use lightning::routing::router::{find_route, PaymentParameters, RouteParameters};
use lightning::routing::scoring::{
	FixedPenaltyScorer, ProbabilisticScorer, ProbabilisticScoringDecayParameters,
	ProbabilisticScoringFeeParameters, ScoreUpdate,
};
use lightning::types::features::ChannelFeatures;
use lightning::util::logger::{Logger, Record};
use lightning::util::ser::{ReadableArgs, Writeable};

use ldk_uniffi::lightning::routing::gossip as u_gossip;
use ldk_uniffi::lightning::routing::router as u_router;
use ldk_uniffi::lightning::routing::scoring as u_scoring;
use ldk_uniffi::lightning::util::logger as u_logger;

const NODES: usize = 2500;
const QUERIES: usize = 200;
const WARMUP_ROUTES: usize = 400;
const ROUNDS: usize = 7;

/// A deterministic PRNG (splitmix64), so that every run (and every machine) sees the same graph
struct Rng(u64);
impl Rng {
	fn next(&mut self) -> u64 {
		self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
		let mut z = self.0;
		z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
		z ^ (z >> 31)
	}
	fn below(&mut self, n: u64) -> u64 {
		self.next() % n
	}
}

/// A native logger which drops everything
struct NoLog;
impl Logger for NoLog {
	fn log(&self, _record: Record) {}
}

/// An implementation of the mapped uniffi `Logger` trait (in Rust, standing in for a foreign
/// one), counting the records it is handed
struct CountingLogger(AtomicU64);
impl u_logger::Logger for CountingLogger {
	fn log(&self, _record: Arc<u_logger::Record>) {
		self.0.fetch_add(1, Ordering::Relaxed);
	}
}

/// A trivial implementation of the mapped uniffi `Score` trait (in Rust, standing in for a
/// foreign one): no penalty for anything, counting the lookups
struct ZeroScore(AtomicU64);
impl u_scoring::Score for ZeroScore {
	fn channel_penalty_msat(
		&self, _candidate: u_router::CandidateRouteHop, _usage: Arc<u_scoring::ChannelUsage>,
		_score_params: Arc<u_scoring::ProbabilisticScoringFeeParameters>,
	) -> u64 {
		self.0.fetch_add(1, Ordering::Relaxed);
		0
	}
	fn payment_path_failed(&self, _path: Arc<u_router::Path>, _scid: u64, _now: Duration) {}
	fn payment_path_successful(&self, _path: Arc<u_router::Path>, _now: Duration) {}
	fn probe_failed(&self, _path: Arc<u_router::Path>, _scid: u64, _now: Duration) {}
	fn probe_successful(&self, _path: Arc<u_router::Path>, _now: Duration) {}
	fn time_passed(&self, _now: Duration) {}
	fn write(&self) -> Vec<u8> {
		Vec::new()
	}
}

/// Builds the synthetic graph: a preferential-attachment graph (a few big hubs and a long tail of
/// small nodes, like the public network), every channel announced in both directions with
/// pseudo-random capacities and forwarding parameters.
fn build_graph(rng: &mut Rng, now: u64) -> (NetworkGraph<Arc<NoLog>>, Vec<PublicKey>, usize) {
	let secp = Secp256k1::new();
	let nodes: Vec<PublicKey> = (0..NODES)
		.map(|idx| {
			let mut secret = [0x42u8; 32];
			secret[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap())
		})
		.collect();
	let graph = NetworkGraph::new(Network::Bitcoin, Arc::new(NoLog));
	let chain_hash = graph.get_chain_hash();
	// One entry per channel end: picking a random entry picks a node in proportion to its degree
	let mut ends: Vec<usize> = Vec::new();
	let mut channels = 0;
	let add_channel = |graph: &NetworkGraph<Arc<NoLog>>, rng: &mut Rng, a: usize, b: usize, scid: u64| {
		let (id_a, id_b) = (NodeId::from_pubkey(&nodes[a]), NodeId::from_pubkey(&nodes[b]));
		let (one, two) = if id_a < id_b { (id_a, id_b) } else { (id_b, id_a) };
		// Capacities between 200k and ~13M sat, skewed towards the small end
		let capacity_sats = 200_000u64 << rng.below(7);
		let capacity_sats = capacity_sats + rng.below(capacity_sats);
		graph
			.add_channel_from_partial_announcement(scid, Some(capacity_sats), now, ChannelFeatures::empty(), one, two)
			.unwrap();
		for direction in 0..2u8 {
			let update = UnsignedChannelUpdate {
				chain_hash,
				short_channel_id: scid,
				timestamp: now as u32,
				message_flags: 1,
				channel_flags: direction,
				cltv_expiry_delta: 18 + rng.below(127) as u16,
				htlc_minimum_msat: 1000,
				htlc_maximum_msat: capacity_sats * 1000,
				fee_base_msat: [0, 1000, 1000, rng.below(5000) as u32][rng.below(4) as usize],
				fee_proportional_millionths: 1 + rng.below(2500) as u32,
				excess_data: Vec::new(),
			};
			graph.update_channel_unsigned(&update).unwrap();
		}
	};
	for node in 1..NODES {
		// Most nodes open a couple of channels, a few open many
		let wanted = match rng.below(100) {
			0..=59 => 1 + rng.below(3),
			60..=94 => 3 + rng.below(6),
			_ => 10 + rng.below(30),
		} as usize;
		let mut peers: Vec<usize> = Vec::new();
		for _ in 0..wanted.min(node) {
			let peer = if ends.is_empty() || rng.below(10) == 0 {
				rng.below(node as u64) as usize
			} else {
				ends[rng.below(ends.len() as u64) as usize]
			};
			if peer != node && !peers.contains(&peer) {
				peers.push(peer);
			}
		}
		if peers.is_empty() {
			peers.push(node - 1);
		}
		for peer in peers {
			channels += 1;
			// (block 700000 + n, transaction 1, output 0)
			let scid = ((700_000 + channels as u64) << 40) | (1 << 16);
			add_channel(&graph, rng, node, peer, scid);
			ends.push(node);
			ends.push(peer);
		}
	}
	(graph, nodes, channels)
}

fn route_params(payee: &PublicKey, amount_msat: u64) -> RouteParameters {
	RouteParameters::from_payment_params_and_value(PaymentParameters::for_keysend(*payee, 42, true), amount_msat)
}

/// A route to find: payer, payee and amount
type Query = (PublicKey, PublicKey, u64);

fn main() {
	let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
	let mut rng = Rng(0x5eed_1d4b_5c02_1e55);
	let (graph, nodes, channels) = build_graph(&mut rng, now.as_secs());
	let graph = Arc::new(graph);
	let fee_params = ProbabilisticScoringFeeParameters::default();
	let seed = [7u8; 32];

	// Warm the scorer up as a node which has been making payments for a while: find routes and
	// feed back a pseudo-random outcome for each path (most succeed, some fail at some hop)
	let mut scorer = ProbabilisticScorer::new(ProbabilisticScoringDecayParameters::default(), Arc::clone(&graph), Arc::new(NoLog));
	let mut warmed = 0;
	while warmed < WARMUP_ROUTES {
		let payer = nodes[rng.below(NODES as u64) as usize];
		let payee = nodes[rng.below(NODES as u64) as usize];
		let amount_msat = (10_000 + rng.below(2_000_000)) * 1000;
		if payer == payee {
			continue;
		}
		if let Ok(route) = find_route(&payer, &route_params(&payee, amount_msat), &*graph, None, &NoLog, &scorer, &fee_params, &seed) {
			for path in route.paths.iter() {
				if rng.below(4) == 0 {
					let failed_hop = &path.hops[rng.below(path.hops.len() as u64) as usize];
					scorer.payment_path_failed(path, failed_hop.short_channel_id, now);
				} else {
					scorer.payment_path_successful(path, now);
				}
			}
			warmed += 1;
		}
	}

	let mut queries: Vec<Query> = Vec::new();
	while queries.len() < QUERIES {
		let payer = nodes[rng.below(NODES as u64) as usize];
		let payee = nodes[rng.below(NODES as u64) as usize];
		if payer != payee {
			queries.push((payer, payee, (10_000 + rng.below(2_000_000)) * 1000));
		}
	}

	let graph_bytes = graph.encode();
	let scorer_bytes = scorer.encode();
	if let Ok(dir) = std::env::var("LDK_SCORING_BENCH_DIR") {
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(format!("{}/graph.bin", dir), &graph_bytes).unwrap();
		std::fs::write(format!("{}/scorer.bin", dir), &scorer_bytes).unwrap();
		let mut out = std::fs::File::create(format!("{}/queries.txt", dir)).unwrap();
		for (payer, payee, amount_msat) in queries.iter() {
			writeln!(out, "{} {} {}", payer, payee, amount_msat).unwrap();
		}
	}

	// (a) Plain rust-lightning: the native scorer, statically dispatched, a native no-op logger.
	// Every mode works on its own copy of the graph and the scorer read back from the same
	// bytes, so that all of them see the same memory layout (the graph built above, one channel
	// at a time, is laid out differently from a freshly deserialized one, which alone is worth a
	// few percent).
	drop(scorer);
	drop(graph);
	let graph = Arc::new(<NetworkGraph<Arc<NoLog>> as ReadableArgs<Arc<NoLog>>>::read(&mut &graph_bytes[..], Arc::new(NoLog)).unwrap());
	let scorer = <ProbabilisticScorer<Arc<NetworkGraph<Arc<NoLog>>>, Arc<NoLog>> as ReadableArgs<_>>::read(
		&mut &scorer_bytes[..], (ProbabilisticScoringDecayParameters::default(), Arc::clone(&graph), Arc::new(NoLog))).unwrap();
	let fixed = FixedPenaltyScorer::with_penalty(0);

	// (a') Plain rust-lightning's find_route instantiated with the generated dispatch enum (the
	// same ProbabilisticScorer state inside it): what the enum's `match` costs by itself
	let counting_logger = Arc::new(CountingLogger(AtomicU64::new(0)));
	// (The logger slot is filled as the bindings fill it: with the `Logger` trait's handle)
	let adapter = || u_logger::AnyLogger::new(Arc::clone(&counting_logger) as Arc<dyn u_logger::Logger>);
	let adapter_graph = Arc::new(<NetworkGraph<u_logger::AnyLogger> as ReadableArgs<u_logger::AnyLogger>>::read(&mut &graph_bytes[..], adapter()).unwrap());
	let adapter_scorer = <ProbabilisticScorer<Arc<NetworkGraph<u_logger::AnyLogger>>, u_logger::AnyLogger> as ReadableArgs<_>>::read(
		&mut &scorer_bytes[..], (ProbabilisticScoringDecayParameters::default(), Arc::clone(&adapter_graph), adapter())).unwrap();
	let dispatch = u_scoring::ScoreImpl::ProbabilisticScorer(adapter_scorer);

	// (b) The uniffi-exported API, as foreign-language bindings call it (minus the FFI crossing):
	// mapped objects, the scorer through its handle, and a uniffi `Logger` implementation
	let u_logger_dyn = || Arc::new(u_logger::AnyLogger::new(Arc::clone(&counting_logger) as Arc<dyn u_logger::Logger>));
	let u_graph = Arc::new(u_gossip::NetworkGraph::read(graph_bytes.clone(), u_logger_dyn()).unwrap());
	let u_decay = || Arc::new(u_scoring::ProbabilisticScoringDecayParameters::default());
	let u_scorer = u_scoring::ProbabilisticScorer::read(scorer_bytes.clone(), u_decay(), Arc::clone(&u_graph), u_logger_dyn()).unwrap();
	let u_fee_params = Arc::new(u_scoring::ProbabilisticScoringFeeParameters::default());
	let u_find = |handle: &Arc<u_scoring::AnyScore>, (payer, payee, amount_msat): &Query| {
		let params = Arc::new(u_router::RouteParameters::from_payment_params_and_value(
			Arc::new(u_router::PaymentParameters::for_keysend(*payee, 42, true)), *amount_msat));
		u_router::find_route(*payer, params, Arc::clone(&u_graph), None, u_logger_dyn(), Arc::clone(handle),
			Arc::clone(&u_fee_params), ldk_uniffi::custom_types::Bytes32(seed))
			.ok().map(|route| route.get_total_fees())
	};
	let prob_handle = u_scorer.as_score();
	let fixed_handle = u_scoring::FixedPenaltyScorer::with_penalty(0).as_score();

	// (c') A trivial implementation of the mapped `Score` trait, in Rust: every lookup goes
	// through the adapter's conversions (the candidate Record, the usage and parameter objects)
	// and a `dyn` call, but no foreign-language call
	let zero = Arc::new(ZeroScore(AtomicU64::new(0)));
	let zero_handle = Arc::new(u_scoring::AnyScore::new(Arc::clone(&zero) as Arc<dyn u_scoring::Score>));

	let mut modes: Vec<(&str, Box<dyn FnMut(&Query) -> Option<u64> + '_>)> = vec![
		("(a)  native, ProbabilisticScorer", Box::new(|(payer, payee, amount_msat)|
			find_route(payer, &route_params(payee, *amount_msat), &*graph, None, &NoLog, &scorer, &fee_params, &seed).ok().map(|route| route.get_total_fees()))),
		("(a') native find_route, dispatch enum(ProbabilisticScorer)", Box::new(|(payer, payee, amount_msat)|
			find_route(payer, &route_params(payee, *amount_msat), &*adapter_graph, None, &NoLog, &dispatch, &fee_params, &seed).ok().map(|route| route.get_total_fees()))),
		("(b)  uniffi, ProbabilisticScorer handle", Box::new(|query| u_find(&prob_handle, query))),
		("(a0) native, FixedPenaltyScorer(0)", Box::new(|(payer, payee, amount_msat)|
			find_route(payer, &route_params(payee, *amount_msat), &*graph, None, &NoLog, &fixed, &fee_params, &seed).ok().map(|route| route.get_total_fees()))),
		("(b0) uniffi, FixedPenaltyScorer(0) handle", Box::new(|query| u_find(&fixed_handle, query))),
		("(c') uniffi, Rust impl of the `Score` trait (0 penalty)", Box::new(|query| u_find(&zero_handle, query))),
	];

	// The modes are run in turn within each round (so that drift in the machine's speed hits them
	// alike), and each mode's best round counts
	let mut best = vec![Duration::MAX; modes.len()];
	let mut results = vec![(0usize, 0u64); modes.len()];
	let mut log_records = 0;
	for _ in 0..ROUNDS {
		for (idx, (name, find)) in modes.iter_mut().enumerate() {
			let records_before = counting_logger.0.load(Ordering::Relaxed);
			let (mut found, mut fees) = (0, 0);
			let start = Instant::now();
			for query in queries.iter() {
				if let Some(fee) = find(query) {
					found += 1;
					fees += fee;
				}
			}
			best[idx] = best[idx].min(start.elapsed());
			results[idx] = (found, fees);
			if name.starts_with("(b) ") { log_records = counting_logger.0.load(Ordering::Relaxed) - records_before; }
		}
	}
	drop(modes);
	let us: Vec<f64> = best.iter().map(|total| total.as_secs_f64() * 1e6 / QUERIES as f64).collect();

	println!("graph: {} nodes, {} channels; {} queries, best of {} interleaved rounds", NODES, channels, QUERIES, ROUNDS);
	println!("{:<58} {:>12} {:>8} {:>16}", "mode", "us/route", "routes", "total fees msat");
	for (idx, name) in ["(a)  native, ProbabilisticScorer", "(a') native find_route, dispatch enum(ProbabilisticScorer)",
			"(b)  uniffi, ProbabilisticScorer handle", "(a0) native, FixedPenaltyScorer(0)", "(b0) uniffi, FixedPenaltyScorer(0) handle",
			"(c') uniffi, Rust impl of the `Score` trait (0 penalty)"].iter().enumerate() {
		println!("{:<58} {:>12.1} {:>8} {:>16}", name, us[idx], results[idx].0, results[idx].1);
	}
	// Every mode must have found the same routes as its native counterpart
	assert_eq!(results[0], results[1]);
	assert_eq!(results[0], results[2]);
	assert_eq!(results[3], results[4]);
	assert_eq!(results[3], results[5]);
	let (native, native_enum, uniffi_prob, native_fixed, uniffi_fixed, uniffi_trait) = (us[0], us[1], us[2], us[3], us[4], us[5]);
	let log_calls = log_records as f64 / QUERIES as f64;
	let lookups = zero.0.load(Ordering::Relaxed) as f64 / (QUERIES * ROUNDS) as f64;

	// What handing one record to a uniffi `Logger` implemented in Rust costs, for the Python half
	// to subtract from the same measurement with a Python logger: the scorer logs one record per
	// channel it has data on
	counting_logger.0.store(0, Ordering::Relaxed);
	let start = Instant::now();
	for _ in 0..200 { u_scorer.debug_log_liquidity_stats(); }
	let stats_records = counting_logger.0.load(Ordering::Relaxed);
	let record_ns = start.elapsed().as_secs_f64() * 1e9 / stats_records as f64;

	println!();
	println!("dispatch enum overhead, (a') vs (a):           {:+.1}%", (native_enum / native - 1.0) * 100.0);
	println!("uniffi API overhead, (b) vs (a):               {:+.1}%", (uniffi_prob / native - 1.0) * 100.0);
	println!("uniffi API overhead, (b0) vs (a0):             {:+.1}%", (uniffi_fixed / native_fixed - 1.0) * 100.0);
	println!("logger records per route, (b):                 {:.1}", log_calls);
	println!("scorer lookups per route (0-penalty scorer):   {:.0}", lookups);
	println!("adapter conversion cost per lookup, (c')-(b0): {:.0} ns", (uniffi_trait - uniffi_fixed) * 1000.0 / lookups);
	println!("debug_log_liquidity_stats, per record logged:  {:.0} ns ({} records per call)", record_ns, stats_records / 200);

	if let Ok(dir) = std::env::var("LDK_SCORING_BENCH_DIR") {
		std::fs::write(format!("{}/rust.txt", dir), format!("{} {} {} {}\n", uniffi_prob, uniffi_fixed, record_ns, native)).unwrap();
	}
}
