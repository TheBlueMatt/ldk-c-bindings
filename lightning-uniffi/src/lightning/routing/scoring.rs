// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for scoring payment channels.
//!
//! [`ProbabilisticScorer`] may be given to [`find_route`] to score payment channels during path
//! finding when a custom [`ScoreLookUp`] implementation is not needed.
//!
//! # Example
//!
//! ```
//! # extern crate bitcoin;
//! #
//! # use lightning::routing::gossip::NetworkGraph;
//! # use lightning::routing::router::{RouteParameters, find_route};
//! # use lightning::routing::scoring::{ProbabilisticScorer, ProbabilisticScoringFeeParameters, ProbabilisticScoringDecayParameters};
//! # use lightning::sign::KeysManager;
//! # use lightning::util::logger::{Logger, Record};
//! # use bitcoin::secp256k1::PublicKey;
//! #
//! # struct FakeLogger {};
//! # impl Logger for FakeLogger {
//! #     fn log(&self, record: Record) { unimplemented!() }
//! # }
//! # fn find_scored_route(payer: PublicKey, route_params: RouteParameters, network_graph: NetworkGraph<&FakeLogger>) {
//! # let logger = FakeLogger {};
//! #
//! // Use the default channel penalties.
//! let params = ProbabilisticScoringFeeParameters::default();
//! let decay_params = ProbabilisticScoringDecayParameters::default();
//! let scorer = ProbabilisticScorer::new(decay_params, &network_graph, &logger);
//!
//! // Or use custom channel penalties.
//! let params = ProbabilisticScoringFeeParameters {
//! \tliquidity_penalty_multiplier_msat: 2 * 1000,
//! \t..ProbabilisticScoringFeeParameters::default()
//! };
//! let decay_params = ProbabilisticScoringDecayParameters::default();
//! let scorer = ProbabilisticScorer::new(decay_params, &network_graph, &logger);
//! # let random_seed_bytes = [42u8; 32];
//!
//! let route = find_route(&payer, &route_params, &network_graph, None, &logger, &scorer, &params, &random_seed_bytes);
//! # }
//! ```
//!
//! [`find_route`]: crate::routing::router::find_route

/// `ScoreUpdate` is used to update the scorer's internal state after a payment attempt.
#[uniffi::export(with_foreign)]
pub trait ScoreUpdate: Send + Sync {
	/// Handles updating channel penalties after failing to route through a channel.
	fn payment_path_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration);
	/// Handles updating channel penalties after successfully routing along a path.
	fn payment_path_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration);
	/// Handles updating channel penalties after a probe over the given path failed.
	fn probe_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration);
	/// Handles updating channel penalties after a probe over the given path succeeded.
	fn probe_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration);
	/// Scorers may wish to reduce their certainty of channel liquidity information over time.
	/// Thus, this method is provided to allow scorers to observe the passage of time - the holder
	/// of this object should call this method regularly (generally via the
	/// `lightning-background-processor` crate).
	fn time_passed(&self, duration_since_epoch: std::time::Duration);
}

/// A holder for a (possibly foreign-language) implementation of ScoreUpdate,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ScoreUpdateAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ScoreUpdate>,
}
/// Transparent view through which [`ScoreUpdateAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct ScoreUpdateAdapterRef(ScoreUpdateAdapter);
impl core::ops::Deref for ScoreUpdateAdapter {
	type Target = ScoreUpdateAdapterRef;
	fn deref(&self) -> &ScoreUpdateAdapterRef {
		// SAFETY: ScoreUpdateAdapterRef is a repr(transparent) wrapper around ScoreUpdateAdapter
		unsafe { &*(self as *const ScoreUpdateAdapter as *const ScoreUpdateAdapterRef) }
	}
}
impl Clone for ScoreUpdateAdapterRef {
	fn clone(&self) -> Self { ScoreUpdateAdapterRef(self.0.clone()) }
}
impl lightning::routing::scoring::ScoreUpdate for ScoreUpdateAdapterRef {
	fn payment_path_failed(&mut self, path: &lightning::routing::router::Path, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = self.0.inner.payment_path_failed(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), short_channel_id, duration_since_epoch);
		ret
	}
	fn payment_path_successful(&mut self, path: &lightning::routing::router::Path, duration_since_epoch: std::time::Duration) {
		let mut ret = self.0.inner.payment_path_successful(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), duration_since_epoch);
		ret
	}
	fn probe_failed(&mut self, path: &lightning::routing::router::Path, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = self.0.inner.probe_failed(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), short_channel_id, duration_since_epoch);
		ret
	}
	fn probe_successful(&mut self, path: &lightning::routing::router::Path, duration_since_epoch: std::time::Duration) {
		let mut ret = self.0.inner.probe_successful(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), duration_since_epoch);
		ret
	}
	fn time_passed(&mut self, duration_since_epoch: std::time::Duration) {
		let mut ret = self.0.inner.time_passed(duration_since_epoch);
		ret
	}
}
impl lightning::routing::scoring::ScoreUpdate for ScoreUpdateAdapter {
	fn payment_path_failed(&mut self, path: &lightning::routing::router::Path, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = self.inner.payment_path_failed(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), short_channel_id, duration_since_epoch);
		ret
	}
	fn payment_path_successful(&mut self, path: &lightning::routing::router::Path, duration_since_epoch: std::time::Duration) {
		let mut ret = self.inner.payment_path_successful(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), duration_since_epoch);
		ret
	}
	fn probe_failed(&mut self, path: &lightning::routing::router::Path, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = self.inner.probe_failed(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), short_channel_id, duration_since_epoch);
		ret
	}
	fn probe_successful(&mut self, path: &lightning::routing::router::Path, duration_since_epoch: std::time::Duration) {
		let mut ret = self.inner.probe_successful(std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(path)) }), duration_since_epoch);
		ret
	}
	fn time_passed(&mut self, duration_since_epoch: std::time::Duration) {
		let mut ret = self.inner.time_passed(duration_since_epoch);
		ret
	}
}

/// Proposed use of a channel passed as a parameter to [`ScoreLookUp::channel_penalty_msat`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ChannelUsage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::ChannelUsage>,
}
impl core::fmt::Debug for ChannelUsage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelUsage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelUsage {
	/// Constructs a new ChannelUsage given each field
	#[uniffi::constructor]
	pub fn new(amount_msat_arg: u64, inflight_htlc_msat_arg: u64, effective_capacity_arg: crate::lightning::routing::gossip::EffectiveCapacity) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::scoring::ChannelUsage {
			amount_msat: amount_msat_arg,
			inflight_htlc_msat: inflight_htlc_msat_arg,
			effective_capacity: effective_capacity_arg.into_native(),
		}) }
	}
	/// The amount to send through the channel, denominated in millisatoshis.
	pub fn get_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		*inner_val
	}
	/// The amount to send through the channel, denominated in millisatoshis.
	pub fn set_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().amount_msat = val;
	}
	/// Total amount, denominated in millisatoshis, already allocated to send through the channel
	/// as part of a multi-path payment.
	pub fn get_inflight_htlc_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inflight_htlc_msat;
		*inner_val
	}
	/// Total amount, denominated in millisatoshis, already allocated to send through the channel
	/// as part of a multi-path payment.
	pub fn set_inflight_htlc_msat(&self, val: u64) {
		self.inner.write().unwrap().inflight_htlc_msat = val;
	}
	/// The effective capacity of the channel.
	pub fn get_effective_capacity(&self) -> crate::lightning::routing::gossip::EffectiveCapacity {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).effective_capacity;
		crate::lightning::routing::gossip::EffectiveCapacity::from_native(inner_val)
	}
	/// The effective capacity of the channel.
	pub fn set_effective_capacity(&self, val: crate::lightning::routing::gossip::EffectiveCapacity) {
		self.inner.write().unwrap().effective_capacity = val.into_native();
	}
}

/// [`ScoreLookUp`] implementation that uses a fixed penalty.
#[derive(uniffi::Object)]
pub struct FixedPenaltyScorer {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::FixedPenaltyScorer>,
}
#[uniffi::export]
impl FixedPenaltyScorer {
	/// Serialize the FixedPenaltyScorer object into a byte array which can be read by FixedPenaltyScorer::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FixedPenaltyScorer from a byte array, created by FixedPenaltyScorer::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: u64) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = arg_a;
		match <lightning::routing::scoring::FixedPenaltyScorer as lightning::util::ser::ReadableArgs<u64>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a new scorer using `penalty_msat`.
	#[uniffi::constructor]
	pub fn with_penalty(penalty_msat: u64) -> Self {
		let mut ret = <lightning::routing::scoring::FixedPenaltyScorer>::with_penalty(penalty_msat);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

// (Reached by foreign code through the as_score_update view below)
impl crate::lightning::routing::scoring::ScoreUpdate for FixedPenaltyScorer {
	fn payment_path_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_failed(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn payment_path_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_successful(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn probe_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_failed(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn probe_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_successful(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn time_passed(&self, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::time_passed(&mut *self.inner.write().unwrap(), duration_since_epoch);
		ret
	}
}

#[uniffi::export]
impl FixedPenaltyScorer {
	/// This FixedPenaltyScorer as an implementation of ScoreUpdate (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_score_update(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::routing::scoring::ScoreUpdate> {
		self
	}
}

/// [`ScoreLookUp`] implementation using channel success probability distributions.
///
/// Channels are tracked with upper and lower liquidity bounds - when an HTLC fails at a channel,
/// we learn that the upper-bound on the available liquidity is lower than the amount of the HTLC.
/// When a payment is forwarded through a channel (but fails later in the route), we learn the
/// lower-bound on the channel's available liquidity must be at least the value of the HTLC.
///
/// These bounds are then used to determine a success probability using the formula from
/// *Optimally Reliable & Cheap Payment Flows on the Lightning Network* by Rene Pickhardt
/// and Stefan Richter [[1]] (i.e. `(upper_bound - payment_amount) / (upper_bound - lower_bound)`).
///
/// This probability is combined with the [`liquidity_penalty_multiplier_msat`] and
/// [`liquidity_penalty_amount_multiplier_msat`] parameters to calculate a concrete penalty in
/// milli-satoshis. The penalties, when added across all hops, have the property of being linear in
/// terms of the entire path's success probability. This allows the router to directly compare
/// penalties for different paths. See the documentation of those parameters for the exact formulas.
///
/// The liquidity bounds are decayed by halving them every [`liquidity_offset_half_life`].
///
/// Further, we track the history of our upper and lower liquidity bounds for each channel,
/// allowing us to assign a second penalty (using [`historical_liquidity_penalty_multiplier_msat`]
/// and [`historical_liquidity_penalty_amount_multiplier_msat`]) based on the same probability
/// formula, but using the history of a channel rather than our latest estimates for the liquidity
/// bounds.
///
/// [1]: https://arxiv.org/abs/2107.05322
/// [`liquidity_penalty_multiplier_msat`]: ProbabilisticScoringFeeParameters::liquidity_penalty_multiplier_msat
/// [`liquidity_penalty_amount_multiplier_msat`]: ProbabilisticScoringFeeParameters::liquidity_penalty_amount_multiplier_msat
/// [`liquidity_offset_half_life`]: ProbabilisticScoringDecayParameters::liquidity_offset_half_life
/// [`historical_liquidity_penalty_multiplier_msat`]: ProbabilisticScoringFeeParameters::historical_liquidity_penalty_multiplier_msat
/// [`historical_liquidity_penalty_amount_multiplier_msat`]: ProbabilisticScoringFeeParameters::historical_liquidity_penalty_amount_multiplier_msat
#[derive(uniffi::Object)]
pub struct ProbabilisticScorer {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::routing::scoring::MultiThreadedLockableScore<lightning::routing::scoring::ProbabilisticScorer<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl ProbabilisticScorer {
	/// Serialize the ProbabilisticScorer object into a byte array which can be read by ProbabilisticScorer::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*lightning::routing::scoring::LockableScore::read_lock(&*self.inner))
	}
	/// Read a ProbabilisticScorer from a byte array, created by ProbabilisticScorer::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringDecayParameters>, arg_b: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, arg_c: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = ({ let inner_lock = arg_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, std::sync::Arc::clone(&arg_b.inner), crate::lightning::util::logger::LoggerAdapter { inner: arg_c });
		match <lightning::routing::scoring::ProbabilisticScorer<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter> as lightning::util::ser::ReadableArgs<(lightning::routing::scoring::ProbabilisticScoringDecayParameters, std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter)>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a new scorer using the given scoring parameters for sending payments from a node
	/// through a network graph.
	#[uniffi::constructor]
	pub fn new(decay_params: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringDecayParameters>, network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::routing::scoring::ProbabilisticScorer<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter>>::new({ let inner_lock = decay_params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, std::sync::Arc::clone(&network_graph.inner), crate::lightning::util::logger::LoggerAdapter { inner: logger });
		Self { inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new(ret)) }
	}
	/// Dump the contents of this scorer into the configured logger.
	///
	/// Note that this writes roughly one line per channel for which we have a liquidity estimate,
	/// which may be a substantial amount of log output.
	pub fn debug_log_liquidity_stats(&self) {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.debug_log_liquidity_stats();
		ret
	}
	/// Query the estimated minimum and maximum liquidity available for sending a payment over the
	/// channel with `scid` towards the given `target` node.
	pub fn estimated_channel_liquidity_range(&self, scid: u64, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Option<crate::tuples::TupleU64U64> {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.estimated_channel_liquidity_range(scid, &*target.inner.read().unwrap());
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU64U64 { a: orig_a, b: orig_b, } })
	}
	/// Query the historical estimated minimum and maximum liquidity available for sending a
	/// payment over the channel with `scid` towards the given `target` node.
	///
	/// Returns two sets of 32 buckets. The first set describes the lower-bound liquidity history,
	/// the second set describes the upper-bound liquidity history. Each bucket describes the
	/// relative frequency at which we've seen a liquidity bound in the bucket's range relative to
	/// the channel's total capacity, on an arbitrary scale. Because the values are slowly decayed,
	/// more recent data points are weighted more heavily than older datapoints.
	///
	/// Note that the range of each bucket varies by its location to provide more granular results
	/// at the edges of a channel's capacity, where it is more likely to sit.
	///
	/// When scoring, the estimated probability that an upper-/lower-bound lies in a given bucket
	/// is calculated by dividing that bucket's value with the total value of all buckets.
	///
	/// For example, using a lower bucket count for illustrative purposes, a value of
	/// `[0, 0, 0, ..., 0, 32]` indicates that we believe the probability of a bound being very
	/// close to the channel's capacity to be 100%, and have never (recently) seen it in any other
	/// bucket. A value of `[31, 0, 0, ..., 0, 0, 32]` indicates we've seen the bound being both
	/// in the top and bottom bucket, and roughly with similar (recent) frequency.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn historical_estimated_channel_liquidity_probabilities(&self, scid: u64, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Option<crate::tuples::TupleU16Array32U16Array32> {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.historical_estimated_channel_liquidity_probabilities(scid, &*target.inner.read().unwrap());
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU16Array32U16Array32 { a: crate::custom_types::U16Array32(orig_a), b: crate::custom_types::U16Array32(orig_b), } })
	}
	/// Query the probability of payment success sending the given `amount_msat` over the channel
	/// with `scid` towards the given `target` node, based on the historical estimated liquidity
	/// bounds.
	///
	/// Note that probabilities for paths which are highly unlikely to succeed, but not impossible
	/// are capped to a lower-bound of [`PROB_LOWER_BOUND`].
	///
	/// Returns `None` if:
	///  - the given channel is not in the network graph, the provided `target` is not a party to
	///    the channel, or we don't have forwarding parameters for either direction in the channel.
	///  - `allow_fallback_estimation` is *not* set and there is no (or insufficient) historical
	///    data for the given channel.
	///
	/// These are the same bounds as returned by
	/// [`Self::historical_estimated_channel_liquidity_probabilities`] (but not those returned by
	/// [`Self::estimated_channel_liquidity_range`]).
	pub fn historical_estimated_payment_success_probability(&self, scid: u64, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, amount_msat: u64, params: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringFeeParameters>, allow_fallback_estimation: bool) -> Option<f64> {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.historical_estimated_payment_success_probability(scid, &*target.inner.read().unwrap(), amount_msat, &*params.inner.read().unwrap(), allow_fallback_estimation);
		ret.map(|inner_ret| inner_ret)
	}
	/// Query the probability of payment success sending the given `amount_msat` over the channel
	/// with `scid` towards the given `target` node, based on the live estimated liquidity bounds.
	///
	/// Note that probabilities for paths which are highly unlikely to succeed, but not impossible
	/// are capped to a lower-bound of [`PROB_LOWER_BOUND`].
	///
	/// This will return `Some` for any channel which is present in the [`NetworkGraph`], including
	/// if we have no bound information beside the channel's capacity.
	pub fn live_estimated_payment_success_probability(&self, scid: u64, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, amount_msat: u64, params: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringFeeParameters>) -> Option<f64> {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.live_estimated_payment_success_probability(scid, &*target.inner.read().unwrap(), amount_msat, &*params.inner.read().unwrap());
		ret.map(|inner_ret| inner_ret)
	}
	/// Overwrite the scorer state with the given external scores.
	pub fn set_scores(&self, external_scores: std::sync::Arc<crate::lightning::routing::scoring::ChannelLiquidities>) {
		let mut this_lock = lightning::routing::scoring::LockableScore::write_lock(&*self.inner);
		let mut ret = this_lock.set_scores({ let inner_lock = external_scores.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Returns the current scores.
	pub fn scores(&self) -> std::sync::Arc<crate::lightning::routing::scoring::ChannelLiquidities> {
		let mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);
		let mut ret = this_lock.scores();
		std::sync::Arc::new(crate::lightning::routing::scoring::ChannelLiquidities { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

// (Reached by foreign code through the as_score_update view below)
impl crate::lightning::routing::scoring::ScoreUpdate for ProbabilisticScorer {
	fn payment_path_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_failed(&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn payment_path_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_successful(&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn probe_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_failed(&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn probe_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_successful(&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn time_passed(&self, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::time_passed(&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner), duration_since_epoch);
		ret
	}
}

#[uniffi::export]
impl ProbabilisticScorer {
	/// This ProbabilisticScorer as an implementation of ScoreUpdate (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_score_update(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::routing::scoring::ScoreUpdate> {
		self
	}
}

/// Container for live and historical liquidity bounds for each channel.
#[derive(uniffi::Object)]
pub struct ChannelLiquidities {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::ChannelLiquidities>,
}
#[uniffi::export]
impl ChannelLiquidities {
	/// Serialize the ChannelLiquidities object into a byte array which can be read by ChannelLiquidities::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelLiquidities from a byte array, created by ChannelLiquidities::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::scoring::ChannelLiquidities as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
}

/// Parameters for configuring [`ProbabilisticScorer`].
///
/// Used to configure base, liquidity, and amount penalties, the sum of which comprises the channel
/// penalty (i.e., the amount in msats willing to be paid to avoid routing through the channel).
///
/// The penalty applied to any channel by the [`ProbabilisticScorer`] is the sum of each of the
/// parameters here.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ProbabilisticScoringFeeParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::ProbabilisticScoringFeeParameters>,
}
impl core::fmt::Debug for ProbabilisticScoringFeeParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ProbabilisticScoringFeeParameters {
	/// Constructs a ProbabilisticScoringFeeParameters with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// A fixed penalty in msats to apply to each channel.
	///
	/// In testing, a value of roughly 1/10th of [`historical_liquidity_penalty_multiplier_msat`]
	/// (implying scaling all estimated probabilities down by a factor of ~79%) resulted in the
	/// most accurate total success probabilities.
	///
	/// Default value: 5,120 msat (i.e. we're willing to pay 5.12 sats to avoid each additional hop).
	///
	/// [`historical_liquidity_penalty_multiplier_msat`]: Self::historical_liquidity_penalty_multiplier_msat
	pub fn get_base_penalty_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).base_penalty_msat;
		*inner_val
	}
	/// A fixed penalty in msats to apply to each channel.
	///
	/// In testing, a value of roughly 1/10th of [`historical_liquidity_penalty_multiplier_msat`]
	/// (implying scaling all estimated probabilities down by a factor of ~79%) resulted in the
	/// most accurate total success probabilities.
	///
	/// Default value: 5,120 msat (i.e. we're willing to pay 5.12 sats to avoid each additional hop).
	///
	/// [`historical_liquidity_penalty_multiplier_msat`]: Self::historical_liquidity_penalty_multiplier_msat
	pub fn set_base_penalty_msat(&self, val: u64) {
		self.inner.write().unwrap().base_penalty_msat = val;
	}
	/// A multiplier used with the payment amount to calculate a fixed penalty applied to each
	/// channel, in excess of the [`base_penalty_msat`].
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost (i.e.,
	/// fees plus penalty) for large payments. The penalty is computed as the product of this
	/// multiplier and `2^30`ths of the payment amount.
	///
	/// ie `base_penalty_amount_multiplier_msat * amount_msat / 2^30`
	///
	/// In testing, a value of roughly ~100x (1/10th * 2^10) of
	/// [`historical_liquidity_penalty_amount_multiplier_msat`] (implying scaling all estimated
	/// probabilities down by a factor of ~79%) resulted in the most accurate total success
	/// probabilities.
	///
	/// Default value: 655,360 msat (i.e. we're willing to pay roughly 6.1 basis points to avoid
	///                              each additional hop).
	///
	/// [`base_penalty_msat`]: Self::base_penalty_msat
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_base_penalty_amount_multiplier_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).base_penalty_amount_multiplier_msat;
		*inner_val
	}
	/// A multiplier used with the payment amount to calculate a fixed penalty applied to each
	/// channel, in excess of the [`base_penalty_msat`].
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost (i.e.,
	/// fees plus penalty) for large payments. The penalty is computed as the product of this
	/// multiplier and `2^30`ths of the payment amount.
	///
	/// ie `base_penalty_amount_multiplier_msat * amount_msat / 2^30`
	///
	/// In testing, a value of roughly ~100x (1/10th * 2^10) of
	/// [`historical_liquidity_penalty_amount_multiplier_msat`] (implying scaling all estimated
	/// probabilities down by a factor of ~79%) resulted in the most accurate total success
	/// probabilities.
	///
	/// Default value: 655,360 msat (i.e. we're willing to pay roughly 6.1 basis points to avoid
	///                              each additional hop).
	///
	/// [`base_penalty_msat`]: Self::base_penalty_msat
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_base_penalty_amount_multiplier_msat(&self, val: u64) {
		self.inner.write().unwrap().base_penalty_amount_multiplier_msat = val;
	}
	/// A multiplier used in conjunction with the negative `log10` of the channel's success
	/// probability for a payment, as determined by our latest estimates of the channel's
	/// liquidity, to determine the liquidity penalty.
	///
	/// The penalty is based in part on the knowledge learned from prior successful and unsuccessful
	/// payments. This knowledge is decayed over time based on [`liquidity_offset_half_life`]. The
	/// penalty is effectively limited to `2 * liquidity_penalty_multiplier_msat` (corresponding to
	/// lower bounding the success probability to `0.01`) when the amount falls within the
	/// uncertainty bounds of the channel liquidity balance. Amounts above the upper bound will
	/// result in a `u64::max_value` penalty, however.
	///
	/// `-log10(success_probability) * liquidity_penalty_multiplier_msat`
	///
	/// In testing, this scoring model performs much worse than the historical scoring model
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_liquidity_penalty_multiplier_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).liquidity_penalty_multiplier_msat;
		*inner_val
	}
	/// A multiplier used in conjunction with the negative `log10` of the channel's success
	/// probability for a payment, as determined by our latest estimates of the channel's
	/// liquidity, to determine the liquidity penalty.
	///
	/// The penalty is based in part on the knowledge learned from prior successful and unsuccessful
	/// payments. This knowledge is decayed over time based on [`liquidity_offset_half_life`]. The
	/// penalty is effectively limited to `2 * liquidity_penalty_multiplier_msat` (corresponding to
	/// lower bounding the success probability to `0.01`) when the amount falls within the
	/// uncertainty bounds of the channel liquidity balance. Amounts above the upper bound will
	/// result in a `u64::max_value` penalty, however.
	///
	/// `-log10(success_probability) * liquidity_penalty_multiplier_msat`
	///
	/// In testing, this scoring model performs much worse than the historical scoring model
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_liquidity_penalty_multiplier_msat(&self, val: u64) {
		self.inner.write().unwrap().liquidity_penalty_multiplier_msat = val;
	}
	/// A multiplier used in conjunction with the payment amount and the negative `log10` of the
	/// channel's success probability for the total amount flowing over a channel, as determined by
	/// our latest estimates of the channel's liquidity, to determine the amount penalty.
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost (i.e.,
	/// fees plus penalty) for large payments. The penalty is computed as the product of this
	/// multiplier and `2^20`ths of the payment amount, weighted by the negative `log10` of the
	/// success probability.
	///
	/// `-log10(success_probability) * liquidity_penalty_amount_multiplier_msat * amount_msat / 2^20`
	///
	/// In practice, this means for 0.1 success probability (`-log10(0.1) == 1`) each `2^20`th of
	/// the amount will result in a penalty of the multiplier. And, as the success probability
	/// decreases, the negative `log10` weighting will increase dramatically. For higher success
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_liquidity_penalty_amount_multiplier_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).liquidity_penalty_amount_multiplier_msat;
		*inner_val
	}
	/// A multiplier used in conjunction with the payment amount and the negative `log10` of the
	/// channel's success probability for the total amount flowing over a channel, as determined by
	/// our latest estimates of the channel's liquidity, to determine the amount penalty.
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost (i.e.,
	/// fees plus penalty) for large payments. The penalty is computed as the product of this
	/// multiplier and `2^20`ths of the payment amount, weighted by the negative `log10` of the
	/// success probability.
	///
	/// `-log10(success_probability) * liquidity_penalty_amount_multiplier_msat * amount_msat / 2^20`
	///
	/// In practice, this means for 0.1 success probability (`-log10(0.1) == 1`) each `2^20`th of
	/// the amount will result in a penalty of the multiplier. And, as the success probability
	/// decreases, the negative `log10` weighting will increase dramatically. For higher success
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_liquidity_penalty_amount_multiplier_msat(&self, val: u64) {
		self.inner.write().unwrap().liquidity_penalty_amount_multiplier_msat = val;
	}
	/// A multiplier used in conjunction with the negative `log10` of the channel's success
	/// probability for the payment, as determined based on the history of our estimates of the
	/// channel's available liquidity, to determine a penalty.
	///
	/// This penalty is similar to [`liquidity_penalty_multiplier_msat`], however, instead of using
	/// only our latest estimate for the current liquidity available in the channel, it estimates
	/// success probability based on the estimated liquidity available in the channel through
	/// history. Specifically, every time we update our liquidity bounds on a given channel, we
	/// track which of several buckets those bounds fall into, exponentially decaying the
	/// probability of each bucket as new samples are added.
	///
	/// Default value: 50,000 msat (i.e. willing to pay 5 sats to avoid an 80% probability channel,
	///                            or 30 sats to avoid a 25% probability channel).
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_historical_liquidity_penalty_multiplier_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).historical_liquidity_penalty_multiplier_msat;
		*inner_val
	}
	/// A multiplier used in conjunction with the negative `log10` of the channel's success
	/// probability for the payment, as determined based on the history of our estimates of the
	/// channel's available liquidity, to determine a penalty.
	///
	/// This penalty is similar to [`liquidity_penalty_multiplier_msat`], however, instead of using
	/// only our latest estimate for the current liquidity available in the channel, it estimates
	/// success probability based on the estimated liquidity available in the channel through
	/// history. Specifically, every time we update our liquidity bounds on a given channel, we
	/// track which of several buckets those bounds fall into, exponentially decaying the
	/// probability of each bucket as new samples are added.
	///
	/// Default value: 50,000 msat (i.e. willing to pay 5 sats to avoid an 80% probability channel,
	///                            or 30 sats to avoid a 25% probability channel).
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_historical_liquidity_penalty_multiplier_msat(&self, val: u64) {
		self.inner.write().unwrap().historical_liquidity_penalty_multiplier_msat = val;
	}
	/// A multiplier used in conjunction with the payment amount and the negative `log10` of the
	/// channel's success probability for the total amount flowing over a channel, as determined
	/// based on the history of our estimates of the channel's available liquidity, to determine a
	/// penalty.
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost for
	/// large payments. The penalty is computed as the product of this multiplier and `2^20`ths
	/// of the payment amount, weighted by the negative `log10` of the success probability.
	///
	/// This penalty is similar to [`liquidity_penalty_amount_multiplier_msat`], however, instead
	/// of using only our latest estimate for the current liquidity available in the channel, it
	/// estimates success probability based on the estimated liquidity available in the channel
	/// through history. Specifically, every time we update our liquidity bounds on a given
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_historical_liquidity_penalty_amount_multiplier_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).historical_liquidity_penalty_amount_multiplier_msat;
		*inner_val
	}
	/// A multiplier used in conjunction with the payment amount and the negative `log10` of the
	/// channel's success probability for the total amount flowing over a channel, as determined
	/// based on the history of our estimates of the channel's available liquidity, to determine a
	/// penalty.
	///
	/// The purpose of the amount penalty is to avoid having fees dominate the channel cost for
	/// large payments. The penalty is computed as the product of this multiplier and `2^20`ths
	/// of the payment amount, weighted by the negative `log10` of the success probability.
	///
	/// This penalty is similar to [`liquidity_penalty_amount_multiplier_msat`], however, instead
	/// of using only our latest estimate for the current liquidity available in the channel, it
	/// estimates success probability based on the estimated liquidity available in the channel
	/// through history. Specifically, every time we update our liquidity bounds on a given
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_historical_liquidity_penalty_amount_multiplier_msat(&self, val: u64) {
		self.inner.write().unwrap().historical_liquidity_penalty_amount_multiplier_msat = val;
	}
	/// This penalty is applied when `htlc_maximum_msat` is equal to or larger than half of the
	/// channel's capacity, (ie. htlc_maximum_msat >= 0.5 * channel_capacity) which makes us
	/// prefer nodes with a smaller `htlc_maximum_msat`. We treat such nodes preferentially
	/// as this makes balance discovery attacks harder to execute, thereby creating an incentive
	/// to restrict `htlc_maximum_msat` and improve privacy.
	///
	/// Default value: 1,250 msat
	pub fn get_anti_probing_penalty_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).anti_probing_penalty_msat;
		*inner_val
	}
	/// This penalty is applied when `htlc_maximum_msat` is equal to or larger than half of the
	/// channel's capacity, (ie. htlc_maximum_msat >= 0.5 * channel_capacity) which makes us
	/// prefer nodes with a smaller `htlc_maximum_msat`. We treat such nodes preferentially
	/// as this makes balance discovery attacks harder to execute, thereby creating an incentive
	/// to restrict `htlc_maximum_msat` and improve privacy.
	///
	/// Default value: 1,250 msat
	pub fn set_anti_probing_penalty_msat(&self, val: u64) {
		self.inner.write().unwrap().anti_probing_penalty_msat = val;
	}
	/// This penalty is applied when the total amount flowing over a channel exceeds our current
	/// estimate of the channel's available liquidity. The total amount is the amount of the
	/// current HTLC plus any HTLCs which we've sent over the same channel.
	///
	/// Note that in this case all other penalties, including the
	/// [`liquidity_penalty_multiplier_msat`] and [`liquidity_penalty_amount_multiplier_msat`]-based
	/// penalties, as well as the [`base_penalty_msat`] and the [`anti_probing_penalty_msat`], if
	/// applicable, are still included in the overall penalty.
	///
	/// If you wish to avoid creating paths with such channels entirely, setting this to a value of
	/// `u64::max_value()` will guarantee that.
	///
	/// Default value: 1_0000_0000_000 msat (1 Bitcoin)
	///
	/// [`liquidity_penalty_multiplier_msat`]: Self::liquidity_penalty_multiplier_msat
	/// [`liquidity_penalty_amount_multiplier_msat`]: Self::liquidity_penalty_amount_multiplier_msat
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_considered_impossible_penalty_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).considered_impossible_penalty_msat;
		*inner_val
	}
	/// This penalty is applied when the total amount flowing over a channel exceeds our current
	/// estimate of the channel's available liquidity. The total amount is the amount of the
	/// current HTLC plus any HTLCs which we've sent over the same channel.
	///
	/// Note that in this case all other penalties, including the
	/// [`liquidity_penalty_multiplier_msat`] and [`liquidity_penalty_amount_multiplier_msat`]-based
	/// penalties, as well as the [`base_penalty_msat`] and the [`anti_probing_penalty_msat`], if
	/// applicable, are still included in the overall penalty.
	///
	/// If you wish to avoid creating paths with such channels entirely, setting this to a value of
	/// `u64::max_value()` will guarantee that.
	///
	/// Default value: 1_0000_0000_000 msat (1 Bitcoin)
	///
	/// [`liquidity_penalty_multiplier_msat`]: Self::liquidity_penalty_multiplier_msat
	/// [`liquidity_penalty_amount_multiplier_msat`]: Self::liquidity_penalty_amount_multiplier_msat
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_considered_impossible_penalty_msat(&self, val: u64) {
		self.inner.write().unwrap().considered_impossible_penalty_msat = val;
	}
	/// In order to calculate most of the scores above, we must first convert a lower and upper
	/// bound on the available liquidity in a channel into the probability that we think a payment
	/// will succeed. That probability is derived from a Probability Density Function for where we
	/// think the liquidity in a channel likely lies, given such bounds.
	///
	/// If this flag is set, that PDF is simply a constant - we assume that the actual available
	/// liquidity in a channel is just as likely to be at any point between our lower and upper
	/// bounds.
	///
	/// If this flag is *not* set, that PDF is `(x - 0.5*capacity) ^ 2`. That is, we use an
	/// exponential curve which expects the liquidity of a channel to lie \"at the edges\". This
	/// matches experimental results - most routing nodes do not aggressively rebalance their
	/// channels and flows in the network are often unbalanced, leaving liquidity usually
	/// unavailable.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_linear_success_probability(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).linear_success_probability;
		*inner_val
	}
	/// In order to calculate most of the scores above, we must first convert a lower and upper
	/// bound on the available liquidity in a channel into the probability that we think a payment
	/// will succeed. That probability is derived from a Probability Density Function for where we
	/// think the liquidity in a channel likely lies, given such bounds.
	///
	/// If this flag is set, that PDF is simply a constant - we assume that the actual available
	/// liquidity in a channel is just as likely to be at any point between our lower and upper
	/// bounds.
	///
	/// If this flag is *not* set, that PDF is `(x - 0.5*capacity) ^ 2`. That is, we use an
	/// exponential curve which expects the liquidity of a channel to lie \"at the edges\". This
	/// matches experimental results - most routing nodes do not aggressively rebalance their
	/// channels and flows in the network are often unbalanced, leaving liquidity usually
	/// unavailable.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_linear_success_probability(&self, val: bool) {
		self.inner.write().unwrap().linear_success_probability = val;
	}
	/// In order to ensure we have knowledge for as many paths as possible, when probing it makes
	/// sense to bias away from channels for which we have very recent data.
	///
	/// This value is a penalty that is applied based on the last time that we updated the bounds
	/// on the available liquidity in a channel. The specified value is the maximum penalty that
	/// will be applied.
	///
	/// It obviously does not make sense to assign a non-0 value here unless you are using the
	/// pathfinding result for background probing.
	///
	/// Specifically, the following penalty is applied
	/// `probing_diversity_penalty_msat * max(0, (86400 - current time + last update))^2 / 86400^2` is
	///
	/// As this is a maximum value, when setting this you should consider it in relation to the
	/// other values set to ensure that, at maximum, we strongly avoid paths which we recently
	/// tried (similar to if they have a low success probability). For example, you might set this
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_probing_diversity_penalty_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).probing_diversity_penalty_msat;
		*inner_val
	}
	/// In order to ensure we have knowledge for as many paths as possible, when probing it makes
	/// sense to bias away from channels for which we have very recent data.
	///
	/// This value is a penalty that is applied based on the last time that we updated the bounds
	/// on the available liquidity in a channel. The specified value is the maximum penalty that
	/// will be applied.
	///
	/// It obviously does not make sense to assign a non-0 value here unless you are using the
	/// pathfinding result for background probing.
	///
	/// Specifically, the following penalty is applied
	/// `probing_diversity_penalty_msat * max(0, (86400 - current time + last update))^2 / 86400^2` is
	///
	/// As this is a maximum value, when setting this you should consider it in relation to the
	/// other values set to ensure that, at maximum, we strongly avoid paths which we recently
	/// tried (similar to if they have a low success probability). For example, you might set this
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_probing_diversity_penalty_msat(&self, val: u64) {
		self.inner.write().unwrap().probing_diversity_penalty_msat = val;
	}
	/// Marks the node with the given `node_id` as banned,
	/// i.e it will be avoided during path finding.
	pub fn add_banned(&self, node_id: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.add_banned(&*node_id.inner.read().unwrap());
		ret
	}
	/// Marks all nodes in the given list as banned, i.e.,
	/// they will be avoided during path finding.
	pub fn add_banned_from_list(&self, node_ids: Vec<std::sync::Arc<crate::lightning::routing::gossip::NodeId>>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.add_banned_from_list(node_ids.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		ret
	}
	/// Removes the node with the given `node_id` from the list of nodes to avoid.
	pub fn remove_banned(&self, node_id: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.remove_banned(&*node_id.inner.read().unwrap());
		ret
	}
	/// Sets a manual penalty for the given node.
	pub fn set_manual_penalty(&self, node_id: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, penalty: u64) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_manual_penalty(&*node_id.inner.read().unwrap(), penalty);
		ret
	}
	/// Removes the node with the given `node_id` from the list of manual penalties.
	pub fn remove_manual_penalty(&self, node_id: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.remove_manual_penalty(&*node_id.inner.read().unwrap());
		ret
	}
	/// Clears the list of manual penalties that are applied during path finding.
	pub fn clear_manual_penalties(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_manual_penalties();
		ret
	}
}

/// Parameters for configuring [`ProbabilisticScorer`].
///
/// Used to configure decay parameters that are static throughout the lifetime of the scorer.
/// these decay parameters affect the score of the channel penalty and are not changed on a
/// per-route penalty cost call.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ProbabilisticScoringDecayParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::ProbabilisticScoringDecayParameters>,
}
impl core::fmt::Debug for ProbabilisticScoringDecayParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ProbabilisticScoringDecayParameters {
	/// Constructs a new ProbabilisticScoringDecayParameters given each field
	#[uniffi::constructor]
	pub fn new(historical_no_updates_half_life_arg: std::time::Duration, liquidity_offset_half_life_arg: std::time::Duration) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::scoring::ProbabilisticScoringDecayParameters {
			historical_no_updates_half_life: historical_no_updates_half_life_arg,
			liquidity_offset_half_life: liquidity_offset_half_life_arg,
		}) }
	}
	/// Constructs a ProbabilisticScoringDecayParameters with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// If we aren't learning any new datapoints for a channel, the historical liquidity bounds
	/// tracking can simply live on with increasingly stale data. Instead, when a channel has not
	/// seen a liquidity estimate update for this amount of time, the historical datapoints are
	/// decayed by half.
	/// For an example of historical_no_updates_half_life being used see [`historical_estimated_channel_liquidity_probabilities`]
	///
	/// Note that after 16 or more half lives all historical data will be completely gone.
	///
	/// Default value: 14 days
	///
	/// [`historical_estimated_channel_liquidity_probabilities`]: ProbabilisticScorer::historical_estimated_channel_liquidity_probabilities
	pub fn get_historical_no_updates_half_life(&self) -> std::time::Duration {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).historical_no_updates_half_life;
		*inner_val
	}
	/// If we aren't learning any new datapoints for a channel, the historical liquidity bounds
	/// tracking can simply live on with increasingly stale data. Instead, when a channel has not
	/// seen a liquidity estimate update for this amount of time, the historical datapoints are
	/// decayed by half.
	/// For an example of historical_no_updates_half_life being used see [`historical_estimated_channel_liquidity_probabilities`]
	///
	/// Note that after 16 or more half lives all historical data will be completely gone.
	///
	/// Default value: 14 days
	///
	/// [`historical_estimated_channel_liquidity_probabilities`]: ProbabilisticScorer::historical_estimated_channel_liquidity_probabilities
	pub fn set_historical_no_updates_half_life(&self, val: std::time::Duration) {
		self.inner.write().unwrap().historical_no_updates_half_life = val;
	}
	/// Whenever this amount of time elapses since the last update to a channel's liquidity bounds,
	/// the distance from the bounds to \"zero\" is cut in half. In other words, the lower-bound on
	/// the available liquidity is halved and the upper-bound moves half-way to the channel's total
	/// capacity.
	///
	/// Because halving the liquidity bounds grows the uncertainty on the channel's liquidity,
	/// the penalty for an amount within the new bounds may change. See the [`ProbabilisticScorer`]
	/// struct documentation for more info on the way the liquidity bounds are used.
	///
	/// For example, if the channel's capacity is 1 million sats, and the current upper and lower
	/// liquidity bounds are 200,000 sats and 600,000 sats, after this amount of time the upper
	/// and lower liquidity bounds will be decayed to 100,000 and 800,000 sats.
	///
	/// Default value: 30 minutes
	///
	/// # Note
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_liquidity_offset_half_life(&self) -> std::time::Duration {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).liquidity_offset_half_life;
		*inner_val
	}
	/// Whenever this amount of time elapses since the last update to a channel's liquidity bounds,
	/// the distance from the bounds to \"zero\" is cut in half. In other words, the lower-bound on
	/// the available liquidity is halved and the upper-bound moves half-way to the channel's total
	/// capacity.
	///
	/// Because halving the liquidity bounds grows the uncertainty on the channel's liquidity,
	/// the penalty for an amount within the new bounds may change. See the [`ProbabilisticScorer`]
	/// struct documentation for more info on the way the liquidity bounds are used.
	///
	/// For example, if the channel's capacity is 1 million sats, and the current upper and lower
	/// liquidity bounds are 200,000 sats and 600,000 sats, after this amount of time the upper
	/// and lower liquidity bounds will be decayed to 100,000 and 800,000 sats.
	///
	/// Default value: 30 minutes
	///
	/// # Note
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_liquidity_offset_half_life(&self, val: std::time::Duration) {
		self.inner.write().unwrap().liquidity_offset_half_life = val;
	}
}

/// A probabilistic scorer that combines local and external information to score channels. This scorer is
/// shadow-tracking local only scores, so that it becomes possible to cleanly merge external scores when they become
/// available.
///
/// This is useful for nodes that have a limited local view of the network and need to augment their view with scores
/// from an external source to improve payment reliability. The external source may use something like background
/// probing to gather a more complete view of the network. Merging reduces the likelihood of losing unique local data on
/// particular channels.
///
/// Note that only the locally acquired data is persisted. After a restart, the external scores will be lost and must be
/// resupplied.
#[derive(uniffi::Object)]
pub struct CombinedScorer {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::scoring::CombinedScorer<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::logger::LoggerAdapter>>,
}
#[uniffi::export]
impl CombinedScorer {
	/// Serialize the CombinedScorer object into a byte array which can be read by CombinedScorer::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Merge external channel liquidity information into the scorer.
	pub fn merge(&self, external_scores: std::sync::Arc<crate::lightning::routing::scoring::ChannelLiquidities>, duration_since_epoch: std::time::Duration) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.merge({ let inner_lock = external_scores.inner.read().unwrap(); Clone::clone(&*inner_lock) }, duration_since_epoch);
		ret
	}
	/// Overwrite the scorer state with the given external scores.
	pub fn set_scores(&self, external_scores: std::sync::Arc<crate::lightning::routing::scoring::ChannelLiquidities>) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scores({ let inner_lock = external_scores.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
}

// (Reached by foreign code through the as_score_update view below)
impl crate::lightning::routing::scoring::ScoreUpdate for CombinedScorer {
	fn payment_path_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_failed(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn payment_path_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::payment_path_successful(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn probe_failed(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, short_channel_id: u64, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_failed(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), short_channel_id, duration_since_epoch);
		ret
	}
	fn probe_successful(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::probe_successful(&mut *self.inner.write().unwrap(), &*path.inner.read().unwrap(), duration_since_epoch);
		ret
	}
	fn time_passed(&self, duration_since_epoch: std::time::Duration) {
		let mut ret = lightning::routing::scoring::ScoreUpdate::time_passed(&mut *self.inner.write().unwrap(), duration_since_epoch);
		ret
	}
}

#[uniffi::export]
impl CombinedScorer {
	/// This CombinedScorer as an implementation of ScoreUpdate (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_score_update(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::routing::scoring::ScoreUpdate> {
		self
	}
}
