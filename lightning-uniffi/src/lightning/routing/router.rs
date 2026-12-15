// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! The router finds paths within a [`NetworkGraph`] for a payment.

/// A [`Router`] implemented using [`find_route`].
///
/// # Privacy
///
/// Creating [`BlindedPaymentPath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// payment, and thus an `Err` is returned.
///
/// A DefaultRouter keeps the trait implementations it is given alive for as long as it holds them.
/// An implementation given to a DefaultRouter must not, in turn, keep that DefaultRouter alive -
/// directly or through other objects: neither would ever be freed. An implementation which needs
/// the DefaultRouter holds a weak reference (of its language) to the very object the application
/// keeps, or releases its reference at shutdown. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object)]
pub struct DefaultRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::routing::router::DefaultRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger, crate::lightning::sign::AnyEntropySource, std::sync::Arc<lightning::routing::scoring::MultiThreadedLockableScore<crate::lightning::routing::scoring::ScoreImpl>>>>,
}
#[uniffi::export]
impl DefaultRouter {
	/// Creates a new router.
	///
	/// The returned DefaultRouter keeps the implementations passed as `logger` and `entropy_source`
	/// alive for as long as it holds them.
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, scorer: std::sync::Arc<crate::lightning::routing::scoring::MultiThreadedLockableScore>, score_params: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringFeeParameters>) -> Self {
		let mut ret = <lightning::routing::router::DefaultRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger, crate::lightning::sign::AnyEntropySource, std::sync::Arc<lightning::routing::scoring::MultiThreadedLockableScore<crate::lightning::routing::scoring::ScoreImpl>>>>::new(std::sync::Arc::clone(&network_graph.inner), Clone::clone(&*logger), Clone::clone(&*entropy_source), std::sync::Arc::clone(&scorer.inner), { let inner_lock = score_params.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		Self { inner: std::sync::Arc::new(ret) }
	}
}

#[uniffi::export]
impl DefaultRouter {
	/// This DefaultRouter as an implementation of Router (its native implementation of the trait): an
	/// [`AnyRouter`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_router(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::routing::router::AnyRouter> {
		std::sync::Arc::new(crate::lightning::routing::router::AnyRouter { inner: crate::lightning::routing::router::RouterImpl::DefaultRouter(self) })
	}
}

/// A trait defining behavior for routing a payment.
///
/// (This is the interface implementations of Router written against these bindings implement. An
/// implementation is wrapped in an [`AnyRouter`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyRouter`]). An implementation
/// must not, in turn, keep alive anything which holds the implementation - directly or through
/// other objects: neither would ever be freed, nor would anything either of them holds. An
/// implementation which needs such an object holds a weak reference (of its language) to the very
/// object the application keeps, or releases its reference at shutdown. See "Object lifetimes and
/// reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait Router: Send + Sync {
	/// Finds a [`Route`] for a payment between the given `payer` and a payee.
	///
	/// The `payee` and the payment's value are given in [`RouteParameters::payment_params`]
	/// and [`RouteParameters::final_value_msat`], respectively.
	fn find_route(&self, payer: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, inflight_htlcs: std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs>) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError>;
	/// Finds a [`Route`] for a payment between the given `payer` and a payee.
	///
	/// The `payee` and the payment's value are given in [`RouteParameters::payment_params`]
	/// and [`RouteParameters::final_value_msat`], respectively.
	///
	/// Includes a [`PaymentHash`] and a [`PaymentId`] to be able to correlate the request with a specific
	/// payment.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `router_find_route_with_id_default` with itself and its arguments.)
	fn find_route_with_id(&self, payer: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, inflight_htlcs: std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs>, _payment_hash: lightning_types::payment::PaymentHash, _payment_id: lightning::ln::channelmanager::PaymentId) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError>;
	/// Creates [`BlindedPaymentPath`]s for payment to the `recipient` node. The channels in `first_hops`
	/// are assumed to be with the `recipient`'s peers. The payment secret and any constraints are
	/// given in `tlvs`. The `local_node_receive_key` is required to authenticate the blinded payment paths.
	///
	/// While payments will fail if most of `tlvs` is modified, modifying
	/// [`ReceiveTlvs::payment_context`]'s [`PaymentContext::payment_metadata`] fields prior to
	/// blinded path construction is allowed.
	///
	/// [`PaymentContext::payment_metadata`]: crate::blinded_path::payment::PaymentContext::payment_metadata
	fn create_blinded_payment_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, first_hops: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, tlvs: std::sync::Arc<crate::lightning::blinded_path::payment::ReceiveTlvs>, amount_msats: Option<u64>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of Router, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct RouterAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Router>,
}
impl lightning::routing::router::Router for RouterAdapter {
	fn find_route(&self, payer: &bitcoin::secp256k1::PublicKey, route_params: &lightning::routing::router::RouteParameters, first_hops: Option<&[&lightning::ln::channel_state::ChannelDetails]>, inflight_htlcs: lightning::routing::router::InFlightHtlcs) -> Result<lightning::routing::router::Route, &'static str> {
		let mut ret = self.inner.find_route(Clone::clone(payer), std::sync::Arc::new(crate::lightning::routing::router::RouteParameters { inner: std::sync::RwLock::new(Clone::clone(route_params)) }), first_hops.map(|slice_val| slice_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(Clone::clone((*inner_val))) })).collect()), std::sync::Arc::new(crate::lightning::routing::router::InFlightHtlcs { inner: std::sync::RwLock::new(inflight_htlcs) }));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(crate::StrError::Str { msg }) => Err(crate::intern_static_str(msg)),
		}
	}
	fn find_route_with_id(&self, payer: &bitcoin::secp256k1::PublicKey, route_params: &lightning::routing::router::RouteParameters, first_hops: Option<&[&lightning::ln::channel_state::ChannelDetails]>, inflight_htlcs: lightning::routing::router::InFlightHtlcs, _payment_hash: lightning_types::payment::PaymentHash, _payment_id: lightning::ln::channelmanager::PaymentId) -> Result<lightning::routing::router::Route, &'static str> {
		let mut ret = self.inner.find_route_with_id(Clone::clone(payer), std::sync::Arc::new(crate::lightning::routing::router::RouteParameters { inner: std::sync::RwLock::new(Clone::clone(route_params)) }), first_hops.map(|slice_val| slice_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(Clone::clone((*inner_val))) })).collect()), std::sync::Arc::new(crate::lightning::routing::router::InFlightHtlcs { inner: std::sync::RwLock::new(inflight_htlcs) }), _payment_hash, _payment_id);
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(crate::StrError::Str { msg }) => Err(crate::intern_static_str(msg)),
		}
	}
	fn create_blinded_payment_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, first_hops: Vec<lightning::ln::channel_state::ChannelDetails>, tlvs: lightning::blinded_path::payment::ReceiveTlvs, amount_msats: Option<u64>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::payment::BlindedPaymentPath>, ()> {
		let mut ret = self.inner.create_blinded_payment_paths(recipient, std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(local_node_receive_key) }), first_hops.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(inner_ret) })).collect(), std::sync::Arc::new(crate::lightning::blinded_path::payment::ReceiveTlvs { inner: std::sync::RwLock::new(tlvs) }), amount_msats.map(|inner_ret| inner_ret));
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of Router an [`AnyRouter`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`Router`] trait, called through its adapter.
/// This is what native code generic over a Router is instantiated with (through the [`AnyRouter`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum RouterImpl {
	/// A [`crate::lightning::routing::router::DefaultRouter`]
	DefaultRouter(std::sync::Arc<crate::lightning::routing::router::DefaultRouter>),
	/// A (possibly foreign-language) implementation of [`Router`]
	Foreign(RouterAdapter),
}
impl lightning::routing::router::Router for RouterImpl {
	#[inline]
	fn find_route(&self, payer: &bitcoin::secp256k1::PublicKey, route_params: &lightning::routing::router::RouteParameters, first_hops: Option<&[&lightning::ln::channel_state::ChannelDetails]>, inflight_htlcs: lightning::routing::router::InFlightHtlcs) -> Result<lightning::routing::router::Route, &'static str> {
		match self {
			RouterImpl::DefaultRouter(this_impl) => lightning::routing::router::Router::find_route(&*this_impl.inner, payer, route_params, first_hops, inflight_htlcs),
			RouterImpl::Foreign(this_impl) => lightning::routing::router::Router::find_route(this_impl, payer, route_params, first_hops, inflight_htlcs),
		}
	}
	#[inline]
	fn find_route_with_id(&self, payer: &bitcoin::secp256k1::PublicKey, route_params: &lightning::routing::router::RouteParameters, first_hops: Option<&[&lightning::ln::channel_state::ChannelDetails]>, inflight_htlcs: lightning::routing::router::InFlightHtlcs, _payment_hash: lightning_types::payment::PaymentHash, _payment_id: lightning::ln::channelmanager::PaymentId) -> Result<lightning::routing::router::Route, &'static str> {
		match self {
			RouterImpl::DefaultRouter(this_impl) => lightning::routing::router::Router::find_route_with_id(&*this_impl.inner, payer, route_params, first_hops, inflight_htlcs, _payment_hash, _payment_id),
			RouterImpl::Foreign(this_impl) => lightning::routing::router::Router::find_route_with_id(this_impl, payer, route_params, first_hops, inflight_htlcs, _payment_hash, _payment_id),
		}
	}
	#[inline]
	fn create_blinded_payment_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, first_hops: Vec<lightning::ln::channel_state::ChannelDetails>, tlvs: lightning::blinded_path::payment::ReceiveTlvs, amount_msats: Option<u64>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::payment::BlindedPaymentPath>, ()> {
		match self {
			RouterImpl::DefaultRouter(this_impl) => lightning::routing::router::Router::create_blinded_payment_paths(&*this_impl.inner, recipient, local_node_receive_key, first_hops, tlvs, amount_msats, secp_ctx),
			RouterImpl::Foreign(this_impl) => lightning::routing::router::Router::create_blinded_payment_paths(this_impl, recipient, local_node_receive_key, first_hops, tlvs, amount_msats, secp_ctx),
		}
	}
}

/// Some implementation of Router: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`DefaultRouter`]) return this from
/// their `as_router` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`Router`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyRouter` keeps the implementation it holds alive, and so does whatever it is passed to,
/// for as long as that holds it: the application may release the `AnyRouter` itself right after
/// passing it on. An implementation must not store an `AnyRouter` of itself, nor anything else
/// which holds it - directly or through other objects: neither would ever be freed. Make the
/// `AnyRouter` where it is passed instead. An implementation which needs an object it was given to
/// holds a weak reference (of its language) to the very object the application keeps, or releases
/// its reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of
/// these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyRouter {
	/// The implementation held
	pub(crate) inner: RouterImpl,
}
impl core::ops::Deref for AnyRouter {
	type Target = RouterImpl;
	fn deref(&self) -> &RouterImpl { &self.inner }
}
#[uniffi::export]
impl AnyRouter {
	/// Wraps an implementation of the [`Router`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyRouter` keeps `implementation` alive, and so does whatever it is passed to, for
	/// as long as that holds it. Do not store it in `implementation` itself, which would then never be
	/// freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn Router>) -> Self {
		Self { inner: RouterImpl::Foreign(RouterAdapter { inner: implementation }) }
	}
	/// Finds a [`Route`] for a payment between the given `payer` and a payee.
	///
	/// The `payee` and the payment's value are given in [`RouteParameters::payment_params`]
	/// and [`RouteParameters::final_value_msat`], respectively.
	pub fn find_route(&self, payer: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, inflight_htlcs: std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs>) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError> {
		let mut ret = lightning::routing::router::Router::find_route(&self.inner, &payer, &*route_params.inner.read().unwrap(), first_hops.as_ref().map(|v| v.iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..]), { let inner_lock = inflight_htlcs.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::routing::router::Route { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),
		}
	}
	/// Finds a [`Route`] for a payment between the given `payer` and a payee.
	///
	/// The `payee` and the payment's value are given in [`RouteParameters::payment_params`]
	/// and [`RouteParameters::final_value_msat`], respectively.
	///
	/// Includes a [`PaymentHash`] and a [`PaymentId`] to be able to correlate the request with a specific
	/// payment.
	pub fn find_route_with_id(&self, payer: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, inflight_htlcs: std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs>, _payment_hash: lightning_types::payment::PaymentHash, _payment_id: lightning::ln::channelmanager::PaymentId) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError> {
		let mut ret = lightning::routing::router::Router::find_route_with_id(&self.inner, &payer, &*route_params.inner.read().unwrap(), first_hops.as_ref().map(|v| v.iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..]), { let inner_lock = inflight_htlcs.inner.read().unwrap(); Clone::clone(&*inner_lock) }, _payment_hash, _payment_id);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::routing::router::Route { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),
		}
	}
	/// Creates [`BlindedPaymentPath`]s for payment to the `recipient` node. The channels in `first_hops`
	/// are assumed to be with the `recipient`'s peers. The payment secret and any constraints are
	/// given in `tlvs`. The `local_node_receive_key` is required to authenticate the blinded payment paths.
	///
	/// While payments will fail if most of `tlvs` is modified, modifying
	/// [`ReceiveTlvs::payment_context`]'s [`PaymentContext::payment_metadata`] fields prior to
	/// blinded path construction is allowed.
	///
	/// [`PaymentContext::payment_metadata`]: crate::blinded_path::payment::PaymentContext::payment_metadata
	pub fn create_blinded_payment_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, first_hops: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, tlvs: std::sync::Arc<crate::lightning::blinded_path::payment::ReceiveTlvs>, amount_msats: Option<u64>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, crate::UnitError> {
		let mut ret = lightning::routing::router::Router::create_blinded_payment_paths(&self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, first_hops.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), { let inner_lock = tlvs.inner.read().unwrap(); Clone::clone(&*inner_lock) }, amount_msats.map(|inner_arg| inner_arg), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPaymentPath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// rust-lightning's default implementation of `Router::find_route_with_id`, for implementations of Router which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `find_route_with_id` is not called).
///
/// Finds a [`Route`] for a payment between the given `payer` and a payee.
///
/// The `payee` and the payment's value are given in [`RouteParameters::payment_params`]
/// and [`RouteParameters::final_value_msat`], respectively.
///
/// Includes a [`PaymentHash`] and a [`PaymentId`] to be able to correlate the request with a specific
/// payment.
#[uniffi::export]
pub fn router_find_route_with_id_default(this: std::sync::Arc<dyn Router>, payer: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, inflight_htlcs: std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs>, _payment_hash: lightning_types::payment::PaymentHash, _payment_id: lightning::ln::channelmanager::PaymentId) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `find_route_with_id` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(RouterAdapter);
	impl lightning::routing::router::Router for DefaultOnly {
		fn find_route(&self, payer: &bitcoin::secp256k1::PublicKey, route_params: &lightning::routing::router::RouteParameters, first_hops: Option<&[&lightning::ln::channel_state::ChannelDetails]>, inflight_htlcs: lightning::routing::router::InFlightHtlcs) -> Result<lightning::routing::router::Route, &'static str> {
			<RouterAdapter as lightning::routing::router::Router>::find_route(&self.0, payer, route_params, first_hops, inflight_htlcs)
		}
		fn create_blinded_payment_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, first_hops: Vec<lightning::ln::channel_state::ChannelDetails>, tlvs: lightning::blinded_path::payment::ReceiveTlvs, amount_msats: Option<u64>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::payment::BlindedPaymentPath>, ()> {
			<RouterAdapter as lightning::routing::router::Router>::create_blinded_payment_paths(&self.0, recipient, local_node_receive_key, first_hops, tlvs, amount_msats, secp_ctx)
		}
	}
	let mut default_only = DefaultOnly(RouterAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::routing::router::Router>::find_route_with_id(&default_only, &payer, &*route_params.inner.read().unwrap(), first_hops.as_ref().map(|v| v.iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..]), { let inner_lock = inflight_htlcs.inner.read().unwrap(); Clone::clone(&*inner_lock) }, _payment_hash, _payment_id);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::routing::router::Route { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),
	}
}

/// A data structure for tracking in-flight HTLCs. May be used during pathfinding to account for
/// in-use channel liquidity.
#[derive(uniffi::Object)]
pub struct InFlightHtlcs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::InFlightHtlcs>,
}
#[uniffi::export]
impl InFlightHtlcs {
	/// Creates a copy of this InFlightHtlcs: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs an empty `InFlightHtlcs`.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::routing::router::InFlightHtlcs>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Takes in a path with payer's node id and adds the path's details to `InFlightHtlcs`.
	pub fn process_path(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>, payer_node_id: bitcoin::secp256k1::PublicKey) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.process_path(&*path.inner.read().unwrap(), payer_node_id);
		ret
	}
	/// Adds a known HTLC given the public key of the HTLC source, target, and short channel
	/// id.
	pub fn add_inflight_htlc(&self, source: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, channel_scid: u64, used_msat: u64) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.add_inflight_htlc(&*source.inner.read().unwrap(), &*target.inner.read().unwrap(), channel_scid, used_msat);
		ret
	}
	/// Returns liquidity in msat given the public key of the HTLC source, target, and short channel
	/// id.
	pub fn used_liquidity_msat(&self, source: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, channel_scid: u64) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.used_liquidity_msat(&*source.inner.read().unwrap(), &*target.inner.read().unwrap(), channel_scid);
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns liquidity in msat given the blinded path introduction point and blinding point.
	pub fn used_blinded_liquidity_msat(&self, introduction_point: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, blinding_point: bitcoin::secp256k1::PublicKey) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.used_blinded_liquidity_msat({ let inner_lock = introduction_point.inner.read().unwrap(); Clone::clone(&*inner_lock) }, blinding_point);
		ret.map(|inner_ret| inner_ret)
	}
}

/// A hop in a route, and additional metadata about it. \"Hop\" is defined as a node and the channel
/// that leads to it.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RouteHop {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::RouteHop>,
}
impl core::fmt::Debug for RouteHop {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RouteHop {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RouteHop {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RouteHop {
	/// Constructs a new RouteHop given each field
	#[uniffi::constructor]
	pub fn new(pubkey_arg: bitcoin::secp256k1::PublicKey, node_features_arg: std::sync::Arc<crate::lightning_types::features::NodeFeatures>, short_channel_id_arg: u64, channel_features_arg: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>, fee_msat_arg: u64, cltv_expiry_delta_arg: u32, maybe_announced_channel_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::RouteHop {
			pubkey: pubkey_arg,
			node_features: { let inner_lock = node_features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			short_channel_id: short_channel_id_arg,
			channel_features: { let inner_lock = channel_features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_msat: fee_msat_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			maybe_announced_channel: maybe_announced_channel_arg,
		}) }
	}
	/// Serialize the RouteHop object into a byte array which can be read by RouteHop::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RouteHop from a byte array, created by RouteHop::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::RouteHop as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The node_id of the node at this hop.
	pub fn get_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).pubkey;
		Clone::clone(inner_val)
	}
	/// The node_id of the node at this hop.
	pub fn set_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().pubkey = val;
	}
	/// The node_announcement features of the node at this hop. For the last hop, these may be
	/// amended to match the features present in the invoice this node generated.
	///
	/// The returned value is a copy: changing it does not change this RouteHop. To change this
	/// RouteHop, pass the changed value to `set_node_features`.
	pub fn get_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_features;
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The node_announcement features of the node at this hop. For the last hop, these may be
	/// amended to match the features present in the invoice this node generated.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RouteHop.
	pub fn set_node_features(&self, val: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) {
		self.inner.write().unwrap().node_features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The channel that should be used from the previous hop to reach this node.
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		*inner_val
	}
	/// The channel that should be used from the previous hop to reach this node.
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// The channel_announcement features of the channel that should be used from the previous hop
	/// to reach this node.
	///
	/// The returned value is a copy: changing it does not change this RouteHop. To change this
	/// RouteHop, pass the changed value to `set_channel_features`.
	pub fn get_channel_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_features;
		std::sync::Arc::new(crate::lightning_types::features::ChannelFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel_announcement features of the channel that should be used from the previous hop
	/// to reach this node.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RouteHop.
	pub fn set_channel_features(&self, val: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>) {
		self.inner.write().unwrap().channel_features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The fee taken on this hop (for paying for the use of the *next* channel in the path).
	///
	/// If this is the last hop in [`Path::hops`]:
	/// * if we're sending to a [`BlindedPaymentPath`], this is the fee paid for use of the entire
	///   blinded path (including any Trampoline hops)
	/// * otherwise, this is the full value of this [`Path`]'s part of the payment
	pub fn get_fee_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_msat;
		*inner_val
	}
	/// The fee taken on this hop (for paying for the use of the *next* channel in the path).
	///
	/// If this is the last hop in [`Path::hops`]:
	/// * if we're sending to a [`BlindedPaymentPath`], this is the fee paid for use of the entire
	///   blinded path (including any Trampoline hops)
	/// * otherwise, this is the full value of this [`Path`]'s part of the payment
	pub fn set_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().fee_msat = val;
	}
	/// The CLTV delta added for this hop.
	/// If this is the last hop in [`Path::hops`]:
	/// * if we're sending to a [`BlindedPaymentPath`] *with* trampoline hops, this is the CLTV
	///   delta for the entire blinded path including the trampoline hops, and is thus equal to the
	///   sum of [`TrampolineHop::cltv_expiry_delta`] for all the [`BlindedTail::trampoline_hops`].
	/// * if we're sending to a [`BlindedPaymentPath`], *without* trampoline hops, this is the CLTV
	///   delta for the entire blinded path (including
	///   [`BlindedTail::excess_final_cltv_expiry_delta`]).
	/// * otherwise, this is the CLTV delta expected at the destination
	pub fn get_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The CLTV delta added for this hop.
	/// If this is the last hop in [`Path::hops`]:
	/// * if we're sending to a [`BlindedPaymentPath`] *with* trampoline hops, this is the CLTV
	///   delta for the entire blinded path including the trampoline hops, and is thus equal to the
	///   sum of [`TrampolineHop::cltv_expiry_delta`] for all the [`BlindedTail::trampoline_hops`].
	/// * if we're sending to a [`BlindedPaymentPath`], *without* trampoline hops, this is the CLTV
	///   delta for the entire blinded path (including
	///   [`BlindedTail::excess_final_cltv_expiry_delta`]).
	/// * otherwise, this is the CLTV delta expected at the destination
	pub fn set_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Indicates whether this hop is possibly announced in the public network graph.
	///
	/// Will be `true` if the channel was sourced from the public network graph or is one of our
	/// announced channels. Will be `false` for route hint hops whose `short_channel_id` did not
	/// resolve to a known public channel towards the hop's target, e.g., because it is an alias
	/// which isn't trusted to refer to a public channel.
	///
	/// If this is `false`, a failure at this hop will never cause the channel with the given
	/// `short_channel_id` to be removed from the network graph.
	///
	/// Will be `true` for objects serialized with LDK version 0.0.116 and before.
	pub fn get_maybe_announced_channel(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).maybe_announced_channel;
		*inner_val
	}
	/// Indicates whether this hop is possibly announced in the public network graph.
	///
	/// Will be `true` if the channel was sourced from the public network graph or is one of our
	/// announced channels. Will be `false` for route hint hops whose `short_channel_id` did not
	/// resolve to a known public channel towards the hop's target, e.g., because it is an alias
	/// which isn't trusted to refer to a public channel.
	///
	/// If this is `false`, a failure at this hop will never cause the channel with the given
	/// `short_channel_id` to be removed from the network graph.
	///
	/// Will be `true` for objects serialized with LDK version 0.0.116 and before.
	pub fn set_maybe_announced_channel(&self, val: bool) {
		self.inner.write().unwrap().maybe_announced_channel = val;
	}
	/// Creates a copy of this RouteHop: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A Trampoline hop in a route, and additional metadata about it. \"Hop\" is defined as a node.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TrampolineHop {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::TrampolineHop>,
}
impl core::fmt::Debug for TrampolineHop {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TrampolineHop {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TrampolineHop {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TrampolineHop {
	/// Constructs a new TrampolineHop given each field
	#[uniffi::constructor]
	pub fn new(pubkey_arg: bitcoin::secp256k1::PublicKey, node_features_arg: std::sync::Arc<crate::lightning_types::features::NodeFeatures>, fee_msat_arg: u64, cltv_expiry_delta_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::TrampolineHop {
			pubkey: pubkey_arg,
			node_features: { let inner_lock = node_features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_msat: fee_msat_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
		}) }
	}
	/// Serialize the TrampolineHop object into a byte array which can be read by TrampolineHop::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TrampolineHop from a byte array, created by TrampolineHop::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::TrampolineHop as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The node_id of the node at this hop.
	pub fn get_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).pubkey;
		Clone::clone(inner_val)
	}
	/// The node_id of the node at this hop.
	pub fn set_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().pubkey = val;
	}
	/// The node_announcement features of the node at this hop.
	///
	/// The returned value is a copy: changing it does not change this TrampolineHop. To change this
	/// TrampolineHop, pass the changed value to `set_node_features`.
	pub fn get_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_features;
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The node_announcement features of the node at this hop.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TrampolineHop.
	pub fn set_node_features(&self, val: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) {
		self.inner.write().unwrap().node_features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The fee this hop should use to pay for routing towards the next Trampoline hop, or to the
	/// recipient if this is the last Trampoline hop.
	/// If this is the last Trampoline hop within [`BlindedTail`], this is the fee paid for the use of
	/// the entire blinded path.
	pub fn get_fee_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_msat;
		*inner_val
	}
	/// The fee this hop should use to pay for routing towards the next Trampoline hop, or to the
	/// recipient if this is the last Trampoline hop.
	/// If this is the last Trampoline hop within [`BlindedTail`], this is the fee paid for the use of
	/// the entire blinded path.
	pub fn set_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().fee_msat = val;
	}
	/// The CLTV delta added for this hop.
	///
	/// If this is the last Trampoline hop within [`BlindedTail`], this is the CLTV delta for the entire
	/// blinded path (including the [`BlindedTail::excess_final_cltv_expiry_delta`]).
	pub fn get_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The CLTV delta added for this hop.
	///
	/// If this is the last Trampoline hop within [`BlindedTail`], this is the CLTV delta for the entire
	/// blinded path (including the [`BlindedTail::excess_final_cltv_expiry_delta`]).
	pub fn set_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Creates a copy of this TrampolineHop: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The blinded portion of a [`Path`], if we're routing to a recipient who provided blinded paths in
/// their [`Bolt12Invoice`].
///
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct BlindedTail {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::BlindedTail>,
}
impl core::fmt::Debug for BlindedTail {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for BlindedTail {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for BlindedTail {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl BlindedTail {
	/// Constructs a new BlindedTail given each field
	#[uniffi::constructor]
	pub fn new(trampoline_hops_arg: Vec<std::sync::Arc<crate::lightning::routing::router::TrampolineHop>>, hops_arg: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>, blinding_point_arg: bitcoin::secp256k1::PublicKey, excess_final_cltv_expiry_delta_arg: u32, final_value_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::BlindedTail {
			trampoline_hops: trampoline_hops_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			hops: hops_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			blinding_point: blinding_point_arg,
			excess_final_cltv_expiry_delta: excess_final_cltv_expiry_delta_arg,
			final_value_msat: final_value_msat_arg,
		}) }
	}
	/// Serialize the BlindedTail object into a byte array which can be read by BlindedTail::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedTail from a byte array, created by BlindedTail::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::BlindedTail as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The list of unblinded Trampoline hops. When using Trampoline, must contain at least one hop.
	///
	/// Note that the first [`TrampolineHop`] node must also be present as the last [`RouteHop`] node,
	/// where the [`RouteHop`]'s fee_msat is the fee paid for use of the entire blinded path, including
	/// any Trampoline hops.
	///
	/// The returned value is a copy: changing it does not change this BlindedTail. To change this
	/// BlindedTail, pass the changed value to `set_trampoline_hops`.
	pub fn get_trampoline_hops(&self) -> Vec<std::sync::Arc<crate::lightning::routing::router::TrampolineHop>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).trampoline_hops;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::router::TrampolineHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The list of unblinded Trampoline hops. When using Trampoline, must contain at least one hop.
	///
	/// Note that the first [`TrampolineHop`] node must also be present as the last [`RouteHop`] node,
	/// where the [`RouteHop`]'s fee_msat is the fee paid for use of the entire blinded path, including
	/// any Trampoline hops.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this BlindedTail.
	pub fn set_trampoline_hops(&self, val: Vec<std::sync::Arc<crate::lightning::routing::router::TrampolineHop>>) {
		self.inner.write().unwrap().trampoline_hops = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The hops of the [`BlindedPaymentPath`] provided by the recipient.
	///
	/// The returned value is a copy: changing it does not change this BlindedTail. To change this
	/// BlindedTail, pass the changed value to `set_hops`.
	pub fn get_hops(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hops;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::BlindedHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The hops of the [`BlindedPaymentPath`] provided by the recipient.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this BlindedTail.
	pub fn set_hops(&self, val: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>) {
		self.inner.write().unwrap().hops = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The blinding point of the [`BlindedPaymentPath`] provided by the recipient.
	pub fn get_blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).blinding_point;
		Clone::clone(inner_val)
	}
	/// The blinding point of the [`BlindedPaymentPath`] provided by the recipient.
	pub fn set_blinding_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().blinding_point = val;
	}
	/// Excess CLTV delta added to the recipient's CLTV expiry to deter intermediate nodes from
	/// inferring the destination. May be 0.
	pub fn get_excess_final_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).excess_final_cltv_expiry_delta;
		*inner_val
	}
	/// Excess CLTV delta added to the recipient's CLTV expiry to deter intermediate nodes from
	/// inferring the destination. May be 0.
	pub fn set_excess_final_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().excess_final_cltv_expiry_delta = val;
	}
	/// The total amount paid on this [`Path`], excluding the fees.
	pub fn get_final_value_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).final_value_msat;
		*inner_val
	}
	/// The total amount paid on this [`Path`], excluding the fees.
	pub fn set_final_value_msat(&self, val: u64) {
		self.inner.write().unwrap().final_value_msat = val;
	}
	/// Creates a copy of this BlindedTail: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A path in a [`Route`] to the payment recipient. Must always be at least length one.
/// If no [`Path::blinded_tail`] is present, then [`Path::hops`] length may be up to 19.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Path {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::Path>,
}
impl core::fmt::Debug for Path {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Path {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Path {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Path {
	/// Constructs a new Path given each field
	#[uniffi::constructor]
	pub fn new(hops_arg: Vec<std::sync::Arc<crate::lightning::routing::router::RouteHop>>, blinded_tail_arg: Option<std::sync::Arc<crate::lightning::routing::router::BlindedTail>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::Path {
			hops: hops_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			blinded_tail: blinded_tail_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the Path object into a byte array which can be read by Path::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Path from a byte array, created by Path::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::Path as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The list of unblinded hops in this [`Path`]. Must be at least length one.
	///
	/// The returned value is a copy: changing it does not change this Path. To change this
	/// Path, pass the changed value to `set_hops`.
	pub fn get_hops(&self) -> Vec<std::sync::Arc<crate::lightning::routing::router::RouteHop>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hops;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::router::RouteHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The list of unblinded hops in this [`Path`]. Must be at least length one.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Path.
	pub fn set_hops(&self, val: Vec<std::sync::Arc<crate::lightning::routing::router::RouteHop>>) {
		self.inner.write().unwrap().hops = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The blinded path at which this path terminates, if we're sending to one, and its metadata.
	///
	/// The returned value is a copy: changing it does not change this Path. To change this
	/// Path, pass the changed value to `set_blinded_tail`.
	pub fn get_blinded_tail(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::BlindedTail>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).blinded_tail;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::router::BlindedTail { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The blinded path at which this path terminates, if we're sending to one, and its metadata.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Path.
	pub fn set_blinded_tail(&self, val: Option<std::sync::Arc<crate::lightning::routing::router::BlindedTail>>) {
		self.inner.write().unwrap().blinded_tail = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this Path: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Gets the fees for a given path, excluding any excess paid to the recipient.
	pub fn fee_msat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fee_msat();
		ret
	}
	/// Gets the total amount paid on this [`Path`], excluding the fees.
	pub fn final_value_msat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.final_value_msat();
		ret
	}
	/// Gets the final hop's CLTV expiry delta, if there's a final non-blinded hop.
	pub fn final_cltv_expiry_delta(&self) -> Option<u32> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.final_cltv_expiry_delta();
		ret.map(|inner_ret| inner_ret)
	}
	/// Gets the total CLTV expiry delta which will be added to the current block height (plus some
	/// extra headroom) when sending the HTLC
	pub fn total_cltv_expiry_delta(&self) -> u32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.total_cltv_expiry_delta();
		ret
	}
	/// True if this [`Path`] has at least one Trampoline hop.
	pub fn has_trampoline_hops(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.has_trampoline_hops();
		ret
	}
}

/// A route directs a payment from the sender (us) to the recipient. If the recipient supports MPP,
/// it can take multiple paths. Each path is composed of one or more hops through the network.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Route {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::Route>,
}
impl core::fmt::Debug for Route {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Route {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Route {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Route {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Route {
	/// Constructs a new Route given each field
	#[uniffi::constructor]
	pub fn new(paths_arg: Vec<std::sync::Arc<crate::lightning::routing::router::Path>>, route_params_arg: Option<std::sync::Arc<crate::lightning::routing::router::RouteParameters>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::Route {
			paths: paths_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			route_params: route_params_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the Route object into a byte array which can be read by Route::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Route from a byte array, created by Route::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::Route as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The list of [`Path`]s taken for a single (potentially-)multi-part payment. If no
	/// [`BlindedTail`]s are present, then the pubkey of the last [`RouteHop`] in each path must be
	/// the same.
	///
	/// The returned value is a copy: changing it does not change this Route. To change this
	/// Route, pass the changed value to `set_paths`.
	pub fn get_paths(&self) -> Vec<std::sync::Arc<crate::lightning::routing::router::Path>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).paths;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::router::Path { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The list of [`Path`]s taken for a single (potentially-)multi-part payment. If no
	/// [`BlindedTail`]s are present, then the pubkey of the last [`RouteHop`] in each path must be
	/// the same.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Route.
	pub fn set_paths(&self, val: Vec<std::sync::Arc<crate::lightning::routing::router::Path>>) {
		self.inner.write().unwrap().paths = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The `route_params` parameter passed to [`find_route`].
	///
	/// This is used by `ChannelManager` to track information which may be required for retries.
	///
	/// Will be `None` for objects serialized with LDK versions prior to 0.0.117. This field will
	/// soon move to being required and must always be set.
	///
	/// The returned value is a copy: changing it does not change this Route. To change this
	/// Route, pass the changed value to `set_route_params`.
	pub fn get_route_params(&self) -> Option<std::sync::Arc<crate::lightning::routing::router::RouteParameters>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).route_params;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::router::RouteParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The `route_params` parameter passed to [`find_route`].
	///
	/// This is used by `ChannelManager` to track information which may be required for retries.
	///
	/// Will be `None` for objects serialized with LDK versions prior to 0.0.117. This field will
	/// soon move to being required and must always be set.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Route.
	pub fn set_route_params(&self, val: Option<std::sync::Arc<crate::lightning::routing::router::RouteParameters>>) {
		self.inner.write().unwrap().route_params = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this Route: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the total amount of fees paid on this [`Route`].
	///
	/// For objects serialized with LDK 0.0.117 and after, this includes any extra payment made to
	/// the recipient, which can happen in excess of the amount passed to [`find_route`] via
	/// [`RouteParameters::final_value_msat`], if we had to reach the [`htlc_minimum_msat`] limits.
	///
	/// [`htlc_minimum_msat`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_update-message
	pub fn get_total_fees(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_total_fees();
		ret
	}
	/// Returns the total amount paid on this [`Route`], excluding the fees.
	///
	/// Might be more than requested as part of the given [`RouteParameters::final_value_msat`] if
	/// we had to reach the [`htlc_minimum_msat`] limits.
	///
	/// [`htlc_minimum_msat`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_update-message
	pub fn get_total_amount(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_total_amount();
		ret
	}
}

/// Parameters needed to find a [`Route`].
///
/// Passed to [`find_route`] and [`build_route_from_hops`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RouteParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::RouteParameters>,
}
impl core::fmt::Debug for RouteParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RouteParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RouteParameters {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RouteParameters {
	/// Constructs a new RouteParameters given each field
	#[uniffi::constructor]
	pub fn new(payment_params_arg: std::sync::Arc<crate::lightning::routing::router::PaymentParameters>, final_value_msat_arg: u64, max_total_routing_fee_msat_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::RouteParameters {
			payment_params: { let inner_lock = payment_params_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			final_value_msat: final_value_msat_arg,
			max_total_routing_fee_msat: max_total_routing_fee_msat_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the RouteParameters object into a byte array which can be read by RouteParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RouteParameters from a byte array, created by RouteParameters::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::RouteParameters as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The parameters of the failed payment path.
	///
	/// The returned value is a copy: changing it does not change this RouteParameters. To change this
	/// RouteParameters, pass the changed value to `set_payment_params`.
	pub fn get_payment_params(&self) -> std::sync::Arc<crate::lightning::routing::router::PaymentParameters> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_params;
		std::sync::Arc::new(crate::lightning::routing::router::PaymentParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The parameters of the failed payment path.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RouteParameters.
	pub fn set_payment_params(&self, val: std::sync::Arc<crate::lightning::routing::router::PaymentParameters>) {
		self.inner.write().unwrap().payment_params = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The amount in msats sent on the failed payment path.
	pub fn get_final_value_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).final_value_msat;
		*inner_val
	}
	/// The amount in msats sent on the failed payment path.
	pub fn set_final_value_msat(&self, val: u64) {
		self.inner.write().unwrap().final_value_msat = val;
	}
	/// The maximum total fees, in millisatoshi, that may accrue during route finding.
	///
	/// This limit also applies to the total fees that may arise while retrying failed payment
	/// paths.
	///
	/// Note that values below a few sats may result in some paths being spuriously ignored.
	pub fn get_max_total_routing_fee_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_total_routing_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The maximum total fees, in millisatoshi, that may accrue during route finding.
	///
	/// This limit also applies to the total fees that may arise while retrying failed payment
	/// paths.
	///
	/// Note that values below a few sats may result in some paths being spuriously ignored.
	pub fn set_max_total_routing_fee_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().max_total_routing_fee_msat = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this RouteParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs [`RouteParameters`] from the given [`PaymentParameters`] and a payment amount.
	///
	/// [`Self::max_total_routing_fee_msat`] defaults to 1% of the payment amount + 50 sats
	#[uniffi::constructor]
	pub fn from_payment_params_and_value(payment_params: std::sync::Arc<crate::lightning::routing::router::PaymentParameters>, final_value_msat: u64) -> Self {
		let mut ret = <lightning::routing::router::RouteParameters>::from_payment_params_and_value({ let inner_lock = payment_params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, final_value_msat);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Sets the maximum number of hops that can be included in a payment path, based on the provided
	/// [`RecipientOnionFields`] and blinded paths.
	pub fn set_max_path_length(&self, recipient_onion: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>, is_keysend: bool, best_block_height: u32) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_max_path_length(&*recipient_onion.inner.read().unwrap(), is_keysend, best_block_height);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Information used to route a payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PaymentParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::PaymentParameters>,
}
impl core::fmt::Debug for PaymentParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PaymentParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PaymentParameters {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PaymentParameters {
	/// Constructs a new PaymentParameters given each field
	#[uniffi::constructor]
	pub fn new(payee_arg: crate::lightning::routing::router::Payee, expiry_time_arg: Option<u64>, max_total_cltv_expiry_delta_arg: u32, max_path_count_arg: u8, max_path_length_arg: u8, max_channel_saturation_power_of_half_arg: u8, previously_failed_channels_arg: Vec<u64>, previously_failed_blinded_path_idxs_arg: Vec<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::PaymentParameters {
			payee: payee_arg.into_native(),
			expiry_time: expiry_time_arg.map(|inner_arg| inner_arg),
			max_total_cltv_expiry_delta: max_total_cltv_expiry_delta_arg,
			max_path_count: max_path_count_arg,
			max_path_length: max_path_length_arg,
			max_channel_saturation_power_of_half: max_channel_saturation_power_of_half_arg,
			previously_failed_channels: previously_failed_channels_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			previously_failed_blinded_path_idxs: previously_failed_blinded_path_idxs_arg.into_iter().map(|inner_arg| inner_arg).collect(),
		}) }
	}
	/// Serialize the PaymentParameters object into a byte array which can be read by PaymentParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PaymentParameters from a byte array, created by PaymentParameters::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: u32) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = arg_a;
		match <lightning::routing::router::PaymentParameters as lightning::util::ser::ReadableArgs<u32>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Information about the payee, such as their features and route hints for their channels.
	///
	/// The returned value is a copy: changing it does not change this PaymentParameters. To change this
	/// PaymentParameters, pass the changed value to `set_payee`.
	pub fn get_payee(&self) -> crate::lightning::routing::router::Payee {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payee;
		crate::lightning::routing::router::Payee::from_native(inner_val)
	}
	/// Information about the payee, such as their features and route hints for their channels.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this PaymentParameters.
	pub fn set_payee(&self, val: crate::lightning::routing::router::Payee) {
		self.inner.write().unwrap().payee = val.into_native();
	}
	/// Expiration of a payment to the payee, in seconds relative to the UNIX epoch.
	pub fn get_expiry_time(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expiry_time;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Expiration of a payment to the payee, in seconds relative to the UNIX epoch.
	pub fn set_expiry_time(&self, val: Option<u64>) {
		self.inner.write().unwrap().expiry_time = val.map(|inner_arg| inner_arg);
	}
	/// The maximum total CLTV delta we accept for the route.
	/// Defaults to [`DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`].
	pub fn get_max_total_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_total_cltv_expiry_delta;
		*inner_val
	}
	/// The maximum total CLTV delta we accept for the route.
	/// Defaults to [`DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`].
	pub fn set_max_total_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().max_total_cltv_expiry_delta = val;
	}
	/// The maximum number of paths that may be used by (MPP) payments.
	/// Defaults to [`DEFAULT_MAX_PATH_COUNT`].
	pub fn get_max_path_count(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_path_count;
		*inner_val
	}
	/// The maximum number of paths that may be used by (MPP) payments.
	/// Defaults to [`DEFAULT_MAX_PATH_COUNT`].
	pub fn set_max_path_count(&self, val: u8) {
		self.inner.write().unwrap().max_path_count = val;
	}
	/// The maximum number of [`Path::hops`] in any returned path.
	/// Defaults to [`MAX_PATH_LENGTH_ESTIMATE`].
	pub fn get_max_path_length(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_path_length;
		*inner_val
	}
	/// The maximum number of [`Path::hops`] in any returned path.
	/// Defaults to [`MAX_PATH_LENGTH_ESTIMATE`].
	pub fn set_max_path_length(&self, val: u8) {
		self.inner.write().unwrap().max_path_length = val;
	}
	/// Selects the maximum share of a channel's total capacity which will be sent over a channel,
	/// as a power of 1/2. A higher value prefers to send the payment using more MPP parts whereas
	/// a lower value prefers to send larger MPP parts, potentially saturating channels and
	/// increasing failure probability for those paths.
	///
	/// Note that this restriction will be relaxed during pathfinding after paths which meet this
	/// restriction have been found. While paths which meet this criteria will be searched for, it
	/// is ultimately up to the scorer to select them over other paths.
	///
	/// A value of 0 will allow payments up to and including a channel's total announced usable
	/// capacity, a value of one will only use up to half its capacity, two 1/4, etc.
	///
	/// Default value: 2
	pub fn get_max_channel_saturation_power_of_half(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_saturation_power_of_half;
		*inner_val
	}
	/// Selects the maximum share of a channel's total capacity which will be sent over a channel,
	/// as a power of 1/2. A higher value prefers to send the payment using more MPP parts whereas
	/// a lower value prefers to send larger MPP parts, potentially saturating channels and
	/// increasing failure probability for those paths.
	///
	/// Note that this restriction will be relaxed during pathfinding after paths which meet this
	/// restriction have been found. While paths which meet this criteria will be searched for, it
	/// is ultimately up to the scorer to select them over other paths.
	///
	/// A value of 0 will allow payments up to and including a channel's total announced usable
	/// capacity, a value of one will only use up to half its capacity, two 1/4, etc.
	///
	/// Default value: 2
	pub fn set_max_channel_saturation_power_of_half(&self, val: u8) {
		self.inner.write().unwrap().max_channel_saturation_power_of_half = val;
	}
	/// A list of SCIDs which this payment was previously attempted over and which caused the
	/// payment to fail. Future attempts for the same payment shouldn't be relayed through any of
	/// these SCIDs.
	pub fn get_previously_failed_channels(&self) -> Vec<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).previously_failed_channels;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// A list of SCIDs which this payment was previously attempted over and which caused the
	/// payment to fail. Future attempts for the same payment shouldn't be relayed through any of
	/// these SCIDs.
	pub fn set_previously_failed_channels(&self, val: Vec<u64>) {
		self.inner.write().unwrap().previously_failed_channels = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// A list of indices corresponding to blinded paths in [`Payee::Blinded::route_hints`] which this
	/// payment was previously attempted over and which caused the payment to fail. Future attempts
	/// for the same payment shouldn't be relayed through any of these blinded paths.
	pub fn get_previously_failed_blinded_path_idxs(&self) -> Vec<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).previously_failed_blinded_path_idxs;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// A list of indices corresponding to blinded paths in [`Payee::Blinded::route_hints`] which this
	/// payment was previously attempted over and which caused the payment to fail. Future attempts
	/// for the same payment shouldn't be relayed through any of these blinded paths.
	pub fn set_previously_failed_blinded_path_idxs(&self, val: Vec<u64>) {
		self.inner.write().unwrap().previously_failed_blinded_path_idxs = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Creates a copy of this PaymentParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a payee with the node id of the given `pubkey`.
	///
	/// The `final_cltv_expiry_delta` should match the expected final CLTV delta the recipient has
	/// provided.
	#[uniffi::constructor]
	pub fn from_node_id(payee_pubkey: bitcoin::secp256k1::PublicKey, final_cltv_expiry_delta: u32) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::from_node_id(payee_pubkey, final_cltv_expiry_delta);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates a payee with the node id of the given `pubkey` to use for keysend payments.
	///
	/// The `final_cltv_expiry_delta` should match the expected final CLTV delta the recipient has
	/// provided.
	///
	/// Note that MPP keysend is not widely supported yet. The `allow_mpp` lets you choose
	/// whether your router will be allowed to find a multi-part route for this payment. If you
	/// set `allow_mpp` to true, you should ensure a payment secret is set on send, likely via
	/// [`RecipientOnionFields::secret_only`].
	#[uniffi::constructor]
	pub fn for_keysend(payee_pubkey: bitcoin::secp256k1::PublicKey, final_cltv_expiry_delta: u32, allow_mpp: bool) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::for_keysend(payee_pubkey, final_cltv_expiry_delta, allow_mpp);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates parameters for paying to a blinded payee from the provided invoice. Sets
	/// [`Payee::Blinded::route_hints`], [`Payee::Blinded::features`], and
	/// [`PaymentParameters::expiry_time`].
	#[uniffi::constructor]
	pub fn from_bolt11_invoice(invoice: std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::from_bolt11_invoice(&*invoice.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates parameters for paying to a blinded payee from the provided invoice. Sets
	/// [`Payee::Blinded::route_hints`], [`Payee::Blinded::features`], and
	/// [`PaymentParameters::expiry_time`].
	#[uniffi::constructor]
	pub fn from_bolt12_invoice(invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::from_bolt12_invoice(&*invoice.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates parameters for paying to a blinded payee from the provided invoice. Sets
	/// [`Payee::Blinded::route_hints`], [`Payee::Blinded::features`], and
	/// [`PaymentParameters::expiry_time`].
	#[uniffi::constructor]
	pub fn from_static_invoice(invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::from_static_invoice(&*invoice.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Creates parameters for paying to a blinded payee from the provided blinded route hints.
	#[uniffi::constructor]
	pub fn blinded(blinded_route_hints: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>) -> Self {
		let mut ret = <lightning::routing::router::PaymentParameters>::blinded(blinded_route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Includes the payee's features. Errors if the parameters were not initialized with
	/// [`PaymentParameters::from_bolt12_invoice`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn with_bolt12_features(self: std::sync::Arc<Self>, features: std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures>) -> Result<std::sync::Arc<crate::lightning::routing::router::PaymentParameters>, crate::UnitError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_bolt12_features({ let inner_lock = features.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(()) => return Err(crate::UnitError::Unit),
			}
		}
		Ok(self)
	}
	/// Includes the payee's features. Errors if the parameters were initialized with
	/// [`PaymentParameters::from_bolt12_invoice`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn with_bolt11_features(self: std::sync::Arc<Self>, features: std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>) -> Result<std::sync::Arc<crate::lightning::routing::router::PaymentParameters>, crate::UnitError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_bolt11_features({ let inner_lock = features.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(()) => return Err(crate::UnitError::Unit),
			}
		}
		Ok(self)
	}
	/// Includes hints for routing to the payee. Errors if the parameters were initialized with
	/// [`PaymentParameters::from_bolt12_invoice`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn with_route_hints(self: std::sync::Arc<Self>, route_hints: Vec<std::sync::Arc<crate::lightning_types::routing::RouteHint>>) -> Result<std::sync::Arc<crate::lightning::routing::router::PaymentParameters>, crate::UnitError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_route_hints(route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(()) => return Err(crate::UnitError::Unit),
			}
		}
		Ok(self)
	}
	/// Includes a payment expiration in seconds relative to the UNIX epoch.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_expiry_time(self: std::sync::Arc<Self>, expiry_time: u64) -> std::sync::Arc<crate::lightning::routing::router::PaymentParameters> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_expiry_time(expiry_time);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the total CLTV expiry delta which is considered during routing
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_total_cltv_expiry_delta(self: std::sync::Arc<Self>, max_total_cltv_expiry_delta: u32) -> std::sync::Arc<crate::lightning::routing::router::PaymentParameters> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_total_cltv_expiry_delta(max_total_cltv_expiry_delta);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the maximum number of payment paths that may be used.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_path_count(self: std::sync::Arc<Self>, max_path_count: u8) -> std::sync::Arc<crate::lightning::routing::router::PaymentParameters> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_path_count(max_path_count);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the maximum share of a channel's total capacity that can be sent over, as
	/// a power of 1/2. See [`PaymentParameters::max_channel_saturation_power_of_half`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_channel_saturation_power_of_half(self: std::sync::Arc<Self>, max_channel_saturation_power_of_half: u8) -> std::sync::Arc<crate::lightning::routing::router::PaymentParameters> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_channel_saturation_power_of_half(max_channel_saturation_power_of_half);
			*this_guard = ret;
		}
		self
	}
}

/// A struct for configuring parameters for routing the payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct RouteParametersConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::router::RouteParametersConfig>,
}
impl core::fmt::Debug for RouteParametersConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl RouteParametersConfig {
	/// Constructs a new RouteParametersConfig given each field
	#[uniffi::constructor]
	pub fn new(max_total_routing_fee_msat_arg: Option<u64>, max_total_cltv_expiry_delta_arg: u32, max_path_count_arg: u8, max_channel_saturation_power_of_half_arg: u8) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::router::RouteParametersConfig {
			max_total_routing_fee_msat: max_total_routing_fee_msat_arg.map(|inner_arg| inner_arg),
			max_total_cltv_expiry_delta: max_total_cltv_expiry_delta_arg,
			max_path_count: max_path_count_arg,
			max_channel_saturation_power_of_half: max_channel_saturation_power_of_half_arg,
		}) }
	}
	/// Constructs a RouteParametersConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Serialize the RouteParametersConfig object into a byte array which can be read by RouteParametersConfig::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RouteParametersConfig from a byte array, created by RouteParametersConfig::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::router::RouteParametersConfig as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The maximum total fees, in millisatoshi, that may accrue during route finding.
	///
	/// This limit also applies to the total fees that may arise while retrying failed payment
	/// paths.
	///
	/// Note that values below a few sats may result in some paths being spuriously ignored.
	///
	/// Defaults to 1% of the payment amount + 50 sats
	pub fn get_max_total_routing_fee_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_total_routing_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The maximum total fees, in millisatoshi, that may accrue during route finding.
	///
	/// This limit also applies to the total fees that may arise while retrying failed payment
	/// paths.
	///
	/// Note that values below a few sats may result in some paths being spuriously ignored.
	///
	/// Defaults to 1% of the payment amount + 50 sats
	pub fn set_max_total_routing_fee_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().max_total_routing_fee_msat = val.map(|inner_arg| inner_arg);
	}
	/// The maximum total CLTV delta we accept for the route.
	/// Defaults to [`DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`].
	pub fn get_max_total_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_total_cltv_expiry_delta;
		*inner_val
	}
	/// The maximum total CLTV delta we accept for the route.
	/// Defaults to [`DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`].
	pub fn set_max_total_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().max_total_cltv_expiry_delta = val;
	}
	/// The maximum number of paths that may be used by (MPP) payments.
	/// Defaults to [`DEFAULT_MAX_PATH_COUNT`].
	pub fn get_max_path_count(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_path_count;
		*inner_val
	}
	/// The maximum number of paths that may be used by (MPP) payments.
	/// Defaults to [`DEFAULT_MAX_PATH_COUNT`].
	pub fn set_max_path_count(&self, val: u8) {
		self.inner.write().unwrap().max_path_count = val;
	}
	/// Selects the maximum share of a channel's total capacity which will be sent over a channel,
	/// as a power of 1/2. A higher value prefers to send the payment using more MPP parts whereas
	/// a lower value prefers to send larger MPP parts, potentially saturating channels and
	/// increasing failure probability for those paths.
	///
	/// Note that this restriction will be relaxed during pathfinding after paths which meet this
	/// restriction have been found. While paths which meet this criteria will be searched for, it
	/// is ultimately up to the scorer to select them over other paths.
	///
	/// A value of 0 will allow payments up to and including a channel's total announced usable
	/// capacity, a value of one will only use up to half its capacity, two 1/4, etc.
	///
	/// Default value: 2
	pub fn get_max_channel_saturation_power_of_half(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_saturation_power_of_half;
		*inner_val
	}
	/// Selects the maximum share of a channel's total capacity which will be sent over a channel,
	/// as a power of 1/2. A higher value prefers to send the payment using more MPP parts whereas
	/// a lower value prefers to send larger MPP parts, potentially saturating channels and
	/// increasing failure probability for those paths.
	///
	/// Note that this restriction will be relaxed during pathfinding after paths which meet this
	/// restriction have been found. While paths which meet this criteria will be searched for, it
	/// is ultimately up to the scorer to select them over other paths.
	///
	/// A value of 0 will allow payments up to and including a channel's total announced usable
	/// capacity, a value of one will only use up to half its capacity, two 1/4, etc.
	///
	/// Default value: 2
	pub fn set_max_channel_saturation_power_of_half(&self, val: u8) {
		self.inner.write().unwrap().max_channel_saturation_power_of_half = val;
	}
	/// Creates a copy of this RouteParametersConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Set the maximum total fees, in millisatoshi, that may accrue during route finding.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_total_routing_fee_msat(self: std::sync::Arc<Self>, fee_msat: u64) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_total_routing_fee_msat(fee_msat);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the total CLTV expiry delta which is considered during routing
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_total_cltv_expiry_delta(self: std::sync::Arc<Self>, max_total_cltv_expiry_delta: u32) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_total_cltv_expiry_delta(max_total_cltv_expiry_delta);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the maximum number of payment paths that may be used.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_path_count(self: std::sync::Arc<Self>, max_path_count: u8) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_path_count(max_path_count);
			*this_guard = ret;
		}
		self
	}
	/// Includes a limit for the maximum share of a channel's total capacity that can be sent over, as
	/// a power of 1/2. See [`PaymentParameters::max_channel_saturation_power_of_half`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_max_channel_saturation_power_of_half(self: std::sync::Arc<Self>, max_channel_saturation_power_of_half: u8) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_max_channel_saturation_power_of_half(max_channel_saturation_power_of_half);
			*this_guard = ret;
		}
		self
	}
}

/// The recipient of a payment, differing based on whether they've hidden their identity with route
/// blinding.
#[derive(Clone, uniffi::Enum)]
pub enum Payee {
	/// The recipient provided blinded paths and payinfo to reach them. The blinded paths themselves
	/// will be included in the final [`Route`].
	Blinded {
		/// Aggregated routing info and blinded paths, for routing to the payee without knowing their
		/// node id.
		route_hints: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>,
		/// Features supported by the payee.
		///
		/// May be set from the payee's invoice. May be `None` if the invoice does not contain any
		/// features.
		features: Option<std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures>>,
	},
	/// The recipient included these route hints in their BOLT11 invoice.
	Clear {
		/// The node id of the payee.
		node_id: bitcoin::secp256k1::PublicKey,
		/// Hints for routing to the payee, containing channels connecting the payee to public nodes.
		route_hints: Vec<std::sync::Arc<crate::lightning_types::routing::RouteHint>>,
		/// Features supported by the payee.
		///
		/// May be set from the payee's invoice or via [`for_keysend`]. May be `None` if the invoice
		/// does not contain any features.
		///
		/// [`for_keysend`]: PaymentParameters::for_keysend
		features: Option<std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>>,
		/// The minimum CLTV delta at the end of the route. This value must not be zero.
		final_cltv_expiry_delta: u32,
	},
}
impl Payee {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::router::Payee) -> Self {
		match native {
			lightning::routing::router::Payee::Blinded { route_hints, features, .. } => Payee::Blinded {
				route_hints: route_hints.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPaymentPath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				features: features.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::routing::router::Payee::Clear { node_id, route_hints, features, final_cltv_expiry_delta, .. } => Payee::Clear {
				node_id: Clone::clone(node_id),
				route_hints: route_hints.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_types::routing::RouteHint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				features: features.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
				final_cltv_expiry_delta: *final_cltv_expiry_delta,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Payee are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::router::Payee {
		match self {
			Payee::Blinded { route_hints, features, } => lightning::routing::router::Payee::Blinded {
				route_hints: route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				features: features.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			Payee::Clear { node_id, route_hints, features, final_cltv_expiry_delta, } => lightning::routing::router::Payee::Clear {
				node_id: node_id,
				route_hints: route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				features: features.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
				final_cltv_expiry_delta: final_cltv_expiry_delta,
			},
		}
	}
}

/// A wrapper around the various hop representations.
///
/// Can be used to examine the properties of a hop,
/// potentially to decide whether to include it in a route.
///
/// The native CandidateRouteHop borrows from values which only live for the duration of the call it is
/// passed in, so implementations receive this copy of what its accessors return instead (taken
/// when the call is made). It is never passed the other way.
#[derive(uniffi::Record)]
pub struct CandidateRouteHop {
	/// Returns the globally unique short channel ID for this hop, if one is known.
	///
	/// This only returns `Some` if the channel is public (either our own, or one we've learned
	/// from the public network graph), and thus the short channel ID we have for this channel is
	/// globally unique and identifies this channel in a global namespace.
	pub globally_unique_short_channel_id: Option<u64>,
	/// Returns the required difference in HTLC CLTV expiry between the [`Self::source`] and the
	/// next-hop for an HTLC taking this hop.
	///
	/// This is the time that the node(s) in this hop have to claim the HTLC on-chain if the
	/// next-hop goes on chain with a payment preimage.
	pub cltv_expiry_delta: u32,
	/// Returns the minimum amount that can be sent over this hop, in millisatoshis.
	pub htlc_minimum_msat: u64,
	/// Returns the fees that must be paid to route an HTLC over this channel.
	pub fees: std::sync::Arc<crate::lightning_types::routing::RoutingFees>,
	/// Returns the source node id of current hop.
	///
	/// Source node id refers to the node forwarding the HTLC through this hop.
	///
	/// For [`Self::FirstHop`] we return payer's node id.
	pub source: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
	/// Returns the target node id of this hop, if known.
	///
	/// Target node id refers to the node receiving the HTLC after this hop.
	///
	/// For [`Self::Blinded`] we return `None` because the ultimate destination after the blinded
	/// path is unknown.
	///
	/// For [`Self::OneHopBlinded`] we return `None` because the target is the same as the source,
	/// and such a return value would be somewhat nonsensical.
	pub target: Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>>,
}
impl CandidateRouteHop {
	/// Copies what the native value's accessors return
	pub(crate) fn from_native(native: &lightning::routing::router::CandidateRouteHop) -> Self {
		Self {
			globally_unique_short_channel_id: { let mut ret = native.globally_unique_short_channel_id(); ret.map(|inner_ret| inner_ret) },
			cltv_expiry_delta: { let mut ret = native.cltv_expiry_delta(); ret },
			htlc_minimum_msat: { let mut ret = native.htlc_minimum_msat(); ret },
			fees: { let mut ret = native.fees(); std::sync::Arc::new(crate::lightning_types::routing::RoutingFees { inner: std::sync::RwLock::new(ret) }) },
			source: { let mut ret = native.source(); std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(ret) }) },
			target: { let mut ret = native.target(); ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(inner_ret) })) },
		}
	}
}

/// Finds a route from us (payer) to the given target node (payee).
///
/// If the payee provided features in their invoice, they should be provided via the `payee` field
/// in the given [`RouteParameters::payment_params`].
/// Without this, MPP will only be used if the payee's features are available in the network graph.
///
/// Private routing paths between a public node and the target may be included in the `payee` field
/// of [`RouteParameters::payment_params`].
///
/// If some channels aren't announced, it may be useful to fill in `first_hops` with the results
/// from [`ChannelManager::list_usable_channels`]. If it is filled in, the view of these channels
/// from `network_graph` will be ignored, and only those in `first_hops` will be used.
///
/// The fees on channels from us to the next hop are ignored as they are assumed to all be equal.
/// However, the enabled/disabled bit on such channels as well as the `htlc_minimum_msat` /
/// `htlc_maximum_msat` *are* checked as they may change based on the receiving node.
///
/// # Panics
///
/// Panics if first_hops contains channels without `short_channel_id`s;
/// [`ChannelManager::list_usable_channels`] will never include such channels.
///
/// [`ChannelManager::list_usable_channels`]: crate::ln::channelmanager::ChannelManager::list_usable_channels
/// [`Event::PaymentPathFailed`]: crate::events::Event::PaymentPathFailed
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
#[uniffi::export]
pub fn find_route(our_node_pubkey: bitcoin::secp256k1::PublicKey, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, first_hops: Option<Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>, scorer: std::sync::Arc<crate::lightning::routing::scoring::MultiThreadedLockableScore>, score_params: std::sync::Arc<crate::lightning::routing::scoring::ProbabilisticScoringFeeParameters>, random_seed_bytes: crate::custom_types::Bytes32) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError> {
	let mut ret = lightning::routing::router::find_route(&our_node_pubkey, &*route_params.inner.read().unwrap(), &*network_graph.inner, first_hops.map(|v| v.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..]), Clone::clone(&*logger), &*lightning::routing::scoring::LockableScore::read_lock(&*scorer.inner), &*score_params.inner.read().unwrap(), &(random_seed_bytes.0));
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::routing::router::Route { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),
	}
}

/// Construct a route from us (payer) to the target node (payee) via the given hops (which should
/// exclude the payer, but include the payee). This may be useful, e.g., for probing the chosen path.
///
/// Re-uses logic from `find_route`, so the restrictions described there also apply here.
#[uniffi::export]
pub fn build_route_from_hops(our_node_pubkey: bitcoin::secp256k1::PublicKey, hops: Vec<bitcoin::secp256k1::PublicKey>, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>, random_seed_bytes: crate::custom_types::Bytes32) -> Result<std::sync::Arc<crate::lightning::routing::router::Route>, crate::StrError> {
	let mut ret = lightning::routing::router::build_route_from_hops(&our_node_pubkey, &hops.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..], &*route_params.inner.read().unwrap(), &*network_graph.inner, Clone::clone(&*logger), &(random_seed_bytes.0));
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::routing::router::Route { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),
	}
}

/// The number of dummy hops included in [`BlindedPaymentPath`]s created by [`DefaultRouter`].
///
/// (The native constant `lightning::routing::router::DEFAULT_PAYMENT_DUMMY_HOPS`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_payment_dummy_hops() -> u64 {
	let mut ret = lightning::routing::router::DEFAULT_PAYMENT_DUMMY_HOPS;
	ret as u64
}

/// Maximum total CTLV difference we allow for a full payment path.
///
/// (The native constant `lightning::routing::router::DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_max_total_cltv_expiry_delta() -> u32 {
	let mut ret = lightning::routing::router::DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA;
	ret
}

/// Maximum number of paths we allow an (MPP) payment to have.
///
/// (The native constant `lightning::routing::router::DEFAULT_MAX_PATH_COUNT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_max_path_count() -> u8 {
	let mut ret = lightning::routing::router::DEFAULT_MAX_PATH_COUNT;
	ret
}

/// Estimated maximum number of hops that can be included in a payment path. May be inaccurate if
/// payment metadata, custom TLVs, or blinded paths are included in the payment.
///
/// (The native constant `lightning::routing::router::MAX_PATH_LENGTH_ESTIMATE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_path_length_estimate() -> u8 {
	let mut ret = lightning::routing::router::MAX_PATH_LENGTH_ESTIMATE;
	ret
}
