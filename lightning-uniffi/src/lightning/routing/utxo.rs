// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains traits for LDK to access UTXOs to check gossip data is correct.
//!
//! When lightning nodes gossip channel information, they resist DoS attacks by checking that each
//! channel matches a UTXO on-chain, requiring at least some marginal on-chain transacting in
//! order to announce a channel. This module handles that checking.

/// An error when accessing the chain via [`UtxoLookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UtxoLookupError {
	/// The requested chain is unknown.
	UnknownChain,
	/// The requested transaction doesn't exist or hasn't confirmed.
	UnknownTx,
}
impl UtxoLookupError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::utxo::UtxoLookupError) -> Self {
		match native {
			lightning::routing::utxo::UtxoLookupError::UnknownChain => UtxoLookupError::UnknownChain,
			lightning::routing::utxo::UtxoLookupError::UnknownTx => UtxoLookupError::UnknownTx,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of UtxoLookupError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::routing::utxo::UtxoLookupError {
		match self {
			UtxoLookupError::UnknownChain => lightning::routing::utxo::UtxoLookupError::UnknownChain,
			UtxoLookupError::UnknownTx => lightning::routing::utxo::UtxoLookupError::UnknownTx,
		}
	}
}

/// The result of a [`UtxoLookup::get_utxo`] call. A call may resolve either synchronously,
/// returning the `Sync` variant, or asynchronously, returning an [`UtxoFuture`] in the `Async`
/// variant.
#[derive(Clone, uniffi::Enum)]
pub enum UtxoResult {
	/// A result which was resolved synchronously. It either includes a [`TxOut`] for the output
	/// requested or a [`UtxoLookupError`].
	Sync(crate::tuples::ResultTxOutUtxoLookupError),
	/// A result which will be resolved asynchronously. It includes a [`UtxoFuture`], a `clone` of
	/// which you must keep locally and call [`UtxoFuture::resolve`] on once the lookup completes.
	///
	/// Note that in order to avoid runaway memory usage, the number of parallel checks is limited,
	/// but only fairly loosely. Because a pending checks block all message processing, leaving
	/// checks pending for an extended time may cause DoS of other functions. It is recommended you
	/// keep a tight timeout on lookups, on the order of a few seconds.
	Async(std::sync::Arc<crate::lightning::routing::utxo::UtxoFuture>),
}
impl UtxoResult {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::utxo::UtxoResult) -> Self {
		match native {
			lightning::routing::utxo::UtxoResult::Sync(orig_a, ..) => UtxoResult::Sync(match orig_a { Ok(ok_val) => crate::tuples::ResultTxOutUtxoLookupError::Ok { value: Clone::clone(ok_val) }, Err(err_val) => crate::tuples::ResultTxOutUtxoLookupError::Err { error: crate::lightning::routing::utxo::UtxoLookupError::from_native(err_val) } }),
			lightning::routing::utxo::UtxoResult::Async(orig_a, ..) => UtxoResult::Async(std::sync::Arc::new(crate::lightning::routing::utxo::UtxoFuture { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of UtxoResult are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::utxo::UtxoResult {
		match self {
			UtxoResult::Sync(orig_a) => lightning::routing::utxo::UtxoResult::Sync(match orig_a { crate::tuples::ResultTxOutUtxoLookupError::Ok { value } => Ok(value), crate::tuples::ResultTxOutUtxoLookupError::Err { error } => Err(error.into_native()) }),
			UtxoResult::Async(orig_a) => lightning::routing::utxo::UtxoResult::Async({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// The `UtxoLookup` trait defines behavior for accessing on-chain UTXOs.
///
/// (This is the interface implementations of UtxoLookup written against these bindings implement. An
/// implementation is wrapped in an [`AnyUtxoLookup`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyUtxoLookup`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait UtxoLookup: Send + Sync {
	/// Returns the transaction output of a funding transaction encoded by [`short_channel_id`].
	/// Returns an error if `chain_hash` is for a different chain or if such a transaction output is
	/// unknown.
	///
	/// An `async_completion_notifier` is provided which should be [`Notifier::notify`]ed upon
	/// resolution of the [`UtxoFuture`] in case this method returns [`UtxoResult::Async`].
	///
	/// [`short_channel_id`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#definition-of-short_channel_id
	fn get_utxo(&self, chain_hash: bitcoin::constants::ChainHash, short_channel_id: u64, async_completion_notifier: std::sync::Arc<crate::lightning::routing::utxo::UtxoCompletionNotifier>) -> crate::lightning::routing::utxo::UtxoResult;
}

/// A holder for a (possibly foreign-language) implementation of UtxoLookup, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct UtxoLookupAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn UtxoLookup>,
}
impl lightning::routing::utxo::UtxoLookup for UtxoLookupAdapter {
	fn get_utxo(&self, chain_hash: &bitcoin::constants::ChainHash, short_channel_id: u64, async_completion_notifier: lightning::routing::utxo::UtxoCompletionNotifier) -> lightning::routing::utxo::UtxoResult {
		let mut ret = self.inner.get_utxo(Clone::clone(chain_hash), short_channel_id, std::sync::Arc::new(crate::lightning::routing::utxo::UtxoCompletionNotifier { inner: std::sync::RwLock::new(async_completion_notifier) }));
		ret.into_native()
	}
}

/// The implementation of UtxoLookup an [`AnyUtxoLookup`] holds: a (possibly foreign-language) implementation
/// of the [`UtxoLookup`] trait, called through its adapter.
/// This is what native code generic over a UtxoLookup is instantiated with (through the [`AnyUtxoLookup`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum UtxoLookupImpl {
	/// A (possibly foreign-language) implementation of [`UtxoLookup`]
	Foreign(UtxoLookupAdapter),
}
impl lightning::routing::utxo::UtxoLookup for UtxoLookupImpl {
	#[inline]
	fn get_utxo(&self, chain_hash: &bitcoin::constants::ChainHash, short_channel_id: u64, async_completion_notifier: lightning::routing::utxo::UtxoCompletionNotifier) -> lightning::routing::utxo::UtxoResult {
		match self {
			UtxoLookupImpl::Foreign(this_impl) => lightning::routing::utxo::UtxoLookup::get_utxo(this_impl, chain_hash, short_channel_id, async_completion_notifier),
		}
	}
}

/// Some implementation of UtxoLookup: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`UtxoLookup`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyUtxoLookup` keeps the implementation it holds alive, and so does whatever it is passed
/// to, for as long as that holds it: the application may release the `AnyUtxoLookup` itself right
/// after passing it on. An implementation must not store an `AnyUtxoLookup` of itself, nor anything
/// else which holds it - directly or through other objects: neither would ever be freed. Make the
/// `AnyUtxoLookup` where it is passed instead. An implementation which needs an object it was given
/// to holds a weak reference (of its language) to the very object the application keeps, or
/// releases its reference at shutdown. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyUtxoLookup {
	/// The implementation held
	pub(crate) inner: UtxoLookupImpl,
}
impl core::ops::Deref for AnyUtxoLookup {
	type Target = UtxoLookupImpl;
	fn deref(&self) -> &UtxoLookupImpl { &self.inner }
}
#[uniffi::export]
impl AnyUtxoLookup {
	/// Wraps an implementation of the [`UtxoLookup`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyUtxoLookup` keeps `implementation` alive, and so does whatever it is passed to,
	/// for as long as that holds it. Do not store it in `implementation` itself, which would then never
	/// be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn UtxoLookup>) -> Self {
		Self { inner: UtxoLookupImpl::Foreign(UtxoLookupAdapter { inner: implementation }) }
	}
	/// Returns the transaction output of a funding transaction encoded by [`short_channel_id`].
	/// Returns an error if `chain_hash` is for a different chain or if such a transaction output is
	/// unknown.
	///
	/// An `async_completion_notifier` is provided which should be [`Notifier::notify`]ed upon
	/// resolution of the [`UtxoFuture`] in case this method returns [`UtxoResult::Async`].
	///
	/// [`short_channel_id`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#definition-of-short_channel_id
	pub fn get_utxo(&self, chain_hash: bitcoin::constants::ChainHash, short_channel_id: u64, async_completion_notifier: std::sync::Arc<crate::lightning::routing::utxo::UtxoCompletionNotifier>) -> crate::lightning::routing::utxo::UtxoResult {
		let mut ret = lightning::routing::utxo::UtxoLookup::get_utxo(&self.inner, &chain_hash, short_channel_id, { let inner_lock = async_completion_notifier.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		crate::lightning::routing::utxo::UtxoResult::from_native(&ret)
	}
}

/// A handle which should be notified when a [`UtxoFuture`] returned from
/// [`UtxoLookup::get_utxo`] is resolved.
///
/// This is notified for you when you call [`UtxoFuture::resolve`].
#[derive(uniffi::Object)]
pub struct UtxoCompletionNotifier {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::utxo::UtxoCompletionNotifier>,
}
#[uniffi::export]
impl UtxoCompletionNotifier {
	/// Creates a copy of this UtxoCompletionNotifier: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Notifies any waiters that the pending [`UtxoFuture`] has been resolved.
	///
	/// (Natively `notify`: exported as `notify_native`, as the objects of some target languages already have
	/// a method named `notify` which takes as many arguments.)
	pub fn notify_native(&self) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.notify();
		ret
	}
}

/// Represents a future resolution of a [`UtxoLookup::get_utxo`] query resolving async.
///
/// See [`UtxoResult::Async`] and [`UtxoFuture::resolve`] for more info.
#[derive(uniffi::Object)]
pub struct UtxoFuture {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::utxo::UtxoFuture>,
}
#[uniffi::export]
impl UtxoFuture {
	/// Creates a copy of this UtxoFuture: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Builds a new future for later resolution.
	#[uniffi::constructor]
	pub fn new(notifier: std::sync::Arc<crate::lightning::routing::utxo::UtxoCompletionNotifier>) -> Self {
		let mut ret = <lightning::routing::utxo::UtxoFuture>::new({ let inner_lock = notifier.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Resolves this future with the given result.
	pub fn resolve(&self, result: crate::tuples::ResultTxOutUtxoLookupError) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.resolve(match result { crate::tuples::ResultTxOutUtxoLookupError::Ok { value } => Ok(value), crate::tuples::ResultTxOutUtxoLookupError::Err { error } => Err(error.into_native()) });
		ret
	}
}
