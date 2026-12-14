// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities which allow users to block on some future notification from LDK. These are
//! specifically used by [`ChannelManager`] to allow waiting until the [`ChannelManager`] needs to
//! be re-persisted.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager

/// Used to signal to one of many waiters that the condition they're waiting on has happened.
///
/// This is usually used by LDK objects such as [`ChannelManager`] or [`PeerManager`] to signal to
/// the background processor that it should wake up and process pending events.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`PeerManager`]: crate::ln::peer_handler::PeerManager
#[derive(uniffi::Object)]
pub struct Notifier {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wakers::Notifier>,
}
#[uniffi::export]
impl Notifier {
	/// Constructs a new notifier.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::util::wakers::Notifier>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Wake waiters, tracking that wake needs to occur even if there are currently no waiters.
	///
	/// We deem the notification successful either directly after any callbacks were made, or after
	/// the user [`poll`]ed a previously-generated [`Future`].
	///
	/// [`poll`]: core::future::Future::poll
	///
	/// (Natively `notify`: exported as `notify_native`, as the objects of some target languages already have
	/// a method named `notify` which takes as many arguments.)
	pub fn notify_native(&self) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.notify();
		ret
	}
	/// Gets a [`Future`] that will get woken up with any waiters
	pub fn get_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(Some(ret)) })
	}
}

/// A callback which is called when a [`Future`] completes.
///
/// Note that this MUST NOT call back into LDK directly, it must instead schedule actions to be
/// taken later.
///Rust users should use the [`std::future::Future`] implementation for [`Future`] instead.
///
///Note that the [`std::future::Future`] implementation may only work for runtimes which schedule futures when they receive a wake, rather than immediately executing them.
///
/// (This is the interface implementations of FutureCallback written against these bindings implement. An
/// implementation is wrapped in an [`AnyFutureCallback`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyFutureCallback`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait FutureCallback: Send + Sync {
	/// The method which is called.
	fn call(&self);
}

/// A holder for a (possibly foreign-language) implementation of FutureCallback, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct FutureCallbackAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn FutureCallback>,
}
impl lightning::util::wakers::FutureCallback for FutureCallbackAdapter {
	fn call(&self) {
		let mut ret = self.inner.call();
		ret
	}
}

/// The implementation of FutureCallback an [`AnyFutureCallback`] holds: a (possibly foreign-language) implementation
/// of the [`FutureCallback`] trait, called through its adapter.
/// This is what native code generic over a FutureCallback is instantiated with (through the [`AnyFutureCallback`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum FutureCallbackImpl {
	/// A (possibly foreign-language) implementation of [`FutureCallback`]
	Foreign(FutureCallbackAdapter),
}
impl lightning::util::wakers::FutureCallback for FutureCallbackImpl {
	#[inline]
	fn call(&self) {
		match self {
			FutureCallbackImpl::Foreign(this_impl) => lightning::util::wakers::FutureCallback::call(this_impl),
		}
	}
}

/// Some implementation of FutureCallback: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`FutureCallback`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyFutureCallback` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the `AnyFutureCallback`
/// itself right after passing it on. An implementation must not store an `AnyFutureCallback` of
/// itself, nor anything else which holds it - directly or through other objects: neither would ever
/// be freed. Make the `AnyFutureCallback` where it is passed instead. An implementation which needs
/// an object it was given to holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyFutureCallback {
	/// The implementation held
	pub(crate) inner: FutureCallbackImpl,
}
impl core::ops::Deref for AnyFutureCallback {
	type Target = FutureCallbackImpl;
	fn deref(&self) -> &FutureCallbackImpl { &self.inner }
}
impl lightning::util::wakers::FutureCallback for AnyFutureCallback {
	#[inline]
	fn call(&self) {
		lightning::util::wakers::FutureCallback::call(&self.inner)
	}
}
#[uniffi::export]
impl AnyFutureCallback {
	/// Wraps an implementation of the [`FutureCallback`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyFutureCallback` keeps `implementation` alive, and so does whatever it is passed
	/// to, for as long as that holds it. Do not store it in `implementation` itself, which would then
	/// never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn FutureCallback>) -> Self {
		Self { inner: FutureCallbackImpl::Foreign(FutureCallbackAdapter { inner: implementation }) }
	}
	/// The method which is called.
	pub fn call(&self) {
		let mut ret = lightning::util::wakers::FutureCallback::call(&self.inner);
		ret
	}
}

/// A simple future which can complete once, and calls some callback(s) when it does so.
///
/// A Future keeps the trait implementations it is given alive for as long as it holds them. An
/// implementation given to a Future must not, in turn, keep that Future alive - directly or through
/// other objects: neither would ever be freed. An implementation which needs the Future holds a
/// weak reference (of its language) to the very object the application keeps, or releases its
/// reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of these
/// bindings.
#[derive(uniffi::Object)]
pub struct Future {
	/// The underlying native Rust object, taken (leaving None) by consuming methods, after
	/// which any use of this object panics
	pub(crate) inner: std::sync::RwLock<Option<lightning::util::wakers::Future>>,
}
#[uniffi::export]
impl Future {
	/// Registers a callback to be called upon completion of this future. If the future has already
	/// completed, the callback will be called immediately.
	///
	/// Note that callbacks *must not* reenter this [`Future`] or the corresponding [`Notifier`].
	///
	/// This Future keeps the implementation passed as `callback` alive for as long as it holds it.
	pub fn register_callback_fn(&self, callback: std::sync::Arc<crate::lightning::util::wakers::AnyFutureCallback>) {
		let this_guard = self.inner.read().unwrap();
		let mut this_lock = this_guard.as_ref().expect("Future was consumed by an earlier call and can no longer be used");
		let mut ret = this_lock.register_callback_fn(Clone::clone(&*callback));
		ret
	}
	/// Waits until this [`Future`] completes.
	///
	/// (Natively `wait`: exported as `wait_native`, as the objects of some target languages already have
	/// a method named `wait` which takes as many arguments.)
	pub fn wait_native(&self) {
		let this_guard = self.inner.read().unwrap();
		let mut this_lock = this_guard.as_ref().expect("Future was consumed by an earlier call and can no longer be used");
		let mut ret = this_lock.wait();
		ret
	}
	/// Waits until this [`Future`] completes or the given amount of time has elapsed.
	///
	/// Returns true if the [`Future`] completed, false if the time elapsed.
	pub fn wait_timeout(&self, max_wait: std::time::Duration) -> bool {
		let this_guard = self.inner.read().unwrap();
		let mut this_lock = this_guard.as_ref().expect("Future was consumed by an earlier call and can no longer be used");
		let mut ret = this_lock.wait_timeout(max_wait);
		ret
	}
}

/// A struct which can be used to select across many [`Future`]s at once without relying on a full
/// async context.
#[derive(uniffi::Object)]
pub struct Sleeper {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wakers::Sleeper>,
}
#[uniffi::export]
impl Sleeper {
	/// Constructs a new sleeper from one future, allowing blocking on it.
	#[uniffi::constructor]
	pub fn from_single_future(future: std::sync::Arc<crate::lightning::util::wakers::Future>) -> Self {
		let mut ret = <lightning::util::wakers::Sleeper>::from_single_future(future.inner.read().unwrap().as_ref().expect("Future was consumed by an earlier call and can no longer be used"));
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Constructs a new sleeper on many futures, allowing blocking on all at once.
	#[uniffi::constructor]
	pub fn new(futures: Vec<std::sync::Arc<crate::lightning::util::wakers::Future>>) -> Self {
		let mut ret = <lightning::util::wakers::Sleeper>::new(futures.into_iter().map(|inner_arg| inner_arg.inner.write().unwrap().take().expect("Future was consumed by an earlier call and can no longer be used")).collect());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Wait until one of the [`Future`]s registered with this [`Sleeper`] has completed.
	///
	/// (Natively `wait`: exported as `wait_native`, as the objects of some target languages already have
	/// a method named `wait` which takes as many arguments.)
	pub fn wait_native(&self) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.wait();
		ret
	}
	/// Wait until one of the [`Future`]s registered with this [`Sleeper`] has completed or the
	/// given amount of time has elapsed. Returns true if a [`Future`] completed, false if the time
	/// elapsed.
	pub fn wait_timeout(&self, max_wait: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.wait_timeout(max_wait);
		ret
	}
}
