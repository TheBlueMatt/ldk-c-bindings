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
#[uniffi::export(with_foreign)]
pub trait FutureCallback: Send + Sync {
	/// The method which is called.
	fn call(&self);
}

/// A holder for a (possibly foreign-language) implementation of FutureCallback,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct FutureCallbackAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn FutureCallback>,
}
/// Transparent view through which [`FutureCallbackAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct FutureCallbackAdapterRef(FutureCallbackAdapter);
impl core::ops::Deref for FutureCallbackAdapter {
	type Target = FutureCallbackAdapterRef;
	fn deref(&self) -> &FutureCallbackAdapterRef {
		// SAFETY: FutureCallbackAdapterRef is a repr(transparent) wrapper around FutureCallbackAdapter
		unsafe { &*(self as *const FutureCallbackAdapter as *const FutureCallbackAdapterRef) }
	}
}
impl Clone for FutureCallbackAdapterRef {
	fn clone(&self) -> Self { FutureCallbackAdapterRef(self.0.clone()) }
}
impl lightning::util::wakers::FutureCallback for FutureCallbackAdapterRef {
	fn call(&self) {
		let mut ret = self.0.inner.call();
		ret
	}
}
impl lightning::util::wakers::FutureCallback for FutureCallbackAdapter {
	fn call(&self) {
		let mut ret = self.inner.call();
		ret
	}
}

/// A simple future which can complete once, and calls some callback(s) when it does so.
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
	pub fn register_callback_fn(&self, callback: std::sync::Arc<dyn crate::lightning::util::wakers::FutureCallback>) {
		let this_guard = self.inner.read().unwrap();
		let mut this_lock = this_guard.as_ref().expect("Future was consumed by an earlier call and can no longer be used");
		let mut ret = this_lock.register_callback_fn(crate::lightning::util::wakers::FutureCallbackAdapter { inner: callback });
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
