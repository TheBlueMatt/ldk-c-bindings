// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for time handling in LSPS5 service.

/// Trait defining a time provider for LSPS5 service.
///
/// This trait is used to provide the current time for LSPS5 service operations
/// and to convert between timestamps and durations.
///
/// (This is the interface implementations of TimeProvider written against these bindings implement. An
/// implementation is wrapped in an [`AnyTimeProvider`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyTimeProvider`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait TimeProvider: Send + Sync {
	/// Get the current time as a duration since the Unix epoch.
	fn duration_since_epoch(&self) -> std::time::Duration;
}

/// A holder for a (possibly foreign-language) implementation of TimeProvider, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct TimeProviderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn TimeProvider>,
}
impl lightning_liquidity::utils::time::TimeProvider for TimeProviderAdapter {
	fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = self.inner.duration_since_epoch();
		ret
	}
}

/// The implementation of TimeProvider an [`AnyTimeProvider`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`TimeProvider`] trait, called through its adapter.
/// This is what native code generic over a TimeProvider is instantiated with (through the [`AnyTimeProvider`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum TimeProviderImpl {
	/// A [`crate::lightning_liquidity::utils::time::DefaultTimeProvider`]
	DefaultTimeProvider(std::sync::Arc<crate::lightning_liquidity::utils::time::DefaultTimeProvider>),
	/// A (possibly foreign-language) implementation of [`TimeProvider`]
	Foreign(TimeProviderAdapter),
}
impl lightning_liquidity::utils::time::TimeProvider for TimeProviderImpl {
	#[inline]
	fn duration_since_epoch(&self) -> std::time::Duration {
		match self {
			TimeProviderImpl::DefaultTimeProvider(this_impl) => lightning_liquidity::utils::time::TimeProvider::duration_since_epoch(&*this_impl.inner.read().unwrap()),
			TimeProviderImpl::Foreign(this_impl) => lightning_liquidity::utils::time::TimeProvider::duration_since_epoch(this_impl),
		}
	}
}

/// Some implementation of TimeProvider: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`DefaultTimeProvider`]) return this from
/// their `as_time_provider` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`TimeProvider`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyTimeProvider` keeps the implementation it holds alive, and so does whatever it is passed
/// to, for as long as that holds it: the application may release the `AnyTimeProvider` itself right
/// after passing it on. An implementation must not store an `AnyTimeProvider` of itself, nor
/// anything else which holds it - directly or through other objects: neither would ever be freed.
/// Make the `AnyTimeProvider` where it is passed instead. An implementation which needs an object
/// it was given to holds a weak reference (of its language) to the very object the application
/// keeps, or releases its reference at shutdown. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyTimeProvider {
	/// The implementation held
	pub(crate) inner: TimeProviderImpl,
}
impl core::ops::Deref for AnyTimeProvider {
	type Target = TimeProviderImpl;
	fn deref(&self) -> &TimeProviderImpl { &self.inner }
}
impl lightning_liquidity::utils::time::TimeProvider for AnyTimeProvider {
	#[inline]
	fn duration_since_epoch(&self) -> std::time::Duration {
		lightning_liquidity::utils::time::TimeProvider::duration_since_epoch(&self.inner)
	}
}
#[uniffi::export]
impl AnyTimeProvider {
	/// Wraps an implementation of the [`TimeProvider`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyTimeProvider` keeps `implementation` alive, and so does whatever it is passed
	/// to, for as long as that holds it. Do not store it in `implementation` itself, which would then
	/// never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn TimeProvider>) -> Self {
		Self { inner: TimeProviderImpl::Foreign(TimeProviderAdapter { inner: implementation }) }
	}
	/// Get the current time as a duration since the Unix epoch.
	pub fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = lightning_liquidity::utils::time::TimeProvider::duration_since_epoch(&self.inner);
		ret
	}
}

/// Default time provider using the system clock.
///
/// You likely don't need to use this directly, it is used automatically with
/// [`LiquidityManager::new`]
///
/// [`LiquidityManager::new`]: crate::manager::LiquidityManager::new
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct DefaultTimeProvider {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::utils::time::DefaultTimeProvider>,
}
impl core::fmt::Debug for DefaultTimeProvider {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl DefaultTimeProvider {
	/// Constructs a new DefaultTimeProvider given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::utils::time::DefaultTimeProvider) }
	}
	/// Creates a copy of this DefaultTimeProvider: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

#[uniffi::export]
impl DefaultTimeProvider {
	/// This DefaultTimeProvider as an implementation of TimeProvider (its native implementation of the trait): an
	/// [`AnyTimeProvider`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_time_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning_liquidity::utils::time::AnyTimeProvider> {
		std::sync::Arc::new(crate::lightning_liquidity::utils::time::AnyTimeProvider { inner: crate::lightning_liquidity::utils::time::TimeProviderImpl::DefaultTimeProvider(self) })
	}
}
