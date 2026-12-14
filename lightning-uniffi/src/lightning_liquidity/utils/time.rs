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
#[uniffi::export(with_foreign)]
pub trait TimeProvider: Send + Sync {
	/// Get the current time as a duration since the Unix epoch.
	fn duration_since_epoch(&self) -> std::time::Duration;
}

/// A holder for a (possibly foreign-language) implementation of TimeProvider,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct TimeProviderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn TimeProvider>,
}
/// Transparent view through which [`TimeProviderAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct TimeProviderAdapterRef(TimeProviderAdapter);
impl core::ops::Deref for TimeProviderAdapter {
	type Target = TimeProviderAdapterRef;
	fn deref(&self) -> &TimeProviderAdapterRef {
		// SAFETY: TimeProviderAdapterRef is a repr(transparent) wrapper around TimeProviderAdapter
		unsafe { &*(self as *const TimeProviderAdapter as *const TimeProviderAdapterRef) }
	}
}
impl Clone for TimeProviderAdapterRef {
	fn clone(&self) -> Self { TimeProviderAdapterRef(self.0.clone()) }
}
impl lightning_liquidity::utils::time::TimeProvider for TimeProviderAdapterRef {
	fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = self.0.inner.duration_since_epoch();
		ret
	}
}
impl lightning_liquidity::utils::time::TimeProvider for TimeProviderAdapter {
	fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = self.inner.duration_since_epoch();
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

// (Reached by foreign code through the as_time_provider view below)
impl crate::lightning_liquidity::utils::time::TimeProvider for DefaultTimeProvider {
	fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = lightning_liquidity::utils::time::TimeProvider::duration_since_epoch(&*self.inner.read().unwrap());
		ret
	}
}

#[uniffi::export]
impl DefaultTimeProvider {
	/// This DefaultTimeProvider as an implementation of TimeProvider (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_time_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning_liquidity::utils::time::TimeProvider> {
		self
	}
}
