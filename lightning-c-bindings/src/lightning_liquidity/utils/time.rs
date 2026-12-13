// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for time handling in LSPS5 service.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Trait defining a time provider for LSPS5 service.
///
/// This trait is used to provide the current time for LSPS5 service operations
/// and to convert between timestamps and durations.
#[repr(C)]
pub struct TimeProvider {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Get the current time as a duration since the Unix epoch.
	pub duration_since_epoch: extern "C" fn (this_arg: *const c_void) -> u64,
	/// Called, if set, after this TimeProvider has been cloned into a duplicate object.
	/// The new TimeProvider is provided, and should be mutated as needed to perform a
	/// deep copy of the object pointed to by this_arg or avoid any double-freeing.
	pub cloned: Option<extern "C" fn (new_TimeProvider: &mut TimeProvider)>,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for TimeProvider {}
unsafe impl Sync for TimeProvider {}
#[allow(unused)]
pub(crate) fn TimeProvider_clone_fields(orig: &TimeProvider) -> TimeProvider {
	TimeProvider {
		this_arg: orig.this_arg,
		duration_since_epoch: Clone::clone(&orig.duration_since_epoch),
		cloned: Clone::clone(&orig.cloned),
		free: Clone::clone(&orig.free),
	}
}
#[no_mangle]
/// Creates a copy of a TimeProvider
pub extern "C" fn TimeProvider_clone(orig: &TimeProvider) -> TimeProvider {
	let mut res = TimeProvider_clone_fields(orig);
	if let Some(f) = orig.cloned { (f)(&mut res) };
	res
}
impl Clone for TimeProvider {
	fn clone(&self) -> Self {
		TimeProvider_clone(self)
	}
}
impl Clone for TimeProviderRef {
	fn clone(&self) -> Self {
		Self(TimeProvider_clone(&self.0))
	}
}

use lightning_liquidity::utils::time::TimeProvider as rustTimeProvider;
impl rustTimeProvider for TimeProvider {
	fn duration_since_epoch(&self) -> core::time::Duration {
		let mut ret = (self.duration_since_epoch)(self.this_arg);
		core::time::Duration::from_secs(ret)
	}
}

pub struct TimeProviderRef(TimeProvider);
impl rustTimeProvider for TimeProviderRef {
	fn duration_since_epoch(&self) -> core::time::Duration {
		let mut ret = (self.0.duration_since_epoch)(self.0.this_arg);
		core::time::Duration::from_secs(ret)
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for TimeProvider {
	type Target = TimeProviderRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const TimeProviderRef) }
	}
}
impl core::ops::DerefMut for TimeProvider {
	fn deref_mut(&mut self) -> &mut TimeProviderRef {
		unsafe { &mut *(self as *mut _ as *mut TimeProviderRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn TimeProvider_free(this_ptr: TimeProvider) { }
impl Drop for TimeProvider {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}

use lightning_liquidity::utils::time::DefaultTimeProvider as nativeDefaultTimeProviderImport;
pub(crate) type nativeDefaultTimeProvider = nativeDefaultTimeProviderImport;

/// Default time provider using the system clock.
///
/// You likely don't need to use this directly, it is used automatically with
/// [`LiquidityManager::new`]
///
/// [`LiquidityManager::new`]: crate::manager::LiquidityManager::new
#[must_use]
#[repr(C)]
pub struct DefaultTimeProvider {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeDefaultTimeProvider,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for DefaultTimeProvider {
	type Target = nativeDefaultTimeProvider;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for DefaultTimeProvider { }
unsafe impl core::marker::Sync for DefaultTimeProvider { }
impl Drop for DefaultTimeProvider {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeDefaultTimeProvider>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the DefaultTimeProvider, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn DefaultTimeProvider_free(this_obj: DefaultTimeProvider) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn DefaultTimeProvider_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeDefaultTimeProvider) };
}
#[allow(unused)]
impl DefaultTimeProvider {
	pub(crate) fn get_native_ref(&self) -> &'static nativeDefaultTimeProvider {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeDefaultTimeProvider {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeDefaultTimeProvider {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new DefaultTimeProvider given each field
#[must_use]
#[no_mangle]
pub extern "C" fn DefaultTimeProvider_new() -> DefaultTimeProvider {
	DefaultTimeProvider { inner: ObjOps::heap_alloc(lightning_liquidity::utils::time::DefaultTimeProvider {}), is_owned: true }
}
impl Clone for DefaultTimeProvider {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeDefaultTimeProvider>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn DefaultTimeProvider_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeDefaultTimeProvider) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the DefaultTimeProvider
pub extern "C" fn DefaultTimeProvider_clone(orig: &DefaultTimeProvider) -> DefaultTimeProvider {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a DefaultTimeProvider object
pub extern "C" fn DefaultTimeProvider_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::utils::time::DefaultTimeProvider }).into()}
impl From<nativeDefaultTimeProvider> for crate::lightning_liquidity::utils::time::TimeProvider {
	fn from(obj: nativeDefaultTimeProvider) -> Self {
		let rust_obj = crate::lightning_liquidity::utils::time::DefaultTimeProvider { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = DefaultTimeProvider_as_TimeProvider(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(DefaultTimeProvider_free_void);
		ret
	}
}
/// Constructs a new TimeProvider which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned TimeProvider must be freed before this_arg is
#[no_mangle]
pub extern "C" fn DefaultTimeProvider_as_TimeProvider(this_arg: &DefaultTimeProvider) -> crate::lightning_liquidity::utils::time::TimeProvider {
	crate::lightning_liquidity::utils::time::TimeProvider {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		duration_since_epoch: DefaultTimeProvider_TimeProvider_duration_since_epoch,
		cloned: Some(TimeProvider_DefaultTimeProvider_cloned),
	}
}

#[must_use]
extern "C" fn DefaultTimeProvider_TimeProvider_duration_since_epoch(this_arg: *const c_void) -> u64 {
	let mut ret = <nativeDefaultTimeProvider as lightning_liquidity::utils::time::TimeProvider>::duration_since_epoch(unsafe { &mut *(this_arg as *mut nativeDefaultTimeProvider) }, );
	ret.as_secs()
}
extern "C" fn TimeProvider_DefaultTimeProvider_cloned(new_obj: &mut crate::lightning_liquidity::utils::time::TimeProvider) {
	new_obj.this_arg = DefaultTimeProvider_clone_void(new_obj.this_arg);
	new_obj.free = Some(DefaultTimeProvider_free_void);
}

