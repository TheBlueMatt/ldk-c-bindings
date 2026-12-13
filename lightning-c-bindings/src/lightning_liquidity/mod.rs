// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//!lightning_liquidity
//! The goal of this crate is to provide types and primitives to integrate a spec-compliant LSP
//! with an LDK-based node. To this end, this crate provides client-side as well as service-side
//! logic to implement the LSPS specifications.
//!
//! **Note**: Service-side support is currently considered \"beta\", i.e., not fully ready for
//! production use.
//!
//! Currently the following specifications are supported:
//! - [bLIP-50 / LSPS0] defines the transport protocol with the LSP over which the other protocols communicate.
//! - [bLIP-51 / LSPS1] defines a protocol for ordering Lightning channels from an LSP. This is useful when the client needs
//! inbound Lightning liquidity for which they are willing and able to pay in bitcoin.
//! - [bLIP-52 / LSPS2] defines a protocol for generating a special invoice for which, when paid,
//! an LSP will open a \"just-in-time\" channel. This is useful for the initial on-boarding of
//! clients as the channel opening fees are deducted from the incoming payment, i.e., no funds are
//! required client-side to initiate this flow.
//! - [bLIP-55 / LSPS5] defines a protocol for sending webhook notifications to clients. This is
//! useful for notifying clients about incoming payments, channel expiries, etc.
//!
//! To get started, you'll want to setup a [`LiquidityManager`] and configure it to be the
//! [`CustomMessageHandler`] of your LDK node. You can then for example call
//! [`LiquidityManager::lsps1_client_handler`] / [`LiquidityManager::lsps2_client_handler`], or
//! [`LiquidityManager::lsps2_service_handler`], to access the respective client-side or
//! service-side handlers.
//!
//! [`LiquidityManager`] uses an eventing system to notify the user about important updates to the
//! protocol flow. To this end, you will need to handle events emitted via one of the event
//! handling methods provided by [`LiquidityManager`], e.g., [`LiquidityManager::next_event`].
//!
//! [bLIP-50 / LSPS0]: https://github.com/lightning/blips/blob/master/blip-0050.md
//! [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
//! [bLIP-52 / LSPS2]: https://github.com/lightning/blips/blob/master/blip-0052.md
//! [bLIP-55 / LSPS5]: https://github.com/lightning/blips/pull/55/files
//! [`CustomMessageHandler`]: lightning::ln::peer_handler::CustomMessageHandler
//! [`LiquidityManager::next_event`]: crate::LiquidityManager::next_event

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

pub mod events;
pub mod lsps0;
pub mod lsps1;
pub mod lsps2;
pub mod lsps5;
pub mod message_queue;
pub mod persist;
pub mod utils;
mod prelude {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

}
mod manager {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

}

use lightning_liquidity::LiquidityServiceConfig as nativeLiquidityServiceConfigImport;
pub(crate) type nativeLiquidityServiceConfig = nativeLiquidityServiceConfigImport;

/// A server-side configuration for [`LiquidityManager`].
///
/// Allows end-users to configure options when using the [`LiquidityManager`]
/// to provide liquidity services to clients.
#[must_use]
#[repr(C)]
pub struct LiquidityServiceConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLiquidityServiceConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LiquidityServiceConfig {
	type Target = nativeLiquidityServiceConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LiquidityServiceConfig { }
unsafe impl core::marker::Sync for LiquidityServiceConfig { }
impl Drop for LiquidityServiceConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLiquidityServiceConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LiquidityServiceConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_free(this_obj: LiquidityServiceConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LiquidityServiceConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLiquidityServiceConfig) };
}
#[allow(unused)]
impl LiquidityServiceConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLiquidityServiceConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLiquidityServiceConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLiquidityServiceConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Optional server-side configuration for LSPS1 channel requests.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_get_lsps1_service_config(this_ptr: &LiquidityServiceConfig) -> crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig {
	let mut inner_val = &mut LiquidityServiceConfig::get_native_mut_ref(this_ptr).lsps1_service_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps1::service::LSPS1ServiceConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional server-side configuration for LSPS1 channel requests.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_set_lsps1_service_config(this_ptr: &mut LiquidityServiceConfig, mut val: crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps1_service_config = local_val;
}
/// Optional server-side configuration for JIT channels
/// should you want to support them.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_get_lsps2_service_config(this_ptr: &LiquidityServiceConfig) -> crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig {
	let mut inner_val = &mut LiquidityServiceConfig::get_native_mut_ref(this_ptr).lsps2_service_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps2::service::LSPS2ServiceConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional server-side configuration for JIT channels
/// should you want to support them.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_set_lsps2_service_config(this_ptr: &mut LiquidityServiceConfig, mut val: crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps2_service_config = local_val;
}
/// Optional server-side configuration for LSPS5 webhook service.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_get_lsps5_service_config(this_ptr: &LiquidityServiceConfig) -> crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig {
	let mut inner_val = &mut LiquidityServiceConfig::get_native_mut_ref(this_ptr).lsps5_service_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps5::service::LSPS5ServiceConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional server-side configuration for LSPS5 webhook service.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_set_lsps5_service_config(this_ptr: &mut LiquidityServiceConfig, mut val: crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps5_service_config = local_val;
}
/// Controls whether the liquidity service should be advertised via setting the feature bit in
/// node announcment and the init message.
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_get_advertise_service(this_ptr: &LiquidityServiceConfig) -> bool {
	let mut inner_val = &mut LiquidityServiceConfig::get_native_mut_ref(this_ptr).advertise_service;
	*inner_val
}
/// Controls whether the liquidity service should be advertised via setting the feature bit in
/// node announcment and the init message.
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_set_advertise_service(this_ptr: &mut LiquidityServiceConfig, mut val: bool) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.advertise_service = val;
}
/// Constructs a new LiquidityServiceConfig given each field
///
/// Note that lsps1_service_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
/// Note that lsps2_service_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
/// Note that lsps5_service_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityServiceConfig_new(mut lsps1_service_config_arg: crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig, mut lsps2_service_config_arg: crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig, mut lsps5_service_config_arg: crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig, mut advertise_service_arg: bool) -> LiquidityServiceConfig {
	let mut local_lsps1_service_config_arg = if lsps1_service_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps1_service_config_arg.take_inner()) } }) };
	let mut local_lsps2_service_config_arg = if lsps2_service_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps2_service_config_arg.take_inner()) } }) };
	let mut local_lsps5_service_config_arg = if lsps5_service_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps5_service_config_arg.take_inner()) } }) };
	LiquidityServiceConfig { inner: ObjOps::heap_alloc(nativeLiquidityServiceConfig {
		lsps1_service_config: local_lsps1_service_config_arg,
		lsps2_service_config: local_lsps2_service_config_arg,
		lsps5_service_config: local_lsps5_service_config_arg,
		advertise_service: advertise_service_arg,
	}), is_owned: true }
}
impl Clone for LiquidityServiceConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLiquidityServiceConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LiquidityServiceConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLiquidityServiceConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LiquidityServiceConfig
pub extern "C" fn LiquidityServiceConfig_clone(orig: &LiquidityServiceConfig) -> LiquidityServiceConfig {
	Clone::clone(orig)
}

use lightning_liquidity::LiquidityClientConfig as nativeLiquidityClientConfigImport;
pub(crate) type nativeLiquidityClientConfig = nativeLiquidityClientConfigImport;

/// A client-side configuration for [`LiquidityManager`].
///
/// Allows end-user to configure options when using the [`LiquidityManager`]
/// to access liquidity services from a provider.
#[must_use]
#[repr(C)]
pub struct LiquidityClientConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLiquidityClientConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LiquidityClientConfig {
	type Target = nativeLiquidityClientConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LiquidityClientConfig { }
unsafe impl core::marker::Sync for LiquidityClientConfig { }
impl Drop for LiquidityClientConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLiquidityClientConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LiquidityClientConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_free(this_obj: LiquidityClientConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LiquidityClientConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLiquidityClientConfig) };
}
#[allow(unused)]
impl LiquidityClientConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLiquidityClientConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLiquidityClientConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLiquidityClientConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Optional client-side configuration for LSPS1 channel requests.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_get_lsps1_client_config(this_ptr: &LiquidityClientConfig) -> crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig {
	let mut inner_val = &mut LiquidityClientConfig::get_native_mut_ref(this_ptr).lsps1_client_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps1::client::LSPS1ClientConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional client-side configuration for LSPS1 channel requests.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_set_lsps1_client_config(this_ptr: &mut LiquidityClientConfig, mut val: crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps1_client_config = local_val;
}
/// Optional client-side configuration for JIT channels.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_get_lsps2_client_config(this_ptr: &LiquidityClientConfig) -> crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig {
	let mut inner_val = &mut LiquidityClientConfig::get_native_mut_ref(this_ptr).lsps2_client_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps2::client::LSPS2ClientConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional client-side configuration for JIT channels.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_set_lsps2_client_config(this_ptr: &mut LiquidityClientConfig, mut val: crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps2_client_config = local_val;
}
/// Optional client-side configuration for LSPS5 webhook service.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_get_lsps5_client_config(this_ptr: &LiquidityClientConfig) -> crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig {
	let mut inner_val = &mut LiquidityClientConfig::get_native_mut_ref(this_ptr).lsps5_client_config;
	let mut local_inner_val = crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning_liquidity::lsps5::client::LSPS5ClientConfig<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// Optional client-side configuration for LSPS5 webhook service.
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_set_lsps5_client_config(this_ptr: &mut LiquidityClientConfig, mut val: crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.lsps5_client_config = local_val;
}
/// Constructs a new LiquidityClientConfig given each field
///
/// Note that lsps1_client_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
/// Note that lsps2_client_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
/// Note that lsps5_client_config_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityClientConfig_new(mut lsps1_client_config_arg: crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig, mut lsps2_client_config_arg: crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig, mut lsps5_client_config_arg: crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig) -> LiquidityClientConfig {
	let mut local_lsps1_client_config_arg = if lsps1_client_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps1_client_config_arg.take_inner()) } }) };
	let mut local_lsps2_client_config_arg = if lsps2_client_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps2_client_config_arg.take_inner()) } }) };
	let mut local_lsps5_client_config_arg = if lsps5_client_config_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(lsps5_client_config_arg.take_inner()) } }) };
	LiquidityClientConfig { inner: ObjOps::heap_alloc(nativeLiquidityClientConfig {
		lsps1_client_config: local_lsps1_client_config_arg,
		lsps2_client_config: local_lsps2_client_config_arg,
		lsps5_client_config: local_lsps5_client_config_arg,
	}), is_owned: true }
}
impl Clone for LiquidityClientConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLiquidityClientConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LiquidityClientConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLiquidityClientConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LiquidityClientConfig
pub extern "C" fn LiquidityClientConfig_clone(orig: &LiquidityClientConfig) -> LiquidityClientConfig {
	Clone::clone(orig)
}

use lightning_liquidity::LiquidityManagerSync as nativeLiquidityManagerSyncImport;
pub(crate) type nativeLiquidityManagerSync = nativeLiquidityManagerSyncImport<crate::lightning::sign::EntropySource, crate::lightning::sign::NodeSigner, crate::lightning::ln::channelmanager::ChannelManager, crate::lightning::util::persist::KVStoreSync, crate::lightning_liquidity::utils::time::TimeProvider, crate::lightning::chain::chaininterface::BroadcasterInterface, >;

/// A synchroneous wrapper around [`LiquidityManager`] to be used in contexts where async is not
/// available.
#[must_use]
#[repr(C)]
pub struct LiquidityManagerSync {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLiquidityManagerSync,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LiquidityManagerSync {
	type Target = nativeLiquidityManagerSync;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LiquidityManagerSync { }
unsafe impl core::marker::Sync for LiquidityManagerSync { }
impl Drop for LiquidityManagerSync {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLiquidityManagerSync>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LiquidityManagerSync, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_free(this_obj: LiquidityManagerSync) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LiquidityManagerSync_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLiquidityManagerSync) };
}
#[allow(unused)]
impl LiquidityManagerSync {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLiquidityManagerSync {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLiquidityManagerSync {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLiquidityManagerSync {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructor for the [`LiquidityManagerSync`] with a custom time provider.
///
/// Wraps [`LiquidityManager::new_with_custom_time_provider`].
///
/// Note that service_config (or a relevant inner pointer) may be NULL or all-0s to represent None
/// Note that client_config (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_new_with_custom_time_provider(mut entropy_source: crate::lightning::sign::EntropySource, mut node_signer: crate::lightning::sign::NodeSigner, channel_manager: &crate::lightning::ln::channelmanager::ChannelManager, mut kv_store_sync: crate::lightning::util::persist::KVStoreSync, mut transaction_broadcaster: crate::lightning::chain::chaininterface::BroadcasterInterface, mut service_config: crate::lightning_liquidity::LiquidityServiceConfig, mut client_config: crate::lightning_liquidity::LiquidityClientConfig, mut time_provider: crate::lightning_liquidity::utils::time::TimeProvider) -> crate::c_types::derived::CResult_LiquidityManagerSyncIOErrorZ {
	let mut local_service_config = if service_config.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(service_config.take_inner()) } }) };
	let mut local_client_config = if client_config.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(client_config.take_inner()) } }) };
	let mut ret = lightning_liquidity::LiquidityManagerSync::new_with_custom_time_provider(entropy_source, node_signer, channel_manager.as_ref_to(), kv_store_sync, transaction_broadcaster, local_service_config, local_client_config, time_provider);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::LiquidityManagerSync { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}

/// Returns a reference to the LSPS0 server-side handler.
///
/// Wraps [`LiquidityManager::lsps0_service_handler`].
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_lsps0_service_handler(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::lightning_liquidity::lsps0::service::LSPS0ServiceHandler {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.lsps0_service_handler();
	let mut local_ret = crate::lightning_liquidity::lsps0::service::LSPS0ServiceHandler { inner: unsafe { (if ret.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (ret.unwrap()) }) } as *const lightning_liquidity::lsps0::service::LSPS0ServiceHandler<>) as *mut _ }, is_owned: false };
	local_ret
}

/// Returns a [`Future`] that will complete when the next batch of pending messages is ready to
/// be processed *or* we need to be repersisted.
///
/// Wraps [`LiquidityManager::get_pending_msgs_or_needs_persist_future`].
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_get_pending_msgs_or_needs_persist_future(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::lightning::util::wakers::Future {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.get_pending_msgs_or_needs_persist_future();
	crate::lightning::util::wakers::Future { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Blocks the current thread until next event is ready and returns it.
///
/// Typically you would spawn a thread or task that calls this in a loop.
///
/// **Note**: Users must handle events as soon as possible to avoid an increased event queue
/// memory footprint. We will start dropping any generated events after
/// [`MAX_EVENT_QUEUE_SIZE`] has been reached.
///
/// [`MAX_EVENT_QUEUE_SIZE`]: crate::events::MAX_EVENT_QUEUE_SIZE
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_wait_next_event(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::lightning_liquidity::events::LiquidityEvent {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.wait_next_event();
	crate::lightning_liquidity::events::LiquidityEvent::native_into(ret)
}

/// Returns `Some` if an event is ready.
///
/// Wraps [`LiquidityManager::next_event`].
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_next_event(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::c_types::derived::COption_LiquidityEventZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.next_event();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_LiquidityEventZ::None } else { crate::c_types::derived::COption_LiquidityEventZ::Some( { crate::lightning_liquidity::events::LiquidityEvent::native_into(ret.unwrap()) }) };
	local_ret
}

/// Returns and clears all events without blocking.
///
/// Wraps [`LiquidityManager::get_and_clear_pending_events`].
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_get_and_clear_pending_events(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::c_types::derived::CVec_LiquidityEventZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.get_and_clear_pending_events();
	let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::lightning_liquidity::events::LiquidityEvent::native_into(item) }); };
	local_ret.into()
}

/// Persists the state of the service handlers towards the given [`KVStoreSync`] implementation.
///
/// Returns `true` if it persisted service handler data.
///
/// Wraps [`LiquidityManager::persist`].
#[must_use]
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_persist(this_arg: &crate::lightning_liquidity::LiquidityManagerSync) -> crate::c_types::derived::CResult_boolIOErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.persist();
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { o }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}

impl From<nativeLiquidityManagerSync> for crate::lightning::ln::wire::CustomMessageReader {
	fn from(obj: nativeLiquidityManagerSync) -> Self {
		let rust_obj = crate::lightning_liquidity::LiquidityManagerSync { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = LiquidityManagerSync_as_CustomMessageReader(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(LiquidityManagerSync_free_void);
		ret
	}
}
/// Constructs a new CustomMessageReader which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned CustomMessageReader must be freed before this_arg is
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_as_CustomMessageReader(this_arg: &LiquidityManagerSync) -> crate::lightning::ln::wire::CustomMessageReader {
	crate::lightning::ln::wire::CustomMessageReader {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		read: LiquidityManagerSync_CustomMessageReader_read,
	}
}

#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageReader_read(this_arg: *const c_void, mut message_type: u16, mut buffer: crate::c_types::u8slice) -> crate::c_types::derived::CResult_COption_TypeZDecodeErrorZ {
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::wire::CustomMessageReader>::read(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, message_type, &mut buffer.to_slice());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { let mut local_ret_0 = if o.is_none() { crate::c_types::derived::COption_TypeZ::None } else { crate::c_types::derived::COption_TypeZ::Some( { Into::into(o.unwrap()) }) }; local_ret_0 }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_ret
}

impl From<nativeLiquidityManagerSync> for crate::lightning::ln::peer_handler::CustomMessageHandler {
	fn from(obj: nativeLiquidityManagerSync) -> Self {
		let rust_obj = crate::lightning_liquidity::LiquidityManagerSync { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = LiquidityManagerSync_as_CustomMessageHandler(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(LiquidityManagerSync_free_void);
		ret
	}
}
/// Constructs a new CustomMessageHandler which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned CustomMessageHandler must be freed before this_arg is
#[no_mangle]
pub extern "C" fn LiquidityManagerSync_as_CustomMessageHandler(this_arg: &LiquidityManagerSync) -> crate::lightning::ln::peer_handler::CustomMessageHandler {
	crate::lightning::ln::peer_handler::CustomMessageHandler {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		handle_custom_message: LiquidityManagerSync_CustomMessageHandler_handle_custom_message,
		get_and_clear_pending_msg: LiquidityManagerSync_CustomMessageHandler_get_and_clear_pending_msg,
		peer_disconnected: LiquidityManagerSync_CustomMessageHandler_peer_disconnected,
		peer_connected: LiquidityManagerSync_CustomMessageHandler_peer_connected,
		provided_node_features: LiquidityManagerSync_CustomMessageHandler_provided_node_features,
		provided_init_features: LiquidityManagerSync_CustomMessageHandler_provided_init_features,
		CustomMessageReader: crate::lightning::ln::wire::CustomMessageReader {
			this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
			free: None,
			read: LiquidityManagerSync_CustomMessageReader_read,
		},
	}
}

#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageHandler_handle_custom_message(this_arg: *const c_void, mut msg: crate::lightning::ln::wire::Type, mut sender_node_id: crate::c_types::PublicKey) -> crate::c_types::derived::CResult_NoneLightningErrorZ {
	let mut msg = <lightning_liquidity::lsps0::ser::RawLSPSMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &lightning::util::ser::Writeable::encode(&msg)[..]).expect("The passed object was not a RawLSPSMessage");
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::handle_custom_message(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, msg, sender_node_id.into_rust());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { () /*o*/ }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::LightningError { inner: ObjOps::heap_alloc(e), is_owned: true } }).into() };
	local_ret
}
#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageHandler_get_and_clear_pending_msg(this_arg: *const c_void) -> crate::c_types::derived::CVec_C2Tuple_PublicKeyTypeZZ {
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::get_and_clear_pending_msg(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, );
	let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { let (mut orig_ret_0_0, mut orig_ret_0_1) = item; let mut local_ret_0 = (crate::c_types::PublicKey::from_rust(&orig_ret_0_0), Into::into(orig_ret_0_1)).into(); local_ret_0 }); };
	local_ret.into()
}
extern "C" fn LiquidityManagerSync_CustomMessageHandler_peer_disconnected(this_arg: *const c_void, mut their_node_id: crate::c_types::PublicKey) {
	<nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::peer_disconnected(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, their_node_id.into_rust())
}
#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageHandler_peer_connected(this_arg: *const c_void, mut their_node_id: crate::c_types::PublicKey, msg: &crate::lightning::ln::msgs::Init, mut inbound: bool) -> crate::c_types::derived::CResult_NoneNoneZ {
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::peer_connected(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, their_node_id.into_rust(), msg.get_native_ref(), inbound);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { () /*o*/ }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}
#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageHandler_provided_node_features(this_arg: *const c_void) -> crate::lightning_types::features::NodeFeatures {
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::provided_node_features(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, );
	crate::lightning_types::features::NodeFeatures { inner: ObjOps::heap_alloc(ret), is_owned: true }
}
#[must_use]
extern "C" fn LiquidityManagerSync_CustomMessageHandler_provided_init_features(this_arg: *const c_void, mut their_node_id: crate::c_types::PublicKey) -> crate::lightning_types::features::InitFeatures {
	let mut ret = <nativeLiquidityManagerSync as lightning::ln::peer_handler::CustomMessageHandler>::provided_init_features(unsafe { &mut *(this_arg as *mut nativeLiquidityManagerSync) }, their_node_id.into_rust());
	crate::lightning_types::features::InitFeatures { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

mod sync {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

mod fairrwlock {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

}
mod ext_impl {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

}
}
