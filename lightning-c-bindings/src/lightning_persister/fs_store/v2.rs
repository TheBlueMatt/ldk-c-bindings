// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Objects related to [`FilesystemStoreV2`] live here.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// An error returned when constructing a [`FilesystemStoreV2`].
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum FilesystemStoreV2Error {
	/// The data directory contains a file where v2 expects a namespace directory, indicating it
	/// was previously used by [`FilesystemStore`] (v1). Contains the path of the offending file.
	///
	/// [`FilesystemStore`]: crate::fs_store::v1::FilesystemStore
	V1DataDetected(
		crate::c_types::Str),
	/// An I/O error occurred while inspecting the data directory.
	Io(
		crate::c_types::IOError),
}
use lightning_persister::fs_store::v2::FilesystemStoreV2Error as FilesystemStoreV2ErrorImport;
pub(crate) type nativeFilesystemStoreV2Error = FilesystemStoreV2ErrorImport;

impl FilesystemStoreV2Error {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeFilesystemStoreV2Error {
		match self {
			FilesystemStoreV2Error::V1DataDetected (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeFilesystemStoreV2Error::V1DataDetected (
					a_nonref.into_pathbuf(),
				)
			},
			FilesystemStoreV2Error::Io (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeFilesystemStoreV2Error::Io (
					a_nonref.to_std_kind(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeFilesystemStoreV2Error {
		match self {
			FilesystemStoreV2Error::V1DataDetected (mut a, ) => {
				nativeFilesystemStoreV2Error::V1DataDetected (
					a.into_pathbuf(),
				)
			},
			FilesystemStoreV2Error::Io (mut a, ) => {
				nativeFilesystemStoreV2Error::Io (
					a.to_std_kind(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &FilesystemStoreV2ErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeFilesystemStoreV2Error) };
		match native {
			nativeFilesystemStoreV2Error::V1DataDetected (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				FilesystemStoreV2Error::V1DataDetected (
					a_nonref.into(),
				)
			},
			nativeFilesystemStoreV2Error::Io (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				FilesystemStoreV2Error::Io (
					crate::c_types::IOError::from_std_kind(a_nonref),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeFilesystemStoreV2Error) -> Self {
		match native {
			nativeFilesystemStoreV2Error::V1DataDetected (mut a, ) => {
				FilesystemStoreV2Error::V1DataDetected (
					a.into(),
				)
			},
			nativeFilesystemStoreV2Error::Io (mut a, ) => {
				FilesystemStoreV2Error::Io (
					crate::c_types::IOError::from_std_kind(a),
				)
			},
		}
	}
}
/// Frees any resources used by the FilesystemStoreV2Error
#[no_mangle]
pub extern "C" fn FilesystemStoreV2Error_free(this_ptr: FilesystemStoreV2Error) { }
/// Creates a copy of the FilesystemStoreV2Error
#[no_mangle]
pub extern "C" fn FilesystemStoreV2Error_clone(orig: &FilesystemStoreV2Error) -> FilesystemStoreV2Error {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FilesystemStoreV2Error_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const FilesystemStoreV2Error)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FilesystemStoreV2Error_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut FilesystemStoreV2Error) };
}
#[no_mangle]
/// Utility method to constructs a new V1DataDetected-variant FilesystemStoreV2Error
pub extern "C" fn FilesystemStoreV2Error_v1_data_detected(a: crate::c_types::Str) -> FilesystemStoreV2Error {
	FilesystemStoreV2Error::V1DataDetected(a, )
}
#[no_mangle]
/// Utility method to constructs a new Io-variant FilesystemStoreV2Error
pub extern "C" fn FilesystemStoreV2Error_io(a: crate::c_types::IOError) -> FilesystemStoreV2Error {
	FilesystemStoreV2Error::Io(a, )
}
/// Get a string which allows debug introspection of a FilesystemStoreV2Error object
pub extern "C" fn FilesystemStoreV2Error_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error }).into()}
#[no_mangle]
/// Build a FilesystemStoreV2Error from a IOError
pub extern "C" fn FilesystemStoreV2Error_from_IOError(f: crate::c_types::IOError) -> crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error {
	let from_obj = f.to_rust_std();
	crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error::native_into((lightning_persister::fs_store::v2::FilesystemStoreV2Error::from(from_obj)))
}

use lightning_persister::fs_store::v2::FilesystemStoreV2 as nativeFilesystemStoreV2Import;
pub(crate) type nativeFilesystemStoreV2 = nativeFilesystemStoreV2Import;

/// A [`KVStore`] and [`KVStoreSync`] implementation that writes to and reads from the file system.
///
/// This is version 2 of the filesystem store which provides:
/// - Consistent directory structure using `[empty]` for empty namespaces
/// - File modification times for creation-order pagination
/// - Support for [`PaginatedKVStoreSync`] with newest-first ordering
///
/// ## Directory Structure
///
/// Files are stored with a consistent two-level namespace hierarchy:
/// ```text
/// data_dir/
///   [empty]/                      # empty primary namespace
///     [empty]/                    # empty secondary namespace
///       {key}
///   primary_ns/
///     [empty]/                    # empty secondary namespace
///       {key}
///     secondary_ns/
///       {key}
/// ```
///
/// ## File Ordering
///
/// Files are ordered by their modification time (mtime). When a file is created, it gets
/// the current time. When updated, the original creation time is preserved by setting
/// the mtime of the new file to match the original before the atomic rename.
///
/// [`KVStore`]: lightning::util::persist::KVStore
#[must_use]
#[repr(C)]
pub struct FilesystemStoreV2 {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeFilesystemStoreV2,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for FilesystemStoreV2 {
	type Target = nativeFilesystemStoreV2;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for FilesystemStoreV2 { }
unsafe impl core::marker::Sync for FilesystemStoreV2 { }
impl Drop for FilesystemStoreV2 {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeFilesystemStoreV2>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the FilesystemStoreV2, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_free(this_obj: FilesystemStoreV2) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FilesystemStoreV2_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeFilesystemStoreV2) };
}
#[allow(unused)]
impl FilesystemStoreV2 {
	pub(crate) fn get_native_ref(&self) -> &'static nativeFilesystemStoreV2 {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeFilesystemStoreV2 {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeFilesystemStoreV2 {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for FilesystemStoreV2 {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeFilesystemStoreV2>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FilesystemStoreV2_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeFilesystemStoreV2) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the FilesystemStoreV2
pub extern "C" fn FilesystemStoreV2_clone(orig: &FilesystemStoreV2) -> FilesystemStoreV2 {
	Clone::clone(orig)
}
/// Constructs a new [`FilesystemStoreV2`].
///
/// Returns [`FilesystemStoreV2Error::V1DataDetected`] if the data directory already exists
/// and contains files where v2 expects namespace directories, which would indicate it was
/// previously used by a [`FilesystemStore`] (v1). The v2 store expects only directories at
/// the top level and one level down.
///
/// [`FilesystemStore`]: crate::fs_store::v1::FilesystemStore
#[must_use]
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_new(mut data_dir: crate::c_types::Str) -> crate::c_types::derived::CResult_FilesystemStoreV2FilesystemStoreV2ErrorZ {
	let mut ret = lightning_persister::fs_store::v2::FilesystemStoreV2::new(data_dir.into_pathbuf());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_persister::fs_store::v2::FilesystemStoreV2 { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error::native_into(e) }).into() };
	local_ret
}

/// Returns the data directory.
#[must_use]
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_get_data_dir(this_arg: &crate::lightning_persister::fs_store::v2::FilesystemStoreV2) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.get_data_dir();
	ret.into()
}

impl From<nativeFilesystemStoreV2> for crate::lightning::util::persist::KVStoreSync {
	fn from(obj: nativeFilesystemStoreV2) -> Self {
		let rust_obj = crate::lightning_persister::fs_store::v2::FilesystemStoreV2 { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = FilesystemStoreV2_as_KVStoreSync(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(FilesystemStoreV2_free_void);
		ret
	}
}
/// Constructs a new KVStoreSync which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned KVStoreSync must be freed before this_arg is
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_as_KVStoreSync(this_arg: &FilesystemStoreV2) -> crate::lightning::util::persist::KVStoreSync {
	crate::lightning::util::persist::KVStoreSync {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		read: FilesystemStoreV2_KVStoreSync_read,
		write: FilesystemStoreV2_KVStoreSync_write,
		remove: FilesystemStoreV2_KVStoreSync_remove,
		list: FilesystemStoreV2_KVStoreSync_list,
		cloned: Some(KVStoreSync_FilesystemStoreV2_cloned),
	}
}

#[must_use]
extern "C" fn FilesystemStoreV2_KVStoreSync_read(this_arg: *const c_void, mut primary_namespace: crate::c_types::Str, mut secondary_namespace: crate::c_types::Str, mut key: crate::c_types::Str) -> crate::c_types::derived::CResult_CVec_u8ZIOErrorZ {
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::KVStoreSync>::read(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, primary_namespace.into_str(), secondary_namespace.into_str(), key.into_str());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { let mut local_ret_0 = Vec::new(); for mut item in o.drain(..) { local_ret_0.push( { item }); }; local_ret_0.into() }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
#[must_use]
extern "C" fn FilesystemStoreV2_KVStoreSync_write(this_arg: *const c_void, mut primary_namespace: crate::c_types::Str, mut secondary_namespace: crate::c_types::Str, mut key: crate::c_types::Str, mut buf: crate::c_types::derived::CVec_u8Z) -> crate::c_types::derived::CResult_NoneIOErrorZ {
	let mut local_buf = Vec::new(); for mut item in buf.into_rust().drain(..) { local_buf.push( { item }); };
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::KVStoreSync>::write(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, primary_namespace.into_str(), secondary_namespace.into_str(), key.into_str(), local_buf);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { () /*o*/ }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
#[must_use]
extern "C" fn FilesystemStoreV2_KVStoreSync_remove(this_arg: *const c_void, mut primary_namespace: crate::c_types::Str, mut secondary_namespace: crate::c_types::Str, mut key: crate::c_types::Str, mut lazy: bool) -> crate::c_types::derived::CResult_NoneIOErrorZ {
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::KVStoreSync>::remove(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, primary_namespace.into_str(), secondary_namespace.into_str(), key.into_str(), lazy);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { () /*o*/ }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
#[must_use]
extern "C" fn FilesystemStoreV2_KVStoreSync_list(this_arg: *const c_void, mut primary_namespace: crate::c_types::Str, mut secondary_namespace: crate::c_types::Str) -> crate::c_types::derived::CResult_CVec_StrZIOErrorZ {
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::KVStoreSync>::list(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, primary_namespace.into_str(), secondary_namespace.into_str());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { let mut local_ret_0 = Vec::new(); for mut item in o.drain(..) { local_ret_0.push( { item.into() }); }; local_ret_0.into() }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
extern "C" fn KVStoreSync_FilesystemStoreV2_cloned(new_obj: &mut crate::lightning::util::persist::KVStoreSync) {
	new_obj.this_arg = FilesystemStoreV2_clone_void(new_obj.this_arg);
	new_obj.free = Some(FilesystemStoreV2_free_void);
}

impl From<nativeFilesystemStoreV2> for crate::lightning::util::persist::PaginatedKVStoreSync {
	fn from(obj: nativeFilesystemStoreV2) -> Self {
		let rust_obj = crate::lightning_persister::fs_store::v2::FilesystemStoreV2 { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = FilesystemStoreV2_as_PaginatedKVStoreSync(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(FilesystemStoreV2_free_void);
		ret
	}
}
/// Constructs a new PaginatedKVStoreSync which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned PaginatedKVStoreSync must be freed before this_arg is
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_as_PaginatedKVStoreSync(this_arg: &FilesystemStoreV2) -> crate::lightning::util::persist::PaginatedKVStoreSync {
	crate::lightning::util::persist::PaginatedKVStoreSync {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		list_paginated: FilesystemStoreV2_PaginatedKVStoreSync_list_paginated,
		KVStoreSync: crate::lightning::util::persist::KVStoreSync {
			this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
			free: None,
			read: FilesystemStoreV2_KVStoreSync_read,
			write: FilesystemStoreV2_KVStoreSync_write,
			remove: FilesystemStoreV2_KVStoreSync_remove,
			list: FilesystemStoreV2_KVStoreSync_list,
		cloned: Some(KVStoreSync_FilesystemStoreV2_cloned),
		},
		cloned: Some(PaginatedKVStoreSync_FilesystemStoreV2_cloned),
	}
}

#[must_use]
extern "C" fn FilesystemStoreV2_PaginatedKVStoreSync_list_paginated(this_arg: *const c_void, mut primary_namespace: crate::c_types::Str, mut secondary_namespace: crate::c_types::Str, mut page_token: crate::lightning::util::persist::PageToken) -> crate::c_types::derived::CResult_PaginatedListResponseIOErrorZ {
	let mut local_page_token = if page_token.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(page_token.take_inner()) } }) };
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::PaginatedKVStoreSync>::list_paginated(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, primary_namespace.into_str(), secondary_namespace.into_str(), local_page_token);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::persist::PaginatedListResponse { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
extern "C" fn PaginatedKVStoreSync_FilesystemStoreV2_cloned(new_obj: &mut crate::lightning::util::persist::PaginatedKVStoreSync) {
	new_obj.this_arg = FilesystemStoreV2_clone_void(new_obj.this_arg);
	new_obj.free = Some(FilesystemStoreV2_free_void);
	new_obj.KVStoreSync.this_arg = new_obj.this_arg;
	new_obj.KVStoreSync.free = None;
}

impl From<nativeFilesystemStoreV2> for crate::lightning::util::persist::MigratableKVStoreSync {
	fn from(obj: nativeFilesystemStoreV2) -> Self {
		let rust_obj = crate::lightning_persister::fs_store::v2::FilesystemStoreV2 { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = FilesystemStoreV2_as_MigratableKVStoreSync(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(FilesystemStoreV2_free_void);
		ret
	}
}
/// Constructs a new MigratableKVStoreSync which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned MigratableKVStoreSync must be freed before this_arg is
#[no_mangle]
pub extern "C" fn FilesystemStoreV2_as_MigratableKVStoreSync(this_arg: &FilesystemStoreV2) -> crate::lightning::util::persist::MigratableKVStoreSync {
	crate::lightning::util::persist::MigratableKVStoreSync {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		list_all_keys: FilesystemStoreV2_MigratableKVStoreSync_list_all_keys,
		KVStoreSync: crate::lightning::util::persist::KVStoreSync {
			this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
			free: None,
			read: FilesystemStoreV2_KVStoreSync_read,
			write: FilesystemStoreV2_KVStoreSync_write,
			remove: FilesystemStoreV2_KVStoreSync_remove,
			list: FilesystemStoreV2_KVStoreSync_list,
		cloned: Some(KVStoreSync_FilesystemStoreV2_cloned),
		},
		cloned: Some(MigratableKVStoreSync_FilesystemStoreV2_cloned),
	}
}

#[must_use]
extern "C" fn FilesystemStoreV2_MigratableKVStoreSync_list_all_keys(this_arg: *const c_void) -> crate::c_types::derived::CResult_CVec_C3Tuple_StrStrStrZZIOErrorZ {
	let mut ret = <nativeFilesystemStoreV2 as lightning::util::persist::MigratableKVStoreSync>::list_all_keys(unsafe { &mut *(this_arg as *mut nativeFilesystemStoreV2) }, );
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { let mut local_ret_0 = Vec::new(); for mut item in o.drain(..) { local_ret_0.push( { let (mut orig_ret_0_0_0, mut orig_ret_0_0_1, mut orig_ret_0_0_2) = item; let mut local_ret_0_0 = (orig_ret_0_0_0.into(), orig_ret_0_0_1.into(), orig_ret_0_0_2.into()).into(); local_ret_0_0 }); }; local_ret_0.into() }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::c_types::IOError::from_bitcoin(e) }).into() };
	local_ret
}
extern "C" fn MigratableKVStoreSync_FilesystemStoreV2_cloned(new_obj: &mut crate::lightning::util::persist::MigratableKVStoreSync) {
	new_obj.this_arg = FilesystemStoreV2_clone_void(new_obj.this_arg);
	new_obj.free = Some(FilesystemStoreV2_free_void);
	new_obj.KVStoreSync.this_arg = new_obj.this_arg;
	new_obj.KVStoreSync.free = None;
}

