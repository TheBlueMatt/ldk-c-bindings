// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Objects related to [`FilesystemStoreV2`] live here.

/// An error returned when constructing a [`FilesystemStoreV2`].
#[derive(Clone, uniffi::Error)]
pub enum FilesystemStoreV2Error {
	/// The data directory contains a file where v2 expects a namespace directory, indicating it
	/// was previously used by [`FilesystemStore`] (v1). Contains the path of the offending file.
	///
	/// [`FilesystemStore`]: crate::fs_store::v1::FilesystemStore
	V1DataDetected(std::path::PathBuf),
	/// An I/O error occurred while inspecting the data directory.
	Io(crate::IoError),
}
impl FilesystemStoreV2Error {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_persister::fs_store::v2::FilesystemStoreV2Error) -> Self {
		match native {
			lightning_persister::fs_store::v2::FilesystemStoreV2Error::V1DataDetected(orig_a, ..) => FilesystemStoreV2Error::V1DataDetected(Clone::clone(orig_a)),
			lightning_persister::fs_store::v2::FilesystemStoreV2Error::Io(orig_a, ..) => FilesystemStoreV2Error::Io(crate::IoError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of FilesystemStoreV2Error are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_persister::fs_store::v2::FilesystemStoreV2Error {
		match self {
			FilesystemStoreV2Error::V1DataDetected(orig_a) => lightning_persister::fs_store::v2::FilesystemStoreV2Error::V1DataDetected(orig_a),
			FilesystemStoreV2Error::Io(orig_a) => lightning_persister::fs_store::v2::FilesystemStoreV2Error::Io(<std::io::Error>::from(orig_a.into_native())),
		}
	}
}
impl core::fmt::Display for FilesystemStoreV2Error {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl core::fmt::Debug for FilesystemStoreV2Error {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for FilesystemStoreV2Error {}

/// Constructs a FilesystemStoreV2Error from a IoError
#[uniffi::export]
pub fn filesystem_store_v2_error_from_io_error(value: crate::IoError) -> crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error {
	crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error::from_native(&lightning_persister::fs_store::v2::FilesystemStoreV2Error::from(<std::io::Error>::from(value.into_native())))
}

/// Get the string representation of a FilesystemStoreV2Error
#[uniffi::export]
pub fn filesystem_store_v2_error_to_str(obj: crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error) -> String {
	format!("{}", obj.into_native())
}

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
#[derive(uniffi::Object)]
pub struct FilesystemStoreV2 {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_persister::fs_store::v2::FilesystemStoreV2>,
}
#[uniffi::export]
impl FilesystemStoreV2 {
	/// Constructs a new [`FilesystemStoreV2`].
	///
	/// Returns [`FilesystemStoreV2Error::V1DataDetected`] if the data directory already exists
	/// and contains files where v2 expects namespace directories, which would indicate it was
	/// previously used by a [`FilesystemStore`] (v1). The v2 store expects only directories at
	/// the top level and one level down.
	///
	/// [`FilesystemStore`]: crate::fs_store::v1::FilesystemStore
	#[uniffi::constructor]
	pub fn new(data_dir: std::path::PathBuf) -> Result<Self, crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error> {
		let mut ret = <lightning_persister::fs_store::v2::FilesystemStoreV2>::new(data_dir);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_persister::fs_store::v2::FilesystemStoreV2Error::from_native(&e)),
		}
	}
	/// Returns the data directory.
	pub fn get_data_dir(&self) -> std::path::PathBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_data_dir();
		ret
	}
}

#[uniffi::export]
impl FilesystemStoreV2 {
	/// This FilesystemStoreV2 as an implementation of KVStoreSync (its native implementation of the trait): an
	/// [`AnyKVStoreSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::persist::AnyKVStoreSync> {
		std::sync::Arc::new(crate::lightning::util::persist::AnyKVStoreSync { inner: crate::lightning::util::persist::KVStoreSyncImpl::FilesystemStoreV2(self) })
	}
	/// This FilesystemStoreV2 as an implementation of PaginatedKVStoreSync (its native implementation of the trait): an
	/// [`AnyPaginatedKVStoreSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_paginated_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::persist::AnyPaginatedKVStoreSync> {
		std::sync::Arc::new(crate::lightning::util::persist::AnyPaginatedKVStoreSync { inner: crate::lightning::util::persist::PaginatedKVStoreSyncImpl::FilesystemStoreV2(self) })
	}
	/// This FilesystemStoreV2 as an implementation of MigratableKVStoreSync (its native implementation of the trait): an
	/// [`AnyMigratableKVStoreSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_migratable_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::persist::AnyMigratableKVStoreSync> {
		std::sync::Arc::new(crate::lightning::util::persist::AnyMigratableKVStoreSync { inner: crate::lightning::util::persist::MigratableKVStoreSyncImpl::FilesystemStoreV2(self) })
	}
}
