// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Objects related to [`FilesystemStore`] live here.

/// A [`KVStore`] and [`KVStoreSync`] implementation that writes to and reads from the file system.
///
/// [`KVStore`]: lightning::util::persist::KVStore
#[derive(uniffi::Object)]
pub struct FilesystemStore {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_persister::fs_store::v1::FilesystemStore>,
}
#[uniffi::export]
impl FilesystemStore {
	/// Constructs a new [`FilesystemStore`].
	#[uniffi::constructor]
	pub fn new(data_dir: std::path::PathBuf) -> Self {
		let mut ret = <lightning_persister::fs_store::v1::FilesystemStore>::new(data_dir);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the data directory.
	pub fn get_data_dir(&self) -> std::path::PathBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_data_dir();
		ret
	}
}

#[uniffi::export]
impl FilesystemStore {
	/// This FilesystemStore as an implementation of KVStoreSync (its native implementation of the trait): an
	/// [`AnyKVStoreSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::persist::AnyKVStoreSync> {
		std::sync::Arc::new(crate::lightning::util::persist::AnyKVStoreSync { inner: crate::lightning::util::persist::KVStoreSyncImpl::FilesystemStore(self) })
	}
	/// This FilesystemStore as an implementation of MigratableKVStoreSync (its native implementation of the trait): an
	/// [`AnyMigratableKVStoreSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_migratable_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::persist::AnyMigratableKVStoreSync> {
		std::sync::Arc::new(crate::lightning::util::persist::AnyMigratableKVStoreSync { inner: crate::lightning::util::persist::MigratableKVStoreSyncImpl::FilesystemStore(self) })
	}
}
