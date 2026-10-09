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

// (Reached by foreign code through the as_kv_store_sync view below)
impl crate::lightning::util::persist::KVStoreSync for FilesystemStore {
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::read(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::write(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::remove(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::list(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| inner_ret).collect()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
}

// (Reached by foreign code through the as_migratable_kv_store_sync view below)
impl crate::lightning::util::persist::MigratableKVStoreSync for FilesystemStore {
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::read(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::write(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::remove(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::IoError> {
		let mut ret = lightning::util::persist::KVStoreSync::list(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| inner_ret).collect()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	fn list_all_keys(&self) -> Result<Vec<crate::tuples::TupleStringStringString>, crate::IoError> {
		let mut ret = lightning::util::persist::MigratableKVStoreSync::list_all_keys(&*self.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleStringStringString { a: orig_a, b: orig_b, c: orig_c, } }).collect()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
}

#[uniffi::export]
impl FilesystemStore {
	/// This FilesystemStore as an implementation of KVStoreSync (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync> {
		self
	}
	/// This FilesystemStore as an implementation of MigratableKVStoreSync (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_migratable_kv_store_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::util::persist::MigratableKVStoreSync> {
		self
	}
}
