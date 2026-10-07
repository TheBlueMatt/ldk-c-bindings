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

use crate::lightning::util::persist::KVStoreSync;
/// FilesystemStore can be used directly anywhere an implementation of KVStoreSync is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl KVStoreSync for FilesystemStore {
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::LdkError> {
		let mut ret = lightning::util::persist::KVStoreSync::read(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::LdkError> {
		let mut ret = lightning::util::persist::KVStoreSync::write(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::LdkError> {
		let mut ret = lightning::util::persist::KVStoreSync::remove(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace, &key, lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::LdkError> {
		let mut ret = lightning::util::persist::KVStoreSync::list(&*self.inner.read().unwrap(), &primary_namespace, &secondary_namespace);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| inner_ret).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}
