// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Objects related to [`FilesystemStoreV2`] live here.

/// An error returned when constructing a [`FilesystemStoreV2`].
#[derive(uniffi::Object)]
pub struct FilesystemStoreV2Error {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_persister::fs_store::v2::FilesystemStoreV2Error>,
}
#[uniffi::export]
impl FilesystemStoreV2Error {
	/// Get the string representation of a FilesystemStoreV2Error
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning_persister::fs_store::v2::FilesystemStoreV2Error::V1DataDetected(..) => "V1DataDetected".to_owned(),
			lightning_persister::fs_store::v2::FilesystemStoreV2Error::Io(..) => "Io".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a V1DataDetected, or None for other variants
	pub fn v1_data_detected_a(&self) -> Option<std::path::PathBuf> {
		if let lightning_persister::fs_store::v2::FilesystemStoreV2Error::V1DataDetected(a, ..) = &*self.inner.read().unwrap() {
			Some(Clone::clone(a))
		} else { None }
	}
	/// Constructs a new V1DataDetected-variant FilesystemStoreV2Error
	#[uniffi::constructor]
	pub fn v1_data_detected(a_arg: std::path::PathBuf) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_persister::fs_store::v2::FilesystemStoreV2Error::V1DataDetected(
			a_arg,
		)) }
	}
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
	pub fn new(data_dir: std::path::PathBuf) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_persister::fs_store::v2::FilesystemStoreV2>::new(data_dir);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the data directory.
	pub fn get_data_dir(&self) -> std::path::PathBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_data_dir();
		ret
	}
}

use crate::lightning::util::persist::KVStoreSync;
/// FilesystemStoreV2 can be used directly anywhere an implementation of KVStoreSync is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl KVStoreSync for FilesystemStoreV2 {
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
