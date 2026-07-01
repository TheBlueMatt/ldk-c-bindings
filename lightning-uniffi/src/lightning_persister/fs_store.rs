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
	pub(crate) inner: lightning_persister::fs_store::FilesystemStore,
}
