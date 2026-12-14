// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains a simple key-value store trait [`KVStoreSync`] that
//! allows one to implement the persistence for [`ChannelManager`], [`NetworkGraph`],
//! and [`ChannelMonitor`] all in one place.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`NetworkGraph`]: crate::routing::gossip::NetworkGraph

/// Provides an interface that allows storage and retrieval of persisted values that are associated
/// with given keys.
///
/// In order to avoid collisions the key space is segmented based on the given `primary_namespace`s
/// and `secondary_namespace`s. Implementations of this trait are free to handle them in different
/// ways, as long as per-namespace key uniqueness is asserted.
///
/// Keys and namespaces are required to be valid ASCII strings in the range of
/// [`KVSTORE_NAMESPACE_KEY_ALPHABET`] and no longer than [`KVSTORE_NAMESPACE_KEY_MAX_LEN`]. Empty
/// primary namespaces and secondary namespaces (`\"\"`) are assumed to be a valid, however, if
/// `primary_namespace` is empty, `secondary_namespace` is required to be empty, too. This means
/// that concerns should always be separated by primary namespace first, before secondary
/// namespaces are used. While the number of primary namespaces will be relatively small and is
/// determined at compile time, there may be many secondary namespaces per primary namespace. Note
/// that per-namespace uniqueness needs to also hold for keys *and* namespaces in any given
/// namespace, i.e., conflicts between keys and equally named
/// primary namespaces/secondary namespaces must be avoided.
///
/// **Note:** Users migrating custom persistence backends from the pre-v0.0.117 `KVStorePersister`
/// interface can use a concatenation of `[{primary_namespace}/[{secondary_namespace}/]]{key}` to
/// recover a `key` compatible with the data model previously assumed by `KVStorePersister::persist`.
///
/// For an asynchronous version of this trait, see [`KVStore`].
#[uniffi::export(with_foreign)]
pub trait KVStoreSync: Send + Sync {
	/// Returns the data stored for the given `primary_namespace`, `secondary_namespace`, and
	/// `key`.
	///
	/// Returns an [`ErrorKind::NotFound`] if the given `key` could not be found in the given
	/// `primary_namespace` and `secondary_namespace`.
	///
	/// [`ErrorKind::NotFound`]: io::ErrorKind::NotFound
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::IoError>;
	/// Persists the given data under the given `key`.
	///
	/// Will create the given `primary_namespace` and `secondary_namespace` if not already present in the store.
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::IoError>;
	/// Removes any data that had previously been persisted under the given `key`.
	///
	/// If the `lazy` flag is set to `true`, the backend implementation might choose to lazily
	/// remove the given `key` at some point in time after the method returns, e.g., as part of an
	/// eventual batch deletion of multiple keys. As a consequence, subsequent calls to
	/// [`KVStoreSync::list`] might include the removed key until the changes are actually persisted.
	///
	/// Note that while setting the `lazy` flag reduces the I/O burden of multiple subsequent
	/// `remove` calls, it also influences the atomicity guarantees as lazy `remove`s could
	/// potentially get lost on crash after the method returns. Therefore, this flag should only be
	/// set for `remove` operations that can be safely replayed at a later time.
	///
	/// All removal operations must complete in a consistent total order with [`Self::write`]s
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::IoError>;
	/// Returns a list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`.
	///
	/// Returns the keys in arbitrary order, so users requiring a particular order need to sort the
	/// returned keys. Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown.
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::IoError>;
}

/// A holder for a (possibly foreign-language) implementation of KVStoreSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct KVStoreSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn KVStoreSync>,
}
/// Transparent view through which [`KVStoreSyncAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct KVStoreSyncAdapterRef(KVStoreSyncAdapter);
impl core::ops::Deref for KVStoreSyncAdapter {
	type Target = KVStoreSyncAdapterRef;
	fn deref(&self) -> &KVStoreSyncAdapterRef {
		// SAFETY: KVStoreSyncAdapterRef is a repr(transparent) wrapper around KVStoreSyncAdapter
		unsafe { &*(self as *const KVStoreSyncAdapter as *const KVStoreSyncAdapterRef) }
	}
}
impl Clone for KVStoreSyncAdapterRef {
	fn clone(&self) -> Self { KVStoreSyncAdapterRef(self.0.clone()) }
}
impl lightning::util::persist::KVStoreSync for KVStoreSyncAdapterRef {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.0.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.0.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::KVStoreSync for KVStoreSyncAdapter {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}

/// A wrapper around a [`KVStoreSync`] that implements the [`KVStore`] trait. It is not necessary to use this type
/// directly.
#[derive(uniffi::Object)]
pub struct KVStoreSyncWrapper {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>,
}
#[uniffi::export]
impl KVStoreSyncWrapper {
	/// Constructs a new KVStoreSyncWrapper given each field
	#[uniffi::constructor]
	pub fn new(a_arg: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::persist::KVStoreSyncWrapper(
			crate::lightning::util::persist::KVStoreSyncAdapter { inner: a_arg },
		)) }
	}
	pub fn get_a(&self) -> std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		std::sync::Arc::clone(&inner_val.inner)
	}
	pub fn set_a(&self, val: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>) {
		self.inner.write().unwrap().0 = crate::lightning::util::persist::KVStoreSyncAdapter { inner: val };
	}
	/// Creates a copy of this KVStoreSyncWrapper: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An opaque token used for paginated listing operations.
///
/// This token should be treated as an opaque value by callers. Pass the token returned from
/// one `list_paginated` call to the next call to continue pagination. The internal format
/// is implementation-defined and may change between versions.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct PageToken {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::persist::PageToken>,
}
impl core::fmt::Debug for PageToken {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for PageToken {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PageToken {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl PageToken {
	/// Creates a copy of this PageToken: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a new `PageToken` from the given string.
	#[uniffi::constructor]
	pub fn new(token: String) -> Self {
		let mut ret = <lightning::util::persist::PageToken>::new(token);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the inner string representation of the `PageToken`.
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
}

/// Represents the response from a paginated `list` operation.
///
/// Contains the list of keys and a token for retrieving the next page of results.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct PaginatedListResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::persist::PaginatedListResponse>,
}
impl core::fmt::Debug for PaginatedListResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PaginatedListResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl PaginatedListResponse {
	/// Constructs a new PaginatedListResponse given each field
	#[uniffi::constructor]
	pub fn new(keys_arg: Vec<String>, next_page_token_arg: Option<std::sync::Arc<crate::lightning::util::persist::PageToken>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::persist::PaginatedListResponse {
			keys: keys_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			next_page_token: next_page_token_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// A vector of keys, ordered from most recently created to least recently created.
	pub fn get_keys(&self) -> Vec<String> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).keys;
		inner_val.iter().map(|inner_val| inner_val.clone()).collect()
	}
	/// A vector of keys, ordered from most recently created to least recently created.
	pub fn set_keys(&self, val: Vec<String>) {
		self.inner.write().unwrap().keys = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// A token that can be passed to the next call to continue pagination.
	///
	/// Is `None` if there are no more pages to retrieve.
	///
	/// The returned value is a copy: changing it does not change this PaginatedListResponse. To change this
	/// PaginatedListResponse, pass the changed value to `set_next_page_token`.
	pub fn get_next_page_token(&self) -> Option<std::sync::Arc<crate::lightning::util::persist::PageToken>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_page_token;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::util::persist::PageToken { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A token that can be passed to the next call to continue pagination.
	///
	/// Is `None` if there are no more pages to retrieve.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this PaginatedListResponse.
	pub fn set_next_page_token(&self, val: Option<std::sync::Arc<crate::lightning::util::persist::PageToken>>) {
		self.inner.write().unwrap().next_page_token = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this PaginatedListResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Extends [`KVStoreSync`] with paginated key listing in reverse creation order.
///
/// While [`KVStoreSync::list`] returns all keys at once in arbitrary order, this trait adds a
/// [`list_paginated`] method that returns keys in pages ordered from newest to oldest. This is
/// useful when a namespace may contain a large number of keys that would be expensive to retrieve
/// in a single call.
///
/// Namespace and key requirements are inherited from [`KVStoreSync`].
///
/// For an asynchronous version of this trait, see [`PaginatedKVStore`].
///
/// [`list_paginated`]: Self::list_paginated
#[uniffi::export(with_foreign)]
pub trait PaginatedKVStoreSync: Send + Sync {
	/// Returns the data stored for the given `primary_namespace`, `secondary_namespace`, and
	/// `key`.
	///
	/// Returns an [`ErrorKind::NotFound`] if the given `key` could not be found in the given
	/// `primary_namespace` and `secondary_namespace`.
	///
	/// [`ErrorKind::NotFound`]: io::ErrorKind::NotFound
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::IoError>;
	/// Persists the given data under the given `key`.
	///
	/// Will create the given `primary_namespace` and `secondary_namespace` if not already present in the store.
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::IoError>;
	/// Removes any data that had previously been persisted under the given `key`.
	///
	/// If the `lazy` flag is set to `true`, the backend implementation might choose to lazily
	/// remove the given `key` at some point in time after the method returns, e.g., as part of an
	/// eventual batch deletion of multiple keys. As a consequence, subsequent calls to
	/// [`KVStoreSync::list`] might include the removed key until the changes are actually persisted.
	///
	/// Note that while setting the `lazy` flag reduces the I/O burden of multiple subsequent
	/// `remove` calls, it also influences the atomicity guarantees as lazy `remove`s could
	/// potentially get lost on crash after the method returns. Therefore, this flag should only be
	/// set for `remove` operations that can be safely replayed at a later time.
	///
	/// All removal operations must complete in a consistent total order with [`Self::write`]s
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::IoError>;
	/// Returns a list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`.
	///
	/// Returns the keys in arbitrary order, so users requiring a particular order need to sort the
	/// returned keys. Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown.
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::IoError>;
	/// Returns a paginated list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`, ordered from most recently created to least recently created.
	///
	/// Implementations must return keys in reverse creation order (newest first). How creation
	/// order is tracked is implementation-defined (e.g., storing creation timestamps, using an
	/// incrementing ID, or another mechanism). Creation order (not last-updated order) is used
	/// to prevent race conditions during pagination: if keys were ordered by update time, a key
	/// updated mid-pagination could shift position, causing it to be skipped or returned twice
	/// across pages.
	///
	/// If `page_token` is provided, listing continues from where the previous page left off.
	/// If `None`, listing starts from the most recently created entry. The `next_page_token`
	/// in the returned [`PaginatedListResponse`] can be passed to subsequent calls to fetch
	/// the next page.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn list_paginated(&self, primary_namespace: String, secondary_namespace: String, page_token: Option<std::sync::Arc<crate::lightning::util::persist::PageToken>>) -> Result<std::sync::Arc<crate::lightning::util::persist::PaginatedListResponse>, crate::IoError>;
}

/// A holder for a (possibly foreign-language) implementation of PaginatedKVStoreSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct PaginatedKVStoreSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn PaginatedKVStoreSync>,
}
/// Transparent view through which [`PaginatedKVStoreSyncAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct PaginatedKVStoreSyncAdapterRef(PaginatedKVStoreSyncAdapter);
impl core::ops::Deref for PaginatedKVStoreSyncAdapter {
	type Target = PaginatedKVStoreSyncAdapterRef;
	fn deref(&self) -> &PaginatedKVStoreSyncAdapterRef {
		// SAFETY: PaginatedKVStoreSyncAdapterRef is a repr(transparent) wrapper around PaginatedKVStoreSyncAdapter
		unsafe { &*(self as *const PaginatedKVStoreSyncAdapter as *const PaginatedKVStoreSyncAdapterRef) }
	}
}
impl Clone for PaginatedKVStoreSyncAdapterRef {
	fn clone(&self) -> Self { PaginatedKVStoreSyncAdapterRef(self.0.clone()) }
}
impl lightning::util::persist::KVStoreSync for PaginatedKVStoreSyncAdapterRef {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.0.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.0.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::PaginatedKVStoreSync for PaginatedKVStoreSyncAdapterRef {
	fn list_paginated(&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<lightning::util::persist::PageToken>) -> Result<lightning::util::persist::PaginatedListResponse, lightning::io::Error> {
		let mut ret = self.0.inner.list_paginated(primary_namespace.to_owned(), secondary_namespace.to_owned(), page_token.map(|inner_ret| std::sync::Arc::new(crate::lightning::util::persist::PageToken { inner: std::sync::RwLock::new(inner_ret) })));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::KVStoreSync for PaginatedKVStoreSyncAdapter {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::PaginatedKVStoreSync for PaginatedKVStoreSyncAdapter {
	fn list_paginated(&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<lightning::util::persist::PageToken>) -> Result<lightning::util::persist::PaginatedListResponse, lightning::io::Error> {
		let mut ret = self.inner.list_paginated(primary_namespace.to_owned(), secondary_namespace.to_owned(), page_token.map(|inner_ret| std::sync::Arc::new(crate::lightning::util::persist::PageToken { inner: std::sync::RwLock::new(inner_ret) })));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}

/// Provides additional interface methods that are required for [`KVStoreSync`]-to-[`KVStoreSync`]
/// data migration.
#[uniffi::export(with_foreign)]
pub trait MigratableKVStoreSync: Send + Sync {
	/// Returns the data stored for the given `primary_namespace`, `secondary_namespace`, and
	/// `key`.
	///
	/// Returns an [`ErrorKind::NotFound`] if the given `key` could not be found in the given
	/// `primary_namespace` and `secondary_namespace`.
	///
	/// [`ErrorKind::NotFound`]: io::ErrorKind::NotFound
	fn read(&self, primary_namespace: String, secondary_namespace: String, key: String) -> Result<Vec<u8>, crate::IoError>;
	/// Persists the given data under the given `key`.
	///
	/// Will create the given `primary_namespace` and `secondary_namespace` if not already present in the store.
	fn write(&self, primary_namespace: String, secondary_namespace: String, key: String, buf: Vec<u8>) -> Result<(), crate::IoError>;
	/// Removes any data that had previously been persisted under the given `key`.
	///
	/// If the `lazy` flag is set to `true`, the backend implementation might choose to lazily
	/// remove the given `key` at some point in time after the method returns, e.g., as part of an
	/// eventual batch deletion of multiple keys. As a consequence, subsequent calls to
	/// [`KVStoreSync::list`] might include the removed key until the changes are actually persisted.
	///
	/// Note that while setting the `lazy` flag reduces the I/O burden of multiple subsequent
	/// `remove` calls, it also influences the atomicity guarantees as lazy `remove`s could
	/// potentially get lost on crash after the method returns. Therefore, this flag should only be
	/// set for `remove` operations that can be safely replayed at a later time.
	///
	/// All removal operations must complete in a consistent total order with [`Self::write`]s
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn remove(&self, primary_namespace: String, secondary_namespace: String, key: String, lazy: bool) -> Result<(), crate::IoError>;
	/// Returns a list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`.
	///
	/// Returns the keys in arbitrary order, so users requiring a particular order need to sort the
	/// returned keys. Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown.
	fn list(&self, primary_namespace: String, secondary_namespace: String) -> Result<Vec<String>, crate::IoError>;
	/// Returns *all* known keys as a list of `primary_namespace`, `secondary_namespace`, `key` tuples.
	///
	/// This is useful for migrating data from [`KVStoreSync`] implementation to [`KVStoreSync`]
	/// implementation.
	///
	/// Must exhaustively return all entries known to the store to ensure no data is missed, but
	/// may return the items in arbitrary order.
	fn list_all_keys(&self) -> Result<Vec<crate::tuples::TupleStringStringString>, crate::IoError>;
}

/// A holder for a (possibly foreign-language) implementation of MigratableKVStoreSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct MigratableKVStoreSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn MigratableKVStoreSync>,
}
/// Transparent view through which [`MigratableKVStoreSyncAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct MigratableKVStoreSyncAdapterRef(MigratableKVStoreSyncAdapter);
impl core::ops::Deref for MigratableKVStoreSyncAdapter {
	type Target = MigratableKVStoreSyncAdapterRef;
	fn deref(&self) -> &MigratableKVStoreSyncAdapterRef {
		// SAFETY: MigratableKVStoreSyncAdapterRef is a repr(transparent) wrapper around MigratableKVStoreSyncAdapter
		unsafe { &*(self as *const MigratableKVStoreSyncAdapter as *const MigratableKVStoreSyncAdapterRef) }
	}
}
impl Clone for MigratableKVStoreSyncAdapterRef {
	fn clone(&self) -> Self { MigratableKVStoreSyncAdapterRef(self.0.clone()) }
}
impl lightning::util::persist::KVStoreSync for MigratableKVStoreSyncAdapterRef {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.0.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.0.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.0.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::MigratableKVStoreSync for MigratableKVStoreSyncAdapterRef {
	fn list_all_keys(&self) -> Result<Vec<(String, String, String)>, lightning::io::Error> {
		let mut ret = self.0.inner.list_all_keys();
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b, tuple_conv_val.c) }).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::KVStoreSync for MigratableKVStoreSyncAdapter {
	fn read(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<Vec<u8>, lightning::io::Error> {
		let mut ret = self.inner.read(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn write(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.write(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), buf);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool) -> Result<(), lightning::io::Error> {
		let mut ret = self.inner.remove(primary_namespace.to_owned(), secondary_namespace.to_owned(), key.to_owned(), lazy);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, lightning::io::Error> {
		let mut ret = self.inner.list(primary_namespace.to_owned(), secondary_namespace.to_owned());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| inner_arg).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}
impl lightning::util::persist::MigratableKVStoreSync for MigratableKVStoreSyncAdapter {
	fn list_all_keys(&self) -> Result<Vec<(String, String, String)>, lightning::io::Error> {
		let mut ret = self.inner.list_all_keys();
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b, tuple_conv_val.c) }).collect()),
			Err(e) => Err(<lightning::io::Error>::from(e.into_native())),
		}
	}
}

/// Migrates all data from one store to another.
///
/// This operation assumes that `target_store` is empty, i.e., any data present under copied keys
/// might get overriden. User must ensure `source_store` is not modified during operation,
/// otherwise no consistency guarantees can be given.
///
/// Will abort and return an error if any IO operation fails. Note that in this case the
/// `target_store` might get left in an intermediate state.
#[uniffi::export]
pub fn migrate_kv_store_data(source_store: std::sync::Arc<dyn crate::lightning::util::persist::MigratableKVStoreSync>, target_store: std::sync::Arc<dyn crate::lightning::util::persist::MigratableKVStoreSync>) -> Result<(), crate::IoError> {
	let mut ret = lightning::util::persist::migrate_kv_store_data(&mut (crate::lightning::util::persist::MigratableKVStoreSyncAdapter { inner: source_store }), &mut (crate::lightning::util::persist::MigratableKVStoreSyncAdapter { inner: target_store }));
	match ret {
		Ok(res) => Ok(()),
		Err(e) => Err(crate::IoError::from_native(&e)),
	}
}

/// Read previously persisted [`ChannelMonitor`]s from the store.
#[uniffi::export]
pub fn read_channel_monitors(kv_store: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, signer_provider: std::sync::Arc<dyn crate::lightning::sign::SignerProvider>) -> Result<Vec<crate::tuples::TupleBlockLocatorChannelMonitor>, crate::IoError> {
	let mut ret = lightning::util::persist::read_channel_monitors(crate::lightning::util::persist::KVStoreSyncAdapter { inner: kv_store }, crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }, crate::lightning::sign::SignerProviderAdapter { inner: signer_provider });
	match ret {
		Ok(res) => Ok(res.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleBlockLocatorChannelMonitor { a: std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(orig_b) }), } }).collect()),
		Err(e) => Err(crate::IoError::from_native(&e)),
	}
}

/// Implements [`Persist`] in a way that writes and reads both [`ChannelMonitor`]s and
/// [`ChannelMonitorUpdate`]s.
///
/// # Overview
///
/// The main benefit this provides over the [`KVStoreSync`]'s [`Persist`] implementation is decreased
/// I/O bandwidth and storage churn, at the expense of more IOPS (including listing, reading, and
/// deleting) and complexity. This is because it writes channel monitor differential updates,
/// whereas the other (default) implementation rewrites the entire monitor on each update. For
/// routing nodes, updates can happen many times per second to a channel, and monitors can be tens
/// of megabytes (or more). Updates can be as small as a few hundred bytes.
///
/// Note that monitors written with `MonitorUpdatingPersister` are _not_ backward-compatible with
/// the default [`KVStoreSync`]'s [`Persist`] implementation. They have a prepended byte sequence,
/// [`MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL`], applied to prevent deserialization with other
/// persisters. This is because monitors written by this struct _may_ have unapplied updates. In
/// order to downgrade, you must ensure that all updates are applied to the monitor, and remove the
/// sentinel bytes.
///
/// # Storing monitors
///
/// Monitors are stored by implementing the [`Persist`] trait, which has two functions:
///
///   - [`Persist::persist_new_channel`], which persists whole [`ChannelMonitor`]s.
///   - [`Persist::update_persisted_channel`], which persists only a [`ChannelMonitorUpdate`]
///
/// Whole [`ChannelMonitor`]s are stored in the [`CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE`],
/// using the familiar encoding of an [`OutPoint`] (e.g., `[SOME-64-CHAR-HEX-STRING]_1`) for v1
/// channels or a [`ChannelId`] (e.g., `[SOME-64-CHAR-HEX-STRING]`) for v2 channels.
///
/// Each [`ChannelMonitorUpdate`] is stored in a dynamic secondary namespace, as follows:
///
///   - primary namespace: [`CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE`]
///   - secondary namespace: [the monitor's encoded outpoint or channel id name]
///
/// Under that secondary namespace, each update is stored with a number string, like `21`, which
/// represents its `update_id` value.
///
/// For example, consider this channel, named for its transaction ID and index, or [`OutPoint`]:
///
///   - Transaction ID: `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`
///   - Index: `1`
///
/// Full channel monitors would be stored at a single key:
///
/// `[CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1`
///
/// Updates would be stored as follows (with `/` delimiting primary_namespace/secondary_namespace/key):
///
/// ```text
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/1
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/2
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/3
/// ```
/// ... and so on.
///
/// # Reading channel state from storage
///
/// Channel state is reconstructed by loading all stored monitors, along with any stored
/// updates for them, using [`MonitorUpdatingPersister::read_all_channel_monitors_with_updates`].
///
/// # Pruning stale channel updates
///
/// Stale updates are pruned when the consolidation threshold is reached according to `maximum_pending_updates`.
/// Monitor updates in the range between the latest `update_id` and `update_id - maximum_pending_updates`
/// are deleted.
/// The `lazy` flag is used on the [`KVStoreSync::remove`] method, so there are no guarantees that the deletions
/// will complete. However, stale updates are not a problem for data integrity, since updates are
/// only read that are higher than the stored [`ChannelMonitor`]'s `update_id`.
///
///
/// (documentation truncated - see the rust-lightning documentation)
#[derive(uniffi::Object)]
pub struct MonitorUpdatingPersister {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::util::persist::MonitorUpdatingPersister<crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter>>,
}
#[uniffi::export]
impl MonitorUpdatingPersister {
	/// Constructs a new [`MonitorUpdatingPersister`].
	///
	/// The `maximum_pending_updates` parameter controls how many updates may be stored before a
	/// [`MonitorUpdatingPersister`] consolidates updates by writing a full monitor. Note that
	/// consolidation will frequently occur with fewer updates than what you set here; this number
	/// is merely the maximum that may be stored. When setting this value, consider that for higher
	/// values of `maximum_pending_updates`:
	///
	///   - [`MonitorUpdatingPersister`] will tend to write more [`ChannelMonitorUpdate`]s than
	/// [`ChannelMonitor`]s, approaching one [`ChannelMonitor`] write for every
	/// `maximum_pending_updates` [`ChannelMonitorUpdate`]s.
	///   - [`MonitorUpdatingPersister`] will issue deletes differently. Lazy deletes will come in
	/// \"waves\" for each [`ChannelMonitor`] write. A larger `maximum_pending_updates` means bigger,
	/// less frequent \"waves.\"
	///   - [`MonitorUpdatingPersister`] will potentially have more listing to do if you need to run
	/// [`MonitorUpdatingPersister::cleanup_stale_updates`].
	///
	/// Note that you can disable the update-writing entirely by setting `maximum_pending_updates`
	/// to zero, causing this [`Persist`] implementation to behave like the blanket [`Persist`]
	/// implementation for all [`KVStoreSync`]s.
	#[uniffi::constructor]
	pub fn new(kv_store: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, maximum_pending_updates: u64, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, signer_provider: std::sync::Arc<dyn crate::lightning::sign::SignerProvider>, broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, fee_estimator: std::sync::Arc<dyn crate::lightning::chain::chaininterface::FeeEstimator>) -> Self {
		let mut ret = <lightning::util::persist::MonitorUpdatingPersister<crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning::util::logger::LoggerAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter>>::new(crate::lightning::util::persist::KVStoreSyncAdapter { inner: kv_store }, crate::lightning::util::logger::LoggerAdapter { inner: logger }, maximum_pending_updates, crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }, crate::lightning::sign::SignerProviderAdapter { inner: signer_provider }, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: broadcaster }, crate::lightning::chain::chaininterface::FeeEstimatorAdapter { inner: fee_estimator });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Reads all stored channel monitors, along with any stored updates for them.
	pub fn read_all_channel_monitors_with_updates(&self) -> Result<Vec<crate::tuples::TupleBlockLocatorChannelMonitor>, crate::IoError> {
		let mut ret = self.inner.read_all_channel_monitors_with_updates();
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleBlockLocatorChannelMonitor { a: std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(orig_b) }), } }).collect()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Read a single channel monitor, along with any stored updates for it.
	///
	/// For `monitor_key`, channel storage keys can be the channel's funding [`OutPoint`], with an
	/// underscore `_` between txid and index for v1 channels. For example, given:
	///
	///   - Transaction ID: `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`
	///   - Index: `1`
	///
	/// The correct `monitor_key` would be:
	/// `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1`
	///
	/// For v2 channels, the hex-encoded [`ChannelId`] is used directly for `monitor_key` instead.
	///
	/// Loading a large number of monitors will be faster if done in parallel. You can use this
	/// function to accomplish this. Take care to limit the number of parallel readers.
	pub fn read_channel_monitor_with_updates(&self, monitor_key: String) -> Result<crate::tuples::TupleBlockLocatorChannelMonitor, crate::IoError> {
		let mut ret = self.inner.read_channel_monitor_with_updates(&monitor_key);
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleBlockLocatorChannelMonitor { a: std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(orig_b) }), } }),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Cleans up stale updates for all monitors.
	///
	/// This function works by first listing all monitors, and then for each of them, listing all
	/// updates. The updates that have an `update_id` less than or equal to than the stored monitor
	/// are deleted. The deletion can either be lazy or non-lazy based on the `lazy` flag; this will
	/// be passed to [`KVStoreSync::remove`].
	pub fn cleanup_stale_updates(&self, lazy: bool) -> Result<(), crate::IoError> {
		let mut ret = self.inner.cleanup_stale_updates(lazy);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
}

// (Reached by foreign code through the as_persist view below)
impl crate::lightning::chain::chainmonitor::Persist for MonitorUpdatingPersister {
	fn persist_new_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>::persist_new_channel(&*self.inner, monitor_name.into_native(), &*monitor.inner);
		crate::lightning::chain::ChannelMonitorUpdateStatus::from_native(&ret)
	}
	fn update_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor_update: Option<std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>::update_persisted_channel(&*self.inner, monitor_name.into_native(), monitor_update.as_ref().map(|inner_arg| Clone::clone(&*inner_arg.inner.read().unwrap())).as_ref(), &*monitor.inner);
		crate::lightning::chain::ChannelMonitorUpdateStatus::from_native(&ret)
	}
	fn archive_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName) {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>::archive_persisted_channel(&*self.inner, monitor_name.into_native());
		ret
	}
	fn get_and_clear_completed_updates(&self) -> Vec<crate::tuples::TupleChannelIdU64> {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter>::get_and_clear_completed_updates(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleChannelIdU64 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }).collect()
	}
}

#[uniffi::export]
impl MonitorUpdatingPersister {
	/// This MonitorUpdatingPersister as an implementation of Persist (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_persist(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::chain::chainmonitor::Persist> {
		self
	}
}

/// A struct representing a name for a channel monitor.
///
/// `MonitorName` is primarily used within the [`MonitorUpdatingPersister`]
/// in functions that store or retrieve [`ChannelMonitor`] snapshots.
/// It provides a consistent way to generate a unique key for channel
/// monitors based on the channel's funding [`OutPoint`] for v1 channels or
/// [`ChannelId`] for v2 channels. Use [`ChannelMonitor::persistence_key`] to
/// obtain the correct `MonitorName`.
///
/// While users of the Lightning Dev Kit library generally won't need
/// to interact with [`MonitorName`] directly, it can be useful for:
/// - Custom persistence implementations
/// - Debugging or logging channel monitor operations
/// - Extending the functionality of the `MonitorUpdatingPersister`
///
/// # Examples
///
/// ```
/// use std::str::FromStr;
///
/// use bitcoin::Txid;
/// use bitcoin::hashes::hex::FromHex;
///
/// use lightning::util::persist::MonitorName;
/// use lightning::chain::transaction::OutPoint;
/// use lightning::ln::types::ChannelId;
///
/// // v1 channel
/// let outpoint = OutPoint {
///\t txid: Txid::from_str(\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\").unwrap(),
///\t index: 1,
/// };
/// let monitor_name = MonitorName::V1Channel(outpoint);
/// assert_eq!(&monitor_name.to_string(), \"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1\");
///
/// // v2 channel
/// let channel_id = ChannelId(<[u8; 32]>::from_hex(\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\").unwrap());
/// let monitor_name = MonitorName::V2Channel(channel_id);
/// assert_eq!(&monitor_name.to_string(), \"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\");
///
/// // Using MonitorName to generate a storage key
/// let storage_key = format!(\"channel_monitors/{}\", monitor_name);
/// ```
#[derive(Clone, uniffi::Enum)]
pub enum MonitorName {
	/// The outpoint of the channel's funding transaction.
	V1Channel(std::sync::Arc<crate::lightning::chain::transaction::OutPoint>),
	/// The id of the channel produced by [`ChannelId::v2_from_revocation_basepoints`].
	V2Channel(std::sync::Arc<crate::lightning::ln::types::ChannelId>),
}
impl MonitorName {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::persist::MonitorName) -> Self {
		match native {
			lightning::util::persist::MonitorName::V1Channel(orig_a, ..) => MonitorName::V1Channel(std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::util::persist::MonitorName::V2Channel(orig_a, ..) => MonitorName::V2Channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MonitorName are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::persist::MonitorName {
		match self {
			MonitorName::V1Channel(orig_a) => lightning::util::persist::MonitorName::V1Channel({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			MonitorName::V2Channel(orig_a) => lightning::util::persist::MonitorName::V2Channel({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Get the string representation of a MonitorName
#[uniffi::export]
pub fn monitor_name_to_str(obj: crate::lightning::util::persist::MonitorName) -> String {
	format!("{}", obj.into_native())
}

/// A struct representing a name for a channel monitor update.
///
/// [`UpdateName`] is primarily used within the [`MonitorUpdatingPersister`] in
/// functions that store or retrieve partial updates to channel monitors. It
/// provides a consistent way to generate and parse unique identifiers for
/// monitor updates based on their sequence number.
///
/// The name is derived from the update's sequence ID, which is a monotonically
/// increasing u64 value. This format allows for easy ordering of updates and
/// efficient storage and retrieval in key-value stores.
///
/// # Usage
///
/// While users of the Lightning Dev Kit library generally won't need to
/// interact with `UpdateName` directly, it still can be useful for custom
/// persistence implementations. The u64 value is the update_id that can be
/// compared with [ChannelMonitor::get_latest_update_id] to check if this update
/// has been applied to the channel monitor or not, which is useful for pruning
/// stale channel monitor updates off persistence.
///
/// # Examples
///
/// ```
/// use lightning::util::persist::UpdateName;
///
/// let update_id: u64 = 42;
/// let update_name = UpdateName::from(update_id);
/// assert_eq!(update_name.as_str(), \"42\");
///
/// // Using UpdateName to generate a storage key
/// let monitor_name = \"some_monitor_name\";
/// let storage_key = format!(\"channel_monitor_updates/{}/{}\", monitor_name, update_name.as_str());
/// ```
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct UpdateName {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::persist::UpdateName>,
}
impl core::fmt::Debug for UpdateName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateName {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl UpdateName {
	/// Constructs a UpdateName from a U64
	#[uniffi::constructor]
	pub fn from_u64(value: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::persist::UpdateName::from(value)) }
	}
	pub fn get_a(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		*inner_val
	}
	pub fn set_a(&self, val: u64) {
		self.inner.write().unwrap().0 = val;
	}
	/// Constructs an [`UpdateName`], after verifying that an update sequence ID
	/// can be derived from the given `name`.
	#[uniffi::constructor]
	pub fn new(name: String) -> Result<Self, crate::IoError> {
		let mut ret = <lightning::util::persist::UpdateName>::new(name);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Convert this update name to a string slice.
	///
	/// This method is particularly useful when you need to use the update name
	/// as part of a key in a key-value store or when logging.
	///
	/// # Examples
	///
	/// ```
	/// use lightning::util::persist::UpdateName;
	///
	/// let update_name = UpdateName::from(42);
	/// assert_eq!(update_name.as_str(), \"42\");
	/// ```
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
}
