// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! `DecryptedOurPeerStorage` enables storage of encrypted serialized channel data.
//! It provides encryption of data to maintain data integrity and
//! security during transmission.

/// [`DecryptedOurPeerStorage`] is used to store serialised channel information that allows for the creation of a
/// `peer_storage` backup.
///
/// This structure is designed to serialize channel data for backup and supports encryption
/// using `ChaCha20Poly1305` for transmission.
///
/// # Key Methods
/// - [`DecryptedOurPeerStorage::new`]: Returns [`DecryptedOurPeerStorage`] with the given data.
/// - [`DecryptedOurPeerStorage::encrypt`]: Returns [`EncryptedOurPeerStorage`] created from encrypting the provided data.
/// - [`DecryptedOurPeerStorage::into_vec`]: Returns the data in [`Vec<u8>`] format.
///
/// ## Example
/// ```
/// use lightning::ln::our_peer_storage::DecryptedOurPeerStorage;
/// use lightning::sign::{KeysManager, NodeSigner};
/// let seed = [1u8; 32];
/// let keys_mgr = KeysManager::new(&seed, 42, 42, true);
/// let key = keys_mgr.get_peer_storage_key();
/// let decrypted_ops = DecryptedOurPeerStorage::new(vec![1, 2, 3]);
/// let our_peer_storage = decrypted_ops.encrypt(&key, &[0u8; 32]);
/// let decrypted_data = our_peer_storage.decrypt(&key).unwrap();
/// assert_eq!(decrypted_data.into_vec(), vec![1, 2, 3]);
/// ```
#[derive(uniffi::Object)]
pub struct DecryptedOurPeerStorage {
	/// The underlying native Rust object, taken (leaving None) by consuming methods, after
	/// which any use of this object panics
	pub(crate) inner: std::sync::RwLock<Option<lightning::ln::our_peer_storage::DecryptedOurPeerStorage>>,
}
#[uniffi::export]
impl DecryptedOurPeerStorage {
	/// Returns [`DecryptedOurPeerStorage`] with the given data.
	#[uniffi::constructor]
	pub fn new(data: Vec<u8>) -> Self {
		let mut ret = <lightning::ln::our_peer_storage::DecryptedOurPeerStorage>::new(data);
		Self { inner: std::sync::RwLock::new(Some(ret)) }
	}
	/// Returns data stored in [`Vec<u8>`] format.
	pub fn into_vec(&self) -> Vec<u8> {
		let mut this = self.inner.write().unwrap().take().expect("DecryptedOurPeerStorage was consumed by an earlier call and can no longer be used");
		let mut ret = this.into_vec();
		ret
	}
	/// Encrypts the data inside [`DecryptedOurPeerStorage`] using [`PeerStorageKey`] and `random_bytes`
	/// and returns [`EncryptedOurPeerStorage`].
	pub fn encrypt(&self, key: std::sync::Arc<crate::lightning::sign::PeerStorageKey>, random_bytes: crate::custom_types::Bytes32) -> std::sync::Arc<crate::lightning::ln::our_peer_storage::EncryptedOurPeerStorage> {
		let mut this = self.inner.write().unwrap().take().expect("DecryptedOurPeerStorage was consumed by an earlier call and can no longer be used");
		let mut ret = this.encrypt(&*key.inner.read().unwrap(), &(random_bytes.0));
		std::sync::Arc::new(crate::lightning::ln::our_peer_storage::EncryptedOurPeerStorage { inner: std::sync::RwLock::new(Some(ret)) })
	}
}

/// [`EncryptedOurPeerStorage`] represents encrypted state of the corresponding [`DecryptedOurPeerStorage`].
///
/// # Key Methods
/// - [`EncryptedOurPeerStorage::new`]: Returns [`EncryptedOurPeerStorage`] with the given encrypted cipher.
/// - [`EncryptedOurPeerStorage::decrypt`]: Returns [`DecryptedOurPeerStorage`] created from decrypting the cipher.
/// - [`EncryptedOurPeerStorage::into_vec`]: Returns the cipher in [`Vec<u8>`] format.
#[derive(uniffi::Object)]
pub struct EncryptedOurPeerStorage {
	/// The underlying native Rust object, taken (leaving None) by consuming methods, after
	/// which any use of this object panics
	pub(crate) inner: std::sync::RwLock<Option<lightning::ln::our_peer_storage::EncryptedOurPeerStorage>>,
}
#[uniffi::export]
impl EncryptedOurPeerStorage {
	/// Returns cipher in the format [`Vec<u8>`].
	pub fn into_vec(&self) -> Vec<u8> {
		let mut this = self.inner.write().unwrap().take().expect("EncryptedOurPeerStorage was consumed by an earlier call and can no longer be used");
		let mut ret = this.into_vec();
		ret
	}
	/// Returns [`DecryptedOurPeerStorage`] if it successfully decrypts the ciphertext with the `key`,
	/// else returns error.
	pub fn decrypt(&self, key: std::sync::Arc<crate::lightning::sign::PeerStorageKey>) -> Option<std::sync::Arc<crate::lightning::ln::our_peer_storage::DecryptedOurPeerStorage>> {
		let mut this = self.inner.write().unwrap().take().expect("EncryptedOurPeerStorage was consumed by an earlier call and can no longer be used");
		let mut ret = this.decrypt(&*key.inner.read().unwrap());
		match ret {
			Ok(res) => Some(std::sync::Arc::new(crate::lightning::ln::our_peer_storage::DecryptedOurPeerStorage { inner: std::sync::RwLock::new(Some(res)) })),
			Err(_) => None,
		}
	}
}

/// Returns [`EncryptedOurPeerStorage`] if cipher is of appropriate length, else returns error.
///
/// (An associated function of EncryptedOurPeerStorage which may fail without further information, exposed as a
/// free function returning None on failure, as uniffi constructors cannot.)
#[uniffi::export]
pub fn encrypted_our_peer_storage_new(cipher: Vec<u8>) -> Option<std::sync::Arc<crate::lightning::ln::our_peer_storage::EncryptedOurPeerStorage>> {
	let mut ret = <lightning::ln::our_peer_storage::EncryptedOurPeerStorage>::new(cipher);
	match ret {
		Ok(res) => Some(std::sync::Arc::new(crate::lightning::ln::our_peer_storage::EncryptedOurPeerStorage { inner: std::sync::RwLock::new(Some(res)) })),
		Err(_) => None,
	}
}
