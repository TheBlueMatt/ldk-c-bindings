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
/// using `ChaCha20Poly1305RFC` for transmission.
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
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::our_peer_storage::DecryptedOurPeerStorage>,
}
#[uniffi::export]
impl DecryptedOurPeerStorage {
	/// Returns [`DecryptedOurPeerStorage`] with the given data.
	#[uniffi::constructor]
	pub fn new(data: Vec<u8>) -> Self {
		let mut ret = <lightning::ln::our_peer_storage::DecryptedOurPeerStorage>::new(data);
		Self { inner: std::sync::RwLock::new(ret) }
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
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::our_peer_storage::EncryptedOurPeerStorage>,
}
#[uniffi::export]
impl EncryptedOurPeerStorage {
	/// Returns [`EncryptedOurPeerStorage`] if cipher is of appropriate length, else returns error.
	#[uniffi::constructor]
	pub fn new(cipher: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::our_peer_storage::EncryptedOurPeerStorage>::new(cipher);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}
