// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! uniffi "custom type" declarations for well-known rust-bitcoin and rust-lightning types,
//! passing each over the FFI as its canonical byte encoding.

use bitcoin::hashes::Hash;

/// A secp256k1 public key, passed across the FFI in its 33-byte compressed encoding.
pub use bitcoin::secp256k1::PublicKey;
uniffi::custom_type!(PublicKey, Vec<u8>, {
	remote,
	lower: |key| key.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::PublicKey::from_slice(&v[..])?),
});

/// A secp256k1 secret key, passed across the FFI as 32 bytes.
pub use bitcoin::secp256k1::SecretKey;
uniffi::custom_type!(SecretKey, Vec<u8>, {
	remote,
	lower: |key| key.secret_bytes().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::SecretKey::from_slice(&v[..])?),
});

/// A secp256k1 ECDSA signature, passed across the FFI in its 64-byte compact encoding.
pub use bitcoin::secp256k1::ecdsa::Signature as ECDSASignature;
uniffi::custom_type!(ECDSASignature, Vec<u8>, {
	remote,
	lower: |sig| sig.serialize_compact().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::ecdsa::Signature::from_compact(&v[..])?),
});

/// A secp256k1 schnorr signature, passed across the FFI as 64 bytes.
pub use bitcoin::secp256k1::schnorr::Signature as SchnorrSignature;
uniffi::custom_type!(SchnorrSignature, Vec<u8>, {
	remote,
	lower: |sig| sig.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::schnorr::Signature::from_slice(&v[..])?),
});

/// A bitcoin transaction ID, passed across the FFI as 32 bytes (in "rust-bitcoin order", ie
/// reversed from the usual block-explorer hex ordering).
pub use bitcoin::hash_types::Txid;
uniffi::custom_type!(Txid, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hash_types::Txid::from_byte_array(arr))
	},
});

/// A bitcoin block hash, passed across the FFI as 32 bytes (in "rust-bitcoin order", ie
/// reversed from the usual block-explorer hex ordering).
pub use bitcoin::hash_types::BlockHash;
uniffi::custom_type!(BlockHash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hash_types::BlockHash::from_byte_array(arr))
	},
});

/// A SHA-256 hash, passed across the FFI as 32 bytes.
pub use bitcoin::hashes::sha256::Hash as Sha256Hash;
uniffi::custom_type!(Sha256Hash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hashes::sha256::Hash::from_byte_array(arr))
	},
});

/// The hash of the genesis block of a chain, identifying the chain, passed across the FFI as
/// 32 bytes.
pub use bitcoin::constants::ChainHash;
uniffi::custom_type!(ChainHash, Vec<u8>, {
	remote,
	lower: |hash| AsRef::<[u8; 32]>::as_ref(&hash).to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::constants::ChainHash::from(arr))
	},
});

/// A bitcoin script, passed across the FFI as its raw bytes.
pub use bitcoin::script::ScriptBuf;
uniffi::custom_type!(ScriptBuf, Vec<u8>, {
	remote,
	lower: |script| script.into_bytes(),
	try_lift: |v| Ok(bitcoin::script::ScriptBuf::from_bytes(v)),
});

/// The hash of a lightning payment, passed across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentHash;
uniffi::custom_type!(PaymentHash, Vec<u8>, {
	remote,
	lower: |hash| hash.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentHash(arr))
	},
});

/// The preimage to the hash of a lightning payment, ie the value which unlocks funds locked in
/// an HTLC, passed across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentPreimage;
uniffi::custom_type!(PaymentPreimage, Vec<u8>, {
	remote,
	lower: |preimage| preimage.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentPreimage(arr))
	},
});

/// The secret included in a lightning payment's onion to authenticate the recipient, passed
/// across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentSecret;
uniffi::custom_type!(PaymentSecret, Vec<u8>, {
	remote,
	lower: |secret| secret.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentSecret(arr))
	},
});

/// A user-provided identifier of a lightning payment, passed across the FFI as 32 bytes.
pub use lightning::ln::channelmanager::PaymentId;
uniffi::custom_type!(PaymentId, Vec<u8>, {
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::ln::channelmanager::PaymentId(arr))
	},
});

/// An identifier for an intercepted HTLC, passed across the FFI as 32 bytes.
pub use lightning::ln::channelmanager::InterceptId;
uniffi::custom_type!(InterceptId, Vec<u8>, {
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::ln::channelmanager::InterceptId(arr))
	},
});

/// An identifier for a claim of funds on-chain, passed across the FFI as 32 bytes.
pub use lightning::chain::ClaimId;
uniffi::custom_type!(ClaimId, Vec<u8>, {
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::chain::ClaimId(arr))
	},
});
