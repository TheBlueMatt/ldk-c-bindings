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

/// A bitcoin transaction, passed across the FFI in its consensus encoding.
pub use bitcoin::transaction::Transaction;
uniffi::custom_type!(Transaction, Vec<u8>, {
	remote,
	lower: |tx| bitcoin::consensus::encode::serialize(&tx),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
});

/// A bitcoin block header, passed across the FFI in its 80-byte consensus encoding.
pub use bitcoin::block::Header;
uniffi::custom_type!(Header, Vec<u8>, {
	remote,
	lower: |header| bitcoin::consensus::encode::serialize(&header),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
});

/// A partially-signed bitcoin transaction, passed across the FFI in its PSBT (BIP 174) binary
/// encoding.
pub use bitcoin::psbt::Psbt;
uniffi::custom_type!(Psbt, Vec<u8>, {
	remote,
	lower: |psbt| psbt.serialize(),
	try_lift: |v| Ok(bitcoin::psbt::Psbt::deserialize(&v[..])?),
});

/// An input of a bitcoin transaction, passed across the FFI in its consensus encoding.
pub use bitcoin::transaction::TxIn;
uniffi::custom_type!(TxIn, Vec<u8>, {
	remote,
	lower: |txin| bitcoin::consensus::encode::serialize(&txin),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
});

/// An output of a bitcoin transaction, passed across the FFI in its consensus encoding
/// (an 8-byte little-endian value in satoshis, followed by the compact-size-prefixed
/// scriptPubKey).
pub use bitcoin::transaction::TxOut;
uniffi::custom_type!(TxOut, Vec<u8>, {
	remote,
	lower: |txout| bitcoin::consensus::encode::serialize(&txout),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
});

/// A reference to an output of a bitcoin transaction, passed across the FFI in its consensus
/// encoding (the 32-byte txid followed by the 4-byte little-endian output index). Note that
/// this is bitcoin's outpoint type - lightning channel funding outpoints use the OutPoint
/// object instead.
pub use bitcoin::transaction::OutPoint as BitcoinOutPoint;
uniffi::custom_type!(BitcoinOutPoint, Vec<u8>, {
	remote,
	lower: |outp| bitcoin::consensus::encode::serialize(&outp),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
});

/// The bitcoin network to operate on, passed across the FFI as a string (one of "bitcoin",
/// "testnet", "testnet4", "signet", or "regtest").
pub use bitcoin::network::Network;
uniffi::custom_type!(Network, String, {
	remote,
	lower: |network| network.to_string(),
	try_lift: |v| {
		use core::str::FromStr;
		Ok(bitcoin::network::Network::from_str(&v)?)
	},
});

/// A bitcoin amount, passed across the FFI as a count of satoshis. (Named SatAmount as
/// Amount refers to the BOLT12 offer amount.)
pub use bitcoin::amount::Amount as SatAmount;
uniffi::custom_type!(SatAmount, u64, {
	remote,
	lower: |amount| amount.to_sat(),
	try_lift: |v| Ok(bitcoin::amount::Amount::from_sat(v)),
});

/// A bitcoin transaction weight, passed across the FFI as a count of weight units.
pub use bitcoin::Weight;
uniffi::custom_type!(Weight, u64, {
	remote,
	lower: |weight| weight.to_wu(),
	try_lift: |v| Ok(bitcoin::Weight::from_wu(v)),
});

/// A bitcoin fee rate, passed across the FFI as satoshis per 1000 weight units.
pub use bitcoin::FeeRate;
uniffi::custom_type!(FeeRate, u64, {
	remote,
	lower: |rate| rate.to_sat_per_kwu(),
	try_lift: |v| Ok(bitcoin::FeeRate::from_sat_per_kwu(v)),
});

/// A bitcoin nLockTime, passed across the FFI in its consensus (u32) form.
pub use bitcoin::locktime::absolute::LockTime;
uniffi::custom_type!(LockTime, u32, {
	remote,
	lower: |locktime| locktime.to_consensus_u32(),
	try_lift: |v| Ok(bitcoin::locktime::absolute::LockTime::from_consensus(v)),
});

/// A filesystem path, passed across the FFI as a (UTF-8) string.
pub use std::path::PathBuf;
uniffi::custom_type!(PathBuf, String, {
	remote,
	lower: |path| path.to_string_lossy().into_owned(),
	try_lift: |v| Ok(std::path::PathBuf::from(v)),
});

// u128s are passed across the FFI as 16 little-endian bytes.
uniffi::custom_type!(u128, Vec<u8>, {
	remote,
	lower: |v| v.to_le_bytes().to_vec(),
	try_lift: |v| {
		let arr: [u8; 16] = v[..].try_into()?;
		Ok(u128::from_le_bytes(arr))
	},
});

/// A secp256k1 scalar, passed across the FFI as 32 big-endian bytes.
pub use bitcoin::secp256k1::Scalar;
uniffi::custom_type!(Scalar, Vec<u8>, {
	remote,
	lower: |scalar| scalar.to_be_bytes().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::Scalar::from_be_bytes(arr)?)
	},
});

/// The result of an ECDH key agreement, passed across the FFI as 32 bytes.
pub use bitcoin::secp256k1::ecdh::SharedSecret;
uniffi::custom_type!(SharedSecret, Vec<u8>, {
	remote,
	lower: |secret| secret.secret_bytes().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::ecdh::SharedSecret::from_bytes(arr))
	},
});

/// A recoverable ECDSA signature, passed across the FFI as the 64-byte compact signature
/// followed by the recovery id byte (0-3).
pub use bitcoin::secp256k1::ecdsa::RecoverableSignature;
uniffi::custom_type!(RecoverableSignature, Vec<u8>, {
	remote,
	lower: |sig| {
		let (recid, compact) = sig.serialize_compact();
		let mut res = compact.to_vec();
		res.push(recid.to_i32() as u8);
		res
	},
	try_lift: |v| {
		if v.len() != 65 {
			return Err(uniffi::deps::anyhow::anyhow!("RecoverableSignatures must be 65 bytes"));
		}
		let recid = bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(v[64] as i32)?;
		Ok(bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(&v[..64], recid)?)
	},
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
