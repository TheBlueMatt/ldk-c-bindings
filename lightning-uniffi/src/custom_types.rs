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

/// A secp256k1 keypair, passed across the FFI as its 32-byte secret key (from which the public
/// key is re-derived).
pub use bitcoin::secp256k1::Keypair;
uniffi::custom_type!(Keypair, Vec<u8>, {
	remote,
	lower: |keypair| keypair.secret_key().secret_bytes().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::global::SECP256K1,
		&bitcoin::secp256k1::SecretKey::from_slice(&v[..])?)),
});

/// A (taproot) tweaked x-only public key, passed across the FFI as 32 bytes.
pub use bitcoin::key::TweakedPublicKey;
uniffi::custom_type!(TweakedPublicKey, Vec<u8>, {
	remote,
	lower: |key| key.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
		bitcoin::secp256k1::XOnlyPublicKey::from_slice(&v[..])?)),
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

/// The bytes of a single script push (eg the data of an OP_RETURN output), passed across the
/// FFI as the bytes themselves. More bytes than a script can push at once (4GB) are rejected.
pub use bitcoin::script::PushBytesBuf;
uniffi::custom_type!(PushBytesBuf, Vec<u8>, {
	remote,
	lower: |bytes| bytes.as_bytes().to_vec(),
	try_lift: |v| bitcoin::script::PushBytesBuf::try_from(v)
		.map_err(|_| uniffi::deps::anyhow::anyhow!("Too many bytes for a single script push")),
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

/// A bitcoin block, passed across the FFI in its consensus encoding.
pub use bitcoin::block::Block;
uniffi::custom_type!(Block, Vec<u8>, {
	remote,
	lower: |block| bitcoin::consensus::encode::serialize(&block),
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

/// A signed bitcoin amount, passed across the FFI as a (signed) count of satoshis.
pub use bitcoin::amount::SignedAmount;
uniffi::custom_type!(SignedAmount, i64, {
	remote,
	lower: |amount| amount.to_sat(),
	try_lift: |v| Ok(bitcoin::amount::SignedAmount::from_sat(v)),
});

/// An integer which is never zero, passed across the FFI as a plain integer (zero is rejected).
pub use core::num::NonZeroU64;
uniffi::custom_type!(NonZeroU64, u64, {
	remote,
	lower: |v| v.get(),
	try_lift: |v| core::num::NonZeroU64::new(v).ok_or_else(|| uniffi::deps::anyhow::anyhow!("Value must be non-zero")),
});

/// A DNS name (as used in DNSSEC proofs), passed across the FFI as its string form: labels of
/// ASCII letters, digits, `-`, `_` and `*`, each followed by a dot (eg
/// `matt.user._bitcoin-payment.mattcorallo.com.`), at most 63 bytes per label and 255 in
/// all. Anything else is rejected; names are lower-cased.
pub use dnssec_prover::rr::Name as DnsName;
uniffi::custom_type!(DnsName, String, {
	remote,
	lower: |name| name.as_str().to_owned(),
	try_lift: |v| DnsName::try_from(v).map_err(|()| uniffi::deps::anyhow::anyhow!("Not a valid DNS name")),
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

/// A bitcoin address, passed across the FFI as its string encoding. Note that the address's
/// network is not checked when passed in.
pub use bitcoin::Address;
uniffi::custom_type!(Address, String, {
	remote,
	lower: |addr| addr.to_string(),
	try_lift: |v| {
		use core::str::FromStr;
		Ok(bitcoin::Address::from_str(&v)?.assume_checked())
	},
});

/// A transaction input witness, passed across the FFI in its consensus encoding.
pub use bitcoin::Witness;
uniffi::custom_type!(Witness, Vec<u8>, {
	remote,
	lower: |witness| bitcoin::consensus::serialize(&witness),
	try_lift: |v| Ok(bitcoin::consensus::deserialize(&v)?),
});

/// A transaction input nSequence, passed across the FFI as its u32 value.
pub use bitcoin::Sequence;
uniffi::custom_type!(Sequence, u32, {
	remote,
	lower: |sequence| sequence.0,
	try_lift: |v| Ok(bitcoin::Sequence(v)),
});

/// A 32-byte digest to be signed, passed across the FFI as its bytes.
pub use bitcoin::secp256k1::Message;
uniffi::custom_type!(Message, Vec<u8>, {
	remote,
	lower: |msg| <bitcoin::secp256k1::Message as AsRef<[u8; 32]>>::as_ref(&msg).to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::Message::from_digest(arr))
	},
});

/// A (20-byte) hash of a public key, passed across the FFI as its bytes.
pub use bitcoin::PubkeyHash;
uniffi::custom_type!(PubkeyHash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::PubkeyHash::from_byte_array(arr))
	},
});

/// A (20-byte) segwit v0 hash of a public key, passed across the FFI as its bytes.
pub use bitcoin::WPubkeyHash;
uniffi::custom_type!(WPubkeyHash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::WPubkeyHash::from_byte_array(arr))
	},
});

/// A (20-byte) hash of a script, passed across the FFI as its bytes.
pub use bitcoin::ScriptHash;
uniffi::custom_type!(ScriptHash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::ScriptHash::from_byte_array(arr))
	},
});

/// A (32-byte) segwit v0 hash of a script, passed across the FFI as its bytes.
pub use bitcoin::WScriptHash;
uniffi::custom_type!(WScriptHash, Vec<u8>, {
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::WScriptHash::from_byte_array(arr))
	},
});

/// A segwit witness version, passed across the FFI as its number (0-16).
pub use bitcoin::WitnessVersion;
uniffi::custom_type!(WitnessVersion, u8, {
	remote,
	lower: |version| version.to_num(),
	try_lift: |v| Ok(bitcoin::WitnessVersion::try_from(v)?),
});

/// A segwit witness program, passed across the FFI as its version number (one byte) followed
/// by the program bytes.
pub use bitcoin::WitnessProgram;
uniffi::custom_type!(WitnessProgram, Vec<u8>, {
	remote,
	lower: |program| {
		let mut v = vec![program.version().to_num()];
		v.extend_from_slice(program.program().as_bytes());
		v
	},
	try_lift: |v| {
		// (An empty encoding fails the version parse below)
		let version = bitcoin::WitnessVersion::try_from(*v.get(0).unwrap_or(&255))?;
		Ok(bitcoin::WitnessProgram::new(version, &v[1..])?)
	},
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

/// A fixed-length byte array of 12 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes12(pub [u8; 12]);
uniffi::custom_type!(Bytes12, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 12 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 12 bytes, got {}", v.len()));
		}
		let arr: [u8; 12] = v[..].try_into()?;
		Ok(Bytes12(arr))
	},
});

/// A fixed-length byte array of 1300 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes1300(pub [u8; 1300]);
uniffi::custom_type!(Bytes1300, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 1300 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 1300 bytes, got {}", v.len()));
		}
		let arr: [u8; 1300] = v[..].try_into()?;
		Ok(Bytes1300(arr))
	},
});

/// A fixed-length byte array of 16 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes16(pub [u8; 16]);
uniffi::custom_type!(Bytes16, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 16 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 16 bytes, got {}", v.len()));
		}
		let arr: [u8; 16] = v[..].try_into()?;
		Ok(Bytes16(arr))
	},
});

/// A fixed-length byte array of 3 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes3(pub [u8; 3]);
uniffi::custom_type!(Bytes3, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 3 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 3 bytes, got {}", v.len()));
		}
		let arr: [u8; 3] = v[..].try_into()?;
		Ok(Bytes3(arr))
	},
});

/// A fixed-length byte array of 32 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes32(pub [u8; 32]);
uniffi::custom_type!(Bytes32, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 32 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 32 bytes, got {}", v.len()));
		}
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(Bytes32(arr))
	},
});

/// A fixed-length byte array of 33 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes33(pub [u8; 33]);
uniffi::custom_type!(Bytes33, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 33 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 33 bytes, got {}", v.len()));
		}
		let arr: [u8; 33] = v[..].try_into()?;
		Ok(Bytes33(arr))
	},
});

/// A fixed-length byte array of 4 bytes, passed across the FFI as a byte array whose length
/// is checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Bytes4(pub [u8; 4]);
uniffi::custom_type!(Bytes4, Vec<u8>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 4 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 4 bytes, got {}", v.len()));
		}
		let arr: [u8; 4] = v[..].try_into()?;
		Ok(Bytes4(arr))
	},
});

/// A fixed-length array of 32 u16 values, passed across the FFI as a list whose length is
/// checked (values of any other length are rejected at the FFI boundary).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct U16Array32(pub [u16; 32]);
uniffi::custom_type!(U16Array32, Vec<u16>, {
	lower: |arr| arr.0.to_vec(),
	try_lift: |v| {
		if v.len() != 32 {
			return Err(uniffi::deps::anyhow::anyhow!("expected 32 elements, got {}", v.len()));
		}
		let arr: [u16; 32] = v[..].try_into().map_err(|_| uniffi::deps::anyhow::anyhow!("expected 32 elements"))?;
		Ok(U16Array32(arr))
	},
});
