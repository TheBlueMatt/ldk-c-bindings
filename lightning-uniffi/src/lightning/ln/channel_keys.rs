// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Keys used to generate commitment transactions.
//! See: <https://github.com/lightning/bolts/blob/master/03-transactions.md#keys>

/// Base key used in conjunction with a `per_commitment_point` to generate a [`DelayedPaymentKey`].
///
/// The delayed payment key is used to pay the commitment state broadcaster their
/// non-HTLC-encumbered funds after a delay to give their counterparty a chance to punish if the
/// state broadcasted was previously revoked.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct DelayedPaymentBasepoint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::DelayedPaymentBasepoint>,
}
impl core::fmt::Debug for DelayedPaymentBasepoint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DelayedPaymentBasepoint {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for DelayedPaymentBasepoint {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl DelayedPaymentBasepoint {
	/// Constructs a new DelayedPaymentBasepoint given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::DelayedPaymentBasepoint(
			a_arg,
		)) }
	}
	/// Constructs a DelayedPaymentBasepoint from a PublicKey
	#[uniffi::constructor]
	pub fn from_public_key(value: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::DelayedPaymentBasepoint::from(value)) }
	}
	/// Serialize the DelayedPaymentBasepoint object into a byte array which can be read by DelayedPaymentBasepoint::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a DelayedPaymentBasepoint from a byte array, created by DelayedPaymentBasepoint::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::DelayedPaymentBasepoint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this DelayedPaymentBasepoint: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
	///Derives the \"tweak\" used in calculate [`DelayedPaymentKey::from_basepoint`].\n\n[`DelayedPaymentKey::from_basepoint`] calculates a private key as:\n`privkey = basepoint_secret + SHA256(per_commitment_point || basepoint)`\n\nThis calculates the hash part in the tweak derivation process, which is used to\nensure that each key is unique and cannot be guessed by an external party.
	pub fn derive_add_tweak(&self, per_commitment_point: bitcoin::secp256k1::PublicKey) -> bitcoin::hashes::sha256::Hash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.derive_add_tweak(&per_commitment_point);
		ret
	}
}

/// A derived key built from a [`DelayedPaymentBasepoint`] and `per_commitment_point`.
///
/// The delayed payment key is used to pay the commitment state broadcaster their
/// non-HTLC-encumbered funds after a delay. This delay gives their counterparty a chance to
/// punish and claim all the channel funds if the state broadcasted was previously revoked.
///
/// [See the BOLT specs]
/// <https://github.com/lightning/bolts/blob/master/03-transactions.md#localpubkey-local_htlcpubkey-remote_htlcpubkey-local_delayedpubkey-and-remote_delayedpubkey-derivation>
/// for more information on key derivation details.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct DelayedPaymentKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::DelayedPaymentKey>,
}
impl core::fmt::Debug for DelayedPaymentKey {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DelayedPaymentKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl DelayedPaymentKey {
	/// Constructs a new DelayedPaymentKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::DelayedPaymentKey(
			a_arg,
		)) }
	}
	/// Serialize the DelayedPaymentKey object into a byte array which can be read by DelayedPaymentKey::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a DelayedPaymentKey from a byte array, created by DelayedPaymentKey::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::DelayedPaymentKey as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this DelayedPaymentKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	///Derive a public delayedpubkey using one node\'s `per_commitment_point` and its countersignatory\'s `basepoint`
	#[uniffi::constructor]
	pub fn from_basepoint(countersignatory_basepoint: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint>, per_commitment_point: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = <lightning::ln::channel_keys::DelayedPaymentKey>::from_basepoint(&bitcoin::secp256k1::global::SECP256K1, &*countersignatory_basepoint.inner.read().unwrap(), &per_commitment_point);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	///Build a delayedpubkey directly from an already-derived private key
	#[uniffi::constructor]
	pub fn from_secret_key(sk: bitcoin::secp256k1::SecretKey) -> Self {
		let mut ret = <lightning::ln::channel_keys::DelayedPaymentKey>::from_secret_key(&bitcoin::secp256k1::global::SECP256K1, &sk);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
}

/// Base key used in conjunction with a `per_commitment_point` to generate an [`HtlcKey`].
///
/// HTLC keys are used to ensure only the recipient of an HTLC can claim it on-chain with the HTLC
/// preimage and that only the sender of an HTLC can claim it on-chain after it has timed out.
/// Thus, both channel counterparties' HTLC keys will appears in each HTLC output's script.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct HtlcBasepoint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::HtlcBasepoint>,
}
impl core::fmt::Debug for HtlcBasepoint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HtlcBasepoint {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for HtlcBasepoint {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl HtlcBasepoint {
	/// Constructs a new HtlcBasepoint given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::HtlcBasepoint(
			a_arg,
		)) }
	}
	/// Constructs a HtlcBasepoint from a PublicKey
	#[uniffi::constructor]
	pub fn from_public_key(value: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::HtlcBasepoint::from(value)) }
	}
	/// Serialize the HtlcBasepoint object into a byte array which can be read by HtlcBasepoint::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HtlcBasepoint from a byte array, created by HtlcBasepoint::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::HtlcBasepoint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this HtlcBasepoint: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
	///Derives the \"tweak\" used in calculate [`HtlcKey::from_basepoint`].\n\n[`HtlcKey::from_basepoint`] calculates a private key as:\n`privkey = basepoint_secret + SHA256(per_commitment_point || basepoint)`\n\nThis calculates the hash part in the tweak derivation process, which is used to\nensure that each key is unique and cannot be guessed by an external party.
	pub fn derive_add_tweak(&self, per_commitment_point: bitcoin::secp256k1::PublicKey) -> bitcoin::hashes::sha256::Hash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.derive_add_tweak(&per_commitment_point);
		ret
	}
}

/// A derived key built from a [`HtlcBasepoint`] and `per_commitment_point`.
///
/// HTLC keys are used to ensure only the recipient of an HTLC can claim it on-chain with the HTLC
/// preimage and that only the sender of an HTLC can claim it on-chain after it has timed out.
/// Thus, both channel counterparties' HTLC keys will appears in each HTLC output's script.
///
/// [See the BOLT specs]
/// <https://github.com/lightning/bolts/blob/master/03-transactions.md#localpubkey-local_htlcpubkey-remote_htlcpubkey-local_delayedpubkey-and-remote_delayedpubkey-derivation>
/// for more information on key derivation details.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct HtlcKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::HtlcKey>,
}
impl core::fmt::Debug for HtlcKey {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HtlcKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl HtlcKey {
	/// Constructs a new HtlcKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::HtlcKey(
			a_arg,
		)) }
	}
	/// Serialize the HtlcKey object into a byte array which can be read by HtlcKey::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HtlcKey from a byte array, created by HtlcKey::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::HtlcKey as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this HtlcKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	///Derive a public htlcpubkey using one node\'s `per_commitment_point` and its countersignatory\'s `basepoint`
	#[uniffi::constructor]
	pub fn from_basepoint(countersignatory_basepoint: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>, per_commitment_point: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = <lightning::ln::channel_keys::HtlcKey>::from_basepoint(&bitcoin::secp256k1::global::SECP256K1, &*countersignatory_basepoint.inner.read().unwrap(), &per_commitment_point);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	///Build a htlcpubkey directly from an already-derived private key
	#[uniffi::constructor]
	pub fn from_secret_key(sk: bitcoin::secp256k1::SecretKey) -> Self {
		let mut ret = <lightning::ln::channel_keys::HtlcKey>::from_secret_key(&bitcoin::secp256k1::global::SECP256K1, &sk);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
}

/// Master key used in conjunction with per_commitment_point to generate [htlcpubkey](https://github.com/lightning/bolts/blob/master/03-transactions.md#key-derivation) for the latest state of a channel.
/// A watcher can be given a [RevocationBasepoint] to generate per commitment [RevocationKey] to create justice transactions.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RevocationBasepoint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::RevocationBasepoint>,
}
impl core::fmt::Debug for RevocationBasepoint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RevocationBasepoint {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RevocationBasepoint {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RevocationBasepoint {
	/// Constructs a new RevocationBasepoint given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::RevocationBasepoint(
			a_arg,
		)) }
	}
	/// Constructs a RevocationBasepoint from a PublicKey
	#[uniffi::constructor]
	pub fn from_public_key(value: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::RevocationBasepoint::from(value)) }
	}
	/// Serialize the RevocationBasepoint object into a byte array which can be read by RevocationBasepoint::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RevocationBasepoint from a byte array, created by RevocationBasepoint::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::RevocationBasepoint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this RevocationBasepoint: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
}

/// The revocation key is used to allow a channel party to revoke their state - giving their
/// counterparty the required material to claim all of their funds if they broadcast that state.
///
/// Each commitment transaction has a revocation key based on the basepoint and
/// per_commitment_point which is used in both commitment and HTLC transactions.
///
/// See [the BOLT spec for derivation details]
/// <https://github.com/lightning/bolts/blob/master/03-transactions.md#revocationpubkey-derivation>
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RevocationKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_keys::RevocationKey>,
}
impl core::fmt::Debug for RevocationKey {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RevocationKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RevocationKey {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RevocationKey {
	/// Constructs a new RevocationKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_keys::RevocationKey(
			a_arg,
		)) }
	}
	/// Serialize the RevocationKey object into a byte array which can be read by RevocationKey::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RevocationKey from a byte array, created by RevocationKey::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_keys::RevocationKey as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this RevocationKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Derives a per-commitment-transaction revocation public key from one party's per-commitment
	/// point and the other party's [`RevocationBasepoint`]. This is the public equivalent of
	/// [`chan_utils::derive_private_revocation_key`] - using only public keys to derive a public
	/// key instead of private keys.
	///
	/// Note that this is infallible iff we trust that at least one of the two input keys are randomly
	/// generated (ie our own).
	///
	/// [`chan_utils::derive_private_revocation_key`]: crate::ln::chan_utils::derive_private_revocation_key
	#[uniffi::constructor]
	pub fn from_basepoint(countersignatory_basepoint: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, per_commitment_point: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = <lightning::ln::channel_keys::RevocationKey>::from_basepoint(&bitcoin::secp256k1::global::SECP256K1, &*countersignatory_basepoint.inner.read().unwrap(), &per_commitment_point);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Get inner Public Key
	pub fn to_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_public_key();
		ret
	}
}
