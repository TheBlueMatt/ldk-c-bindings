// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Feature flag definitions for the Lightning protocol according to [BOLT #9].
//!
//! Lightning nodes advertise a supported set of operation through feature flags. Features are
//! applicable for a specific context. [`Features`] encapsulates behavior for specifying and
//! checking feature flags for a particular context. Each feature is defined internally by a trait
//! specifying the corresponding flags (i.e., even and odd bits).
//!
//! Whether a feature is considered \"known\" or \"unknown\" is relative to the implementation, whereas
//! the term \"supports\" is used in reference to a particular set of [`Features`]. That is, a node
//! supports a feature if it advertises the feature (as either required or optional) to its peers.
//! And the implementation can interpret a feature if the feature is known to it.
//!
//! The following features are currently required in the LDK:
//! - `VariableLengthOnion` - requires/supports variable-length routing onion payloads
//!   (see [BOLT-4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md) for more information).
//! - `StaticRemoteKey` - requires/supports static key for remote output
//!   (see [BOLT-3](https://github.com/lightning/bolts/blob/master/03-transactions.md) for more information).
//!
//! The following features are currently supported in the LDK:
//! - `DataLossProtect` - requires/supports that a node which has somehow fallen behind, e.g., has been restored from an old backup,
//!   can detect that it has fallen behind
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md) for more information).
//! - `InitialRoutingSync` - requires/supports that the sending node needs a complete routing information dump
//!   (see [BOLT-7](https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#initial-sync) for more information).
//! - `UpfrontShutdownScript` - commits to a shutdown scriptpubkey when opening a channel
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel-message) for more information).
//! - `GossipQueries` - requires/supports more sophisticated gossip control
//!   (see [BOLT-7](https://github.com/lightning/bolts/blob/master/07-routing-gossip.md) for more information).
//! - `PaymentSecret` - requires/supports that a node supports payment_secret field
//!   (see [BOLT-4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md) for more information).
//! - `BasicMPP` - requires/supports that a node can receive basic multi-part payments
//!   (see [BOLT-4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md#basic-multi-part-payments) for more information).
//! - `Wumbo` - requires/supports that a node create large channels. Called `option_support_large_channel` in the spec.
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel-message) for more information).
//! - `AnchorsZeroFeeHtlcTx` - requires/supports that commitment transactions include anchor outputs
//!   and HTLC transactions are pre-signed with zero fee (see
//!   [BOLT-3](https://github.com/lightning/bolts/blob/master/03-transactions.md) for more
//!   information).
//! - `RouteBlinding` - requires/supports that a node can relay payments over blinded paths
//!   (see [BOLT-4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md#route-blinding) for more information).
//! - `ShutdownAnySegwit` - requires/supports that future segwit versions are allowed in `shutdown`
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md) for more information).
//! - `DualFund` - requires/supports V2 channel establishment
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#channel-establishment-v2) for more information).
//! - `SimpleClose` - requires/supports simplified closing negotiation
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-negotiation-closing_complete-and-closing_sig) for more information).
//! - `OnionMessages` - requires/supports forwarding onion messages
//!   (see [BOLT-4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md#onion-messages) for more information).
//! - `ChannelType` - node supports the channel_type field in open/accept
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md) for more information).
//! - `SCIDPrivacy` - supply channel aliases for routing
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md) for more information).
//! - `PaymentMetadata` - include additional data in invoices which is passed to recipients in the
//!   onion.
//!   (see [BOLT-11](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md) for
//!   more).
//! - `ZeroConf` - supports accepting HTLCs and using channels prior to funding confirmation
//!   (see
//!   [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-channel_ready-message)
//!   for more info).
//! - `Keysend` - send funds to a node without an invoice
//!   (see the [`Keysend` feature assignment proposal](https://github.com/lightning/bolts/issues/605#issuecomment-606679798) for more information).
//! - `Trampoline` - supports receiving and forwarding Trampoline payments
//!   (see the [`Trampoline` feature proposal](https://github.com/lightning/bolts/pull/836) for more information).
//! - `DnsResolver` - supports resolving DNS names to TXT DNSSEC proofs for BIP 353 payments
//!   (see [bLIP 32](https://github.com/lightning/blips/blob/master/blip-0032.md) for more information).
//! - `ProvideStorage` - Indicates that we offer the capability to store data of our peers
//!   (see [BOLT PR #1110](https://github.com/lightning/bolts/pull/1110) for more info).
//! - `Quiescence` - protocol to quiesce a channel by indicating that \"SomeThing Fundamental is Underway\"
//!   (see [BOLT-2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#channel-quiescence) for more information).
//! - `ZeroFeeCommitments` - A channel type which always uses zero transaction fee on commitment transactions.
//!   (see [BOLT PR #1228](https://github.com/lightning/bolts/pull/1228) for more info).
//! - `Splice` - Allows replacing the currently-locked funding transaction with a new one
//!   (see [BOLT PR #1160](https://github.com/lightning/bolts/pull/1160) for more information).
//! - `HtlcHold` - requires/supports holding HTLCs and forwarding on receipt of an onion message
//!   (see [BOLT-2](https://github.com/lightning/bolts/pull/989/files) for more information).
//!
//! LDK knows about the following features, but does not support them:
//! - `AnchorsNonzeroFeeHtlcTx` - the initial version of anchor outputs, which was later found to be
//!   vulnerable (see this
//!   [mailing list post](https://lists.linuxfoundation.org/pipermail/lightning-dev/2020-September/002796.html)
//!   for more information).
//! - `AnchorZeroFeeCommitmentsStaging` - this is equivalent to `ZeroFeeCommitments` but was used
//!   prior to spec finalization. New channels cannot be established with this feature but existing
//!   channels of this type can be read and are silently converted to `ZeroFeeCommitments`.
//!
//! [BOLT #9]: https://github.com/lightning/bolts/blob/master/09-features.md

/// Features used within an `init` message.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct InitFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::InitFeatures>,
}
impl core::fmt::Debug for InitFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for InitFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InitFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for InitFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl InitFeatures {
	/// Serialize the InitFeatures object into a byte array which can be read by InitFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InitFeatures from a byte array, created by InitFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::InitFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this InitFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::InitFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::InitFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::InitFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::InitFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::InitFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Set this feature as optional.
	pub fn set_data_loss_protect_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_data_loss_protect_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_data_loss_protect_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_data_loss_protect_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_data_loss_protect(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_data_loss_protect();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_data_loss_protect(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_data_loss_protect();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_data_loss_protect(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_data_loss_protect();
		ret
	}
	/// Set this feature as optional.
	pub fn set_initial_routing_sync_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_initial_routing_sync_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_initial_routing_sync_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_initial_routing_sync_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_initial_routing_sync(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_initial_routing_sync();
		ret
	}
	/// Checks if this feature is supported.
	pub fn initial_routing_sync(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.initial_routing_sync();
		ret
	}
	/// Set this feature as optional.
	pub fn set_upfront_shutdown_script_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_upfront_shutdown_script_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_upfront_shutdown_script_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_upfront_shutdown_script_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_upfront_shutdown_script(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_upfront_shutdown_script();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_upfront_shutdown_script(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_upfront_shutdown_script();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_upfront_shutdown_script(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_upfront_shutdown_script();
		ret
	}
	/// Set this feature as optional.
	pub fn set_gossip_queries_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_gossip_queries_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_gossip_queries_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_gossip_queries_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_gossip_queries(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_gossip_queries();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_gossip_queries(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_gossip_queries();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_gossip_queries(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_gossip_queries();
		ret
	}
	/// Set this feature as optional.
	pub fn set_variable_length_onion_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_variable_length_onion_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_variable_length_onion(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_variable_length_onion();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_variable_length_onion();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_variable_length_onion();
		ret
	}
	/// Set this feature as optional.
	pub fn set_static_remote_key_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_static_remote_key_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_static_remote_key(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_static_remote_key();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_static_remote_key();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_static_remote_key();
		ret
	}
	/// Set this feature as optional.
	pub fn set_payment_secret_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_payment_secret_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_payment_secret(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_payment_secret();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_payment_secret();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_payment_secret();
		ret
	}
	/// Set this feature as optional.
	pub fn set_basic_mpp_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_basic_mpp_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_basic_mpp(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_basic_mpp();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_basic_mpp();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_basic_mpp();
		ret
	}
	/// Set this feature as optional.
	pub fn set_wumbo_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_wumbo_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_wumbo_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_wumbo_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_wumbo(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_wumbo();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_wumbo(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_wumbo();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_wumbo(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_wumbo();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_nonzero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_nonzero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_nonzero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_zero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_zero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_zero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_route_blinding_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_route_blinding_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_route_blinding_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_route_blinding_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_route_blinding(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_route_blinding();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_route_blinding(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_route_blinding();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_route_blinding(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_route_blinding();
		ret
	}
	/// Set this feature as optional.
	pub fn set_shutdown_any_segwit_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_shutdown_any_segwit_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_shutdown_any_segwit_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_shutdown_any_segwit_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_shutdown_anysegwit(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_shutdown_anysegwit();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_shutdown_anysegwit(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_shutdown_anysegwit();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_shutdown_anysegwit(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_shutdown_anysegwit();
		ret
	}
	/// Set this feature as optional.
	pub fn set_dual_fund_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dual_fund_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_dual_fund_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dual_fund_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_dual_fund(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_dual_fund();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_dual_fund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_dual_fund();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_dual_fund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_dual_fund();
		ret
	}
	/// Set this feature as optional.
	pub fn set_taproot_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_taproot_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_taproot(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_taproot();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_taproot();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_taproot();
		ret
	}
	/// Set this feature as optional.
	pub fn set_quiescence_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_quiescence_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_quiescence_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_quiescence_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_quiescence(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_quiescence();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_quiescence(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_quiescence();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_quiescence(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_quiescence();
		ret
	}
	/// Set this feature as optional.
	pub fn set_onion_messages_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_onion_messages_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_onion_messages_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_onion_messages_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_onion_messages(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_onion_messages();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_onion_messages(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_onion_messages();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_onion_messages(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_onion_messages();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchor_zero_fee_commitments_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchor_zero_fee_commitments_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchor_zero_fee_commitments(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchor_zero_fee_commitments();
		ret
	}
	/// Set this feature as optional.
	pub fn set_provide_storage_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_provide_storage_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_provide_storage_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_provide_storage_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_provide_storage(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_provide_storage();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_provide_storage(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_provide_storage();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_provide_storage(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_provide_storage();
		ret
	}
	/// Set this feature as optional.
	pub fn set_channel_type_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_channel_type_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_channel_type_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_channel_type_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_channel_type(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_channel_type();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_channel_type(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_channel_type();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_channel_type(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_channel_type();
		ret
	}
	/// Set this feature as optional.
	pub fn set_scid_privacy_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_scid_privacy_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_scid_privacy(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_scid_privacy();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_scid_privacy();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_scid_privacy();
		ret
	}
	/// Set this feature as optional.
	pub fn set_zero_conf_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_zero_conf_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_zero_conf(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_zero_conf();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_zero_conf();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_zero_conf();
		ret
	}
	/// Set this feature as optional.
	pub fn set_trampoline_routing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_trampoline_routing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_trampoline_routing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_trampoline_routing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_trampoline_routing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_trampoline_routing();
		ret
	}
	/// Set this feature as optional.
	pub fn set_simple_close_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_simple_close_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_simple_close_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_simple_close_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_simple_close(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_simple_close();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_simple_close(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_simple_close();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_simple_close(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_simple_close();
		ret
	}
	/// Set this feature as optional.
	pub fn set_splicing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_splicing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_splicing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_splicing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_splicing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_splicing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_splicing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_splicing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_splicing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_splicing();
		ret
	}
	/// Set this feature as optional.
	pub fn set_htlc_hold_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_htlc_hold_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_htlc_hold_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_htlc_hold_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_htlc_hold(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_htlc_hold();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_htlc_hold(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_htlc_hold();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_htlc_hold(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_htlc_hold();
		ret
	}
}

/// Features used within a `node_announcement` message.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct NodeFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::NodeFeatures>,
}
impl core::fmt::Debug for NodeFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for NodeFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for NodeFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl NodeFeatures {
	/// Serialize the NodeFeatures object into a byte array which can be read by NodeFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeFeatures from a byte array, created by NodeFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::NodeFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this NodeFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::NodeFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::NodeFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::NodeFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Set this feature as optional.
	pub fn set_data_loss_protect_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_data_loss_protect_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_data_loss_protect_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_data_loss_protect_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_data_loss_protect(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_data_loss_protect();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_data_loss_protect(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_data_loss_protect();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_data_loss_protect(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_data_loss_protect();
		ret
	}
	/// Set this feature as optional.
	pub fn set_upfront_shutdown_script_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_upfront_shutdown_script_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_upfront_shutdown_script_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_upfront_shutdown_script_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_upfront_shutdown_script(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_upfront_shutdown_script();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_upfront_shutdown_script(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_upfront_shutdown_script();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_upfront_shutdown_script(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_upfront_shutdown_script();
		ret
	}
	/// Set this feature as optional.
	pub fn set_gossip_queries_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_gossip_queries_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_gossip_queries_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_gossip_queries_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_gossip_queries(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_gossip_queries();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_gossip_queries(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_gossip_queries();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_gossip_queries(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_gossip_queries();
		ret
	}
	/// Set this feature as optional.
	pub fn set_variable_length_onion_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_variable_length_onion_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_variable_length_onion(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_variable_length_onion();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_variable_length_onion();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_variable_length_onion();
		ret
	}
	/// Set this feature as optional.
	pub fn set_static_remote_key_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_static_remote_key_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_static_remote_key(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_static_remote_key();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_static_remote_key();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_static_remote_key();
		ret
	}
	/// Set this feature as optional.
	pub fn set_payment_secret_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_payment_secret_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_payment_secret(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_payment_secret();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_payment_secret();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_payment_secret();
		ret
	}
	/// Set this feature as optional.
	pub fn set_basic_mpp_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_basic_mpp_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_basic_mpp(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_basic_mpp();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_basic_mpp();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_basic_mpp();
		ret
	}
	/// Set this feature as optional.
	pub fn set_wumbo_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_wumbo_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_wumbo_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_wumbo_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_wumbo(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_wumbo();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_wumbo(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_wumbo();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_wumbo(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_wumbo();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_nonzero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_nonzero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_nonzero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_zero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_zero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_zero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_route_blinding_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_route_blinding_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_route_blinding_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_route_blinding_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_route_blinding(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_route_blinding();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_route_blinding(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_route_blinding();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_route_blinding(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_route_blinding();
		ret
	}
	/// Set this feature as optional.
	pub fn set_shutdown_any_segwit_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_shutdown_any_segwit_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_shutdown_any_segwit_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_shutdown_any_segwit_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_shutdown_anysegwit(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_shutdown_anysegwit();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_shutdown_anysegwit(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_shutdown_anysegwit();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_shutdown_anysegwit(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_shutdown_anysegwit();
		ret
	}
	/// Set this feature as optional.
	pub fn set_dual_fund_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dual_fund_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_dual_fund_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dual_fund_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_dual_fund(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_dual_fund();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_dual_fund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_dual_fund();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_dual_fund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_dual_fund();
		ret
	}
	/// Set this feature as optional.
	pub fn set_taproot_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_taproot_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_taproot(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_taproot();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_taproot();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_taproot();
		ret
	}
	/// Set this feature as optional.
	pub fn set_quiescence_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_quiescence_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_quiescence_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_quiescence_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_quiescence(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_quiescence();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_quiescence(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_quiescence();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_quiescence(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_quiescence();
		ret
	}
	/// Set this feature as optional.
	pub fn set_onion_messages_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_onion_messages_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_onion_messages_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_onion_messages_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_onion_messages(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_onion_messages();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_onion_messages(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_onion_messages();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_onion_messages(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_onion_messages();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchor_zero_fee_commitments_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchor_zero_fee_commitments_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchor_zero_fee_commitments(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchor_zero_fee_commitments();
		ret
	}
	/// Set this feature as optional.
	pub fn set_provide_storage_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_provide_storage_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_provide_storage_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_provide_storage_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_provide_storage(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_provide_storage();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_provide_storage(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_provide_storage();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_provide_storage(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_provide_storage();
		ret
	}
	/// Set this feature as optional.
	pub fn set_channel_type_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_channel_type_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_channel_type_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_channel_type_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_channel_type(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_channel_type();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_channel_type(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_channel_type();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_channel_type(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_channel_type();
		ret
	}
	/// Set this feature as optional.
	pub fn set_scid_privacy_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_scid_privacy_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_scid_privacy(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_scid_privacy();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_scid_privacy();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_scid_privacy();
		ret
	}
	/// Set this feature as optional.
	pub fn set_zero_conf_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_zero_conf_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_zero_conf(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_zero_conf();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_zero_conf();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_zero_conf();
		ret
	}
	/// Set this feature as optional.
	pub fn set_keysend_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_keysend_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_keysend_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_keysend_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_keysend(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_keysend();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_keysend(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_keysend();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_keysend(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_keysend();
		ret
	}
	/// Set this feature as optional.
	pub fn set_trampoline_routing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_trampoline_routing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_trampoline_routing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_trampoline_routing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_trampoline_routing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_trampoline_routing();
		ret
	}
	/// Set this feature as optional.
	pub fn set_simple_close_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_simple_close_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_simple_close_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_simple_close_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_simple_close(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_simple_close();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_simple_close(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_simple_close();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_simple_close(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_simple_close();
		ret
	}
	/// Set this feature as optional.
	pub fn set_splicing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_splicing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_splicing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_splicing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_splicing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_splicing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_splicing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_splicing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_splicing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_splicing();
		ret
	}
	/// Set this feature as optional.
	pub fn set_htlc_hold_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_htlc_hold_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_htlc_hold_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_htlc_hold_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_htlc_hold(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_htlc_hold();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_htlc_hold(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_htlc_hold();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_htlc_hold(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_htlc_hold();
		ret
	}
	/// Set this feature as optional.
	pub fn set_dns_resolution_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dns_resolution_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_dns_resolution_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_dns_resolution_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_dns_resolution(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_dns_resolution();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_dns_resolution(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_dns_resolution();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_dns_resolution(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_dns_resolution();
		ret
	}
}

/// Features used within a `channel_announcement` message.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct ChannelFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::ChannelFeatures>,
}
impl core::fmt::Debug for ChannelFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for ChannelFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelFeatures {
	/// Serialize the ChannelFeatures object into a byte array which can be read by ChannelFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelFeatures from a byte array, created by ChannelFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::ChannelFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this ChannelFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::ChannelFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::ChannelFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::ChannelFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Features used within an invoice.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Bolt11InvoiceFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::Bolt11InvoiceFeatures>,
}
impl core::fmt::Debug for Bolt11InvoiceFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Bolt11InvoiceFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt11InvoiceFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Bolt11InvoiceFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Bolt11InvoiceFeatures {
	/// Serialize the Bolt11InvoiceFeatures object into a byte array which can be read by Bolt11InvoiceFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt11InvoiceFeatures from a byte array, created by Bolt11InvoiceFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::Bolt11InvoiceFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Bolt11InvoiceFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Getting a route for a keysend payment to a private node requires providing the payee's
	/// features (since they were not announced in a node announcement). However, keysend payments
	/// don't have an invoice to pull the payee's features from, so this method is provided for use
	/// when a [`Bolt11InvoiceFeatures`] is required in a route.
	///
	/// MPP keysend is not widely supported yet, so we parameterize support to allow the user to
	/// choose whether their router should find multi-part routes.
	#[uniffi::constructor]
	pub fn for_keysend(allow_mpp: bool) -> Self {
		let mut ret = <lightning_types::features::Bolt11InvoiceFeatures>::for_keysend(allow_mpp);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::Bolt11InvoiceFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::Bolt11InvoiceFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::Bolt11InvoiceFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Set this feature as optional.
	pub fn set_variable_length_onion_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_variable_length_onion_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_variable_length_onion_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_variable_length_onion(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_variable_length_onion();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_variable_length_onion();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_variable_length_onion(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_variable_length_onion();
		ret
	}
	/// Set this feature as optional.
	pub fn set_payment_secret_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_payment_secret_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_secret_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_payment_secret(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_payment_secret();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_payment_secret();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_payment_secret(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_payment_secret();
		ret
	}
	/// Set this feature as optional.
	pub fn set_basic_mpp_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_basic_mpp_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_basic_mpp(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_basic_mpp();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_basic_mpp();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_basic_mpp();
		ret
	}
	/// Set this feature as optional.
	pub fn set_payment_metadata_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_metadata_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_payment_metadata_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_payment_metadata_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_payment_metadata(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_payment_metadata();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_payment_metadata(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_payment_metadata();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_payment_metadata(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_payment_metadata();
		ret
	}
	/// Set this feature as optional.
	pub fn set_trampoline_routing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_trampoline_routing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_trampoline_routing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_trampoline_routing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_trampoline_routing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_trampoline_routing();
		ret
	}
}

/// Features used within an `offer`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct OfferFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::OfferFeatures>,
}
impl core::fmt::Debug for OfferFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for OfferFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OfferFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OfferFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OfferFeatures {
	/// Creates a copy of this OfferFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::OfferFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::OfferFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::OfferFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::OfferFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::OfferFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Features used within an `invoice_request`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct InvoiceRequestFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::InvoiceRequestFeatures>,
}
impl core::fmt::Debug for InvoiceRequestFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for InvoiceRequestFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InvoiceRequestFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for InvoiceRequestFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl InvoiceRequestFeatures {
	/// Creates a copy of this InvoiceRequestFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::InvoiceRequestFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::InvoiceRequestFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::InvoiceRequestFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Features used within an `invoice`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Bolt12InvoiceFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::Bolt12InvoiceFeatures>,
}
impl core::fmt::Debug for Bolt12InvoiceFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Bolt12InvoiceFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt12InvoiceFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Bolt12InvoiceFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Bolt12InvoiceFeatures {
	/// Serialize the Bolt12InvoiceFeatures object into a byte array which can be read by Bolt12InvoiceFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt12InvoiceFeatures from a byte array, created by Bolt12InvoiceFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::Bolt12InvoiceFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Bolt12InvoiceFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::Bolt12InvoiceFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::Bolt12InvoiceFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::Bolt12InvoiceFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Set this feature as optional.
	pub fn set_basic_mpp_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_basic_mpp_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_basic_mpp_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_basic_mpp(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_basic_mpp();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_basic_mpp();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_basic_mpp(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_basic_mpp();
		ret
	}
	/// Set this feature as optional.
	pub fn set_trampoline_routing_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_trampoline_routing_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_trampoline_routing_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_trampoline_routing(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_trampoline_routing();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_trampoline_routing();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_trampoline_routing(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_trampoline_routing();
		ret
	}
}

/// Features used within BOLT 4 encrypted_data_tlv and BOLT 12 blinded_payinfo
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct BlindedHopFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::BlindedHopFeatures>,
}
impl core::fmt::Debug for BlindedHopFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for BlindedHopFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for BlindedHopFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for BlindedHopFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl BlindedHopFeatures {
	/// Serialize the BlindedHopFeatures object into a byte array which can be read by BlindedHopFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedHopFeatures from a byte array, created by BlindedHopFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::BlindedHopFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this BlindedHopFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::BlindedHopFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::BlindedHopFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::BlindedHopFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Features used within the channel_type field in an OpenChannel message.
///
/// A channel is always of some known \"type\", describing the transaction formats used and the exact
/// semantics of our interaction with our peer.
///
/// Note that because a channel is a specific type which is proposed by the opener and accepted by
/// the counterparty, only required features are allowed here.
///
/// This is serialized differently from other feature types - it is not prefixed by a length, and
/// thus must only appear inside a TLV where its length is known in advance.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct ChannelTypeFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::ChannelTypeFeatures>,
}
impl core::fmt::Debug for ChannelTypeFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for ChannelTypeFeatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelTypeFeatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelTypeFeatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelTypeFeatures {
	/// Serialize the ChannelTypeFeatures object into a byte array which can be read by ChannelTypeFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelTypeFeatures from a byte array, created by ChannelTypeFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::features::ChannelTypeFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this ChannelTypeFeatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs a ChannelTypeFeatures with only static_remotekey set
	#[uniffi::constructor]
	pub fn only_static_remote_key() -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::only_static_remote_key();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Constructs a ChannelTypeFeatures with anchors support
	#[uniffi::constructor]
	pub fn anchors_zero_htlc_fee_and_dependencies() -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::anchors_zero_htlc_fee_and_dependencies();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Constructs a ChannelTypeFeatures with zero fee commitment anchors support.
	#[uniffi::constructor]
	pub fn anchors_zero_fee_commitments() -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::anchors_zero_fee_commitments();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a blank Features with no features set
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a Features given a set of flags, in little-endian. This is in reverse byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_le_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::from_le_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the feature set as a list of bytes, in little-endian. This is in reverse byte order
	/// from most on-the-wire encodings.
	pub fn le_flags(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.le_flags();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Create a [`Features`] given a set of flags, in big-endian. This is in byte order from
	/// most on-the-wire encodings.
	#[uniffi::constructor]
	pub fn from_be_bytes(flags: Vec<u8>) -> Self {
		let mut ret = <lightning_types::features::ChannelTypeFeatures>::from_be_bytes(flags);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns true if this `Features` has any optional flags set
	pub fn supports_any_optional_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_any_optional_bits();
		ret
	}
	/// Returns true if this `Features` object contains required features unknown by `other`.
	pub fn requires_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits_from(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the set of required features unknown by `other`, as their bit position.
	pub fn required_unknown_bits_from(&self, other: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> Vec<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.required_unknown_bits_from(&*other.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns true if this `Features` object contains unknown feature flags which are set as
	/// \"required\".
	pub fn requires_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_unknown_bits();
		ret
	}
	/// Returns true if this `Features` supports any bits which we do not know of
	pub fn supports_unknown_bits(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_unknown_bits();
		ret
	}
	/// Sets a required feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_required_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional feature bit. Errors if `bit` is outside the feature range as defined
	/// by [BOLT 9].
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [BOLT 9]: https://github.com/lightning/bolts/blob/master/09-features.md
	pub fn set_optional_feature_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_feature_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets a required custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Required bits are even. If an odd bit is given, then the corresponding even bit will
	/// be set instead (i.e., `bit - 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_required_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_required_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sets an optional custom feature bit. Errors if `bit` is outside the custom range as defined
	/// by [bLIP 2] or if it is a known `T` feature.
	///
	/// Note: Optional bits are odd. If an even bit is given, then the corresponding odd bit will be
	/// set instead (i.e., `bit + 1`).
	///
	/// [bLIP 2]: https://github.com/lightning/blips/blob/master/blip-0002.md#feature-bits
	pub fn set_optional_custom_bit(&self, bit: u64) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_optional_custom_bit(bit as usize);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Set this feature as optional.
	pub fn set_static_remote_key_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_static_remote_key_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_static_remote_key_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_static_remote_key(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_static_remote_key();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_static_remote_key();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_static_remote_key(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_static_remote_key();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_nonzero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_nonzero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_nonzero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_nonzero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_nonzero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_nonzero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchors_zero_fee_htlc_tx_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchors_zero_fee_htlc_tx_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchors_zero_fee_htlc_tx_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchors_zero_fee_htlc_tx(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchors_zero_fee_htlc_tx(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchors_zero_fee_htlc_tx();
		ret
	}
	/// Set this feature as optional.
	pub fn set_taproot_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_taproot_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_taproot_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_taproot(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_taproot();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_taproot();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_taproot(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_taproot();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchor_zero_fee_commitments_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchor_zero_fee_commitments_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchor_zero_fee_commitments(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchor_zero_fee_commitments();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchor_zero_fee_commitments(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchor_zero_fee_commitments();
		ret
	}
	/// Set this feature as optional.
	pub fn set_scid_privacy_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_scid_privacy_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_scid_privacy_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_scid_privacy(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_scid_privacy();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_scid_privacy();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_scid_privacy(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_scid_privacy();
		ret
	}
	/// Set this feature as optional.
	pub fn set_zero_conf_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_zero_conf_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_zero_conf_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_zero_conf(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_zero_conf();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_zero_conf();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_zero_conf(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_zero_conf();
		ret
	}
	/// Set this feature as optional.
	pub fn set_anchor_zero_fee_commitments_staging_optional(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_staging_optional();
		ret
	}
	/// Set this feature as required.
	pub fn set_anchor_zero_fee_commitments_staging_required(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_anchor_zero_fee_commitments_staging_required();
		ret
	}
	/// Unsets this feature.
	pub fn clear_anchor_zero_fee_commitments_staging(&self) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.clear_anchor_zero_fee_commitments_staging();
		ret
	}
	/// Checks if this feature is supported.
	pub fn supports_anchor_zero_fee_commitments_staging(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_anchor_zero_fee_commitments_staging();
		ret
	}
	/// Checks if this feature is required.
	pub fn requires_anchor_zero_fee_commitments_staging(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.requires_anchor_zero_fee_commitments_staging();
		ret
	}
}
