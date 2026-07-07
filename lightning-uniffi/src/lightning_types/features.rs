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
//!
//! [BOLT #9]: https://github.com/lightning/bolts/blob/master/09-features.md

/// Features used within an `init` message.
#[derive(uniffi::Object)]
pub struct InitFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::InitFeatures>,
}
#[uniffi::export]
impl InitFeatures {
	/// Serialize the InitFeatures object into a byte array which can be read by InitFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InitFeatures from a byte array, created by InitFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::InitFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(InitFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Features used within a `node_announcement` message.
#[derive(uniffi::Object)]
pub struct NodeFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::NodeFeatures>,
}
#[uniffi::export]
impl NodeFeatures {
	/// Serialize the NodeFeatures object into a byte array which can be read by NodeFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeFeatures from a byte array, created by NodeFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::NodeFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(NodeFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Features used within a `channel_announcement` message.
#[derive(uniffi::Object)]
pub struct ChannelFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::ChannelFeatures>,
}
#[uniffi::export]
impl ChannelFeatures {
	/// Serialize the ChannelFeatures object into a byte array which can be read by ChannelFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelFeatures from a byte array, created by ChannelFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::ChannelFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Features used within an invoice.
#[derive(uniffi::Object)]
pub struct Bolt11InvoiceFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::Bolt11InvoiceFeatures>,
}
#[uniffi::export]
impl Bolt11InvoiceFeatures {
	/// Serialize the Bolt11InvoiceFeatures object into a byte array which can be read by Bolt11InvoiceFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt11InvoiceFeatures from a byte array, created by Bolt11InvoiceFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::Bolt11InvoiceFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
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
}

/// Features used within an `offer`.
#[derive(uniffi::Object)]
pub struct OfferFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::OfferFeatures>,
}

/// Features used within an `invoice_request`.
#[derive(uniffi::Object)]
pub struct InvoiceRequestFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::InvoiceRequestFeatures>,
}

/// Features used within an `invoice`.
#[derive(uniffi::Object)]
pub struct Bolt12InvoiceFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::Bolt12InvoiceFeatures>,
}
#[uniffi::export]
impl Bolt12InvoiceFeatures {
	/// Serialize the Bolt12InvoiceFeatures object into a byte array which can be read by Bolt12InvoiceFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt12InvoiceFeatures from a byte array, created by Bolt12InvoiceFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::Bolt12InvoiceFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Features used within BOLT 4 encrypted_data_tlv and BOLT 12 blinded_payinfo
#[derive(uniffi::Object)]
pub struct BlindedHopFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::BlindedHopFeatures>,
}
#[uniffi::export]
impl BlindedHopFeatures {
	/// Serialize the BlindedHopFeatures object into a byte array which can be read by BlindedHopFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedHopFeatures from a byte array, created by BlindedHopFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::BlindedHopFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedHopFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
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
pub struct ChannelTypeFeatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::features::ChannelTypeFeatures>,
}
#[uniffi::export]
impl ChannelTypeFeatures {
	/// Serialize the ChannelTypeFeatures object into a byte array which can be read by ChannelTypeFeatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelTypeFeatures from a byte array, created by ChannelTypeFeatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning_types::features::ChannelTypeFeatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelTypeFeatures { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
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
}
