// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Information about the state of a channel.

/// Exposes the state of pending inbound HTLCs.
///
/// At a high level, an HTLC being forwarded from one Lightning node to another Lightning node goes
/// through the following states in the state machine:
/// - Announced for addition by the originating node through the update_add_htlc message.
/// - Added to the commitment transaction of the receiving node and originating node in turn
///   through the exchange of commitment_signed and revoke_and_ack messages.
/// - Announced for resolution (fulfillment or failure) by the receiving node through either one of
///   the update_fulfill_htlc, update_fail_htlc, and update_fail_malformed_htlc messages.
/// - Removed from the commitment transaction of the originating node and receiving node in turn
///   through the exchange of commitment_signed and revoke_and_ack messages.
///
/// This can be used to inspect what next message an HTLC is waiting for to advance its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InboundHTLCStateDetails {
	/// We have added this HTLC in our commitment transaction by receiving commitment_signed and
	/// returning revoke_and_ack. We are awaiting the appropriate revoke_and_ack's from the remote
	/// before this HTLC is included on the remote commitment transaction.
	AwaitingRemoteRevokeToAdd,
	/// This HTLC has been included in the commitment_signed and revoke_and_ack messages on both sides
	/// and is included in both commitment transactions.
	///
	/// This HTLC is now safe to either forward or be claimed as a payment by us. The HTLC will
	/// remain in this state until the forwarded upstream HTLC has been resolved and we resolve this
	/// HTLC correspondingly, or until we claim it as a payment. If it is part of a multipart
	/// payment, it will only be claimed together with other required parts.
	Committed,
	/// We have received the preimage for this HTLC and it is being removed by fulfilling it with
	/// update_fulfill_htlc. This HTLC is still on both commitment transactions, but we are awaiting
	/// the appropriate revoke_and_ack's from the remote before this HTLC is removed from the remote
	/// commitment transaction after update_fulfill_htlc.
	AwaitingRemoteRevokeToRemoveFulfill,
	/// The HTLC is being removed by failing it with update_fail_htlc or update_fail_malformed_htlc.
	/// This HTLC is still on both commitment transactions, but we are awaiting the appropriate
	/// revoke_and_ack's from the remote before this HTLC is removed from the remote commitment
	/// transaction.
	AwaitingRemoteRevokeToRemoveFail,
}
impl InboundHTLCStateDetails {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channel_state::InboundHTLCStateDetails) -> Self {
		match native {
			lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToAdd => InboundHTLCStateDetails::AwaitingRemoteRevokeToAdd,
			lightning::ln::channel_state::InboundHTLCStateDetails::Committed => InboundHTLCStateDetails::Committed,
			lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFulfill => InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFulfill,
			lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFail => InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFail,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InboundHTLCStateDetails are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::channel_state::InboundHTLCStateDetails {
		match self {
			InboundHTLCStateDetails::AwaitingRemoteRevokeToAdd => lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToAdd,
			InboundHTLCStateDetails::Committed => lightning::ln::channel_state::InboundHTLCStateDetails::Committed,
			InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFulfill => lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFulfill,
			InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFail => lightning::ln::channel_state::InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFail,
		}
	}
}

/// Serialize the InboundHTLCStateDetails into a byte array which can be read by inbound_htlc_state_details_read
#[uniffi::export]
pub fn inbound_htlc_state_details_write(obj: crate::lightning::ln::channel_state::InboundHTLCStateDetails) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a InboundHTLCStateDetails from a byte array, created by inbound_htlc_state_details_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn inbound_htlc_state_details_read(ser: Vec<u8>) -> Result<Option<crate::lightning::ln::channel_state::InboundHTLCStateDetails>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::channel_state::InboundHTLCStateDetails as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::ln::channel_state::InboundHTLCStateDetails::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Exposes details around pending inbound HTLCs.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct InboundHTLCDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::InboundHTLCDetails>,
}
impl core::fmt::Debug for InboundHTLCDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InboundHTLCDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl InboundHTLCDetails {
	/// Constructs a new InboundHTLCDetails given each field
	#[uniffi::constructor]
	pub fn new(htlc_id_arg: u64, amount_msat_arg: u64, cltv_expiry_arg: u32, payment_hash_arg: lightning_types::payment::PaymentHash, state_arg: Option<crate::lightning::ln::channel_state::InboundHTLCStateDetails>, is_dust_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::InboundHTLCDetails {
			htlc_id: htlc_id_arg,
			amount_msat: amount_msat_arg,
			cltv_expiry: cltv_expiry_arg,
			payment_hash: payment_hash_arg,
			state: state_arg.map(|inner_arg| inner_arg.into_native()),
			is_dust: is_dust_arg,
		}) }
	}
	/// Serialize the InboundHTLCDetails object into a byte array which can be read by InboundHTLCDetails::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InboundHTLCDetails from a byte array, created by InboundHTLCDetails::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::InboundHTLCDetails as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The HTLC ID.
	/// The IDs are incremented by 1 starting from 0 for each offered HTLC.
	/// They are unique per channel and inbound/outbound direction, unless an HTLC was only announced
	/// and not part of any commitment transaction.
	pub fn get_htlc_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		*inner_val
	}
	/// The HTLC ID.
	/// The IDs are incremented by 1 starting from 0 for each offered HTLC.
	/// They are unique per channel and inbound/outbound direction, unless an HTLC was only announced
	/// and not part of any commitment transaction.
	pub fn set_htlc_id(&self, val: u64) {
		self.inner.write().unwrap().htlc_id = val;
	}
	/// The amount in msat.
	pub fn get_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		*inner_val
	}
	/// The amount in msat.
	pub fn set_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().amount_msat = val;
	}
	/// The block height at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry;
		*inner_val
	}
	/// The block height at which this HTLC expires.
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The payment hash.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_hash;
		Clone::clone(inner_val)
	}
	/// The payment hash.
	pub fn set_payment_hash(&self, val: lightning_types::payment::PaymentHash) {
		self.inner.write().unwrap().payment_hash = val;
	}
	/// The state of the HTLC in the state machine.
	///
	/// Determines on which commitment transactions the HTLC is included and what message the HTLC is
	/// waiting for to advance to the next state.
	///
	/// See [`InboundHTLCStateDetails`] for information on the specific states.
	///
	/// LDK will always fill this field in, but when downgrading to prior versions of LDK, new
	/// states may result in `None` here.
	pub fn get_state(&self) -> Option<crate::lightning::ln::channel_state::InboundHTLCStateDetails> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).state;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::channel_state::InboundHTLCStateDetails::from_native(inner_val))
	}
	/// The state of the HTLC in the state machine.
	///
	/// Determines on which commitment transactions the HTLC is included and what message the HTLC is
	/// waiting for to advance to the next state.
	///
	/// See [`InboundHTLCStateDetails`] for information on the specific states.
	///
	/// LDK will always fill this field in, but when downgrading to prior versions of LDK, new
	/// states may result in `None` here.
	pub fn set_state(&self, val: Option<crate::lightning::ln::channel_state::InboundHTLCStateDetails>) {
		self.inner.write().unwrap().state = val.map(|inner_arg| inner_arg.into_native());
	}
	/// Whether the HTLC has an output below the local dust limit. If so, the output will be trimmed
	/// from the local commitment transaction and added to the commitment transaction fee.
	/// For non-anchor channels, this takes into account the cost of the second-stage HTLC
	/// transactions as well.
	///
	/// When the local commitment transaction is broadcasted as part of a unilateral closure,
	/// the value of this HTLC will therefore not be claimable but instead burned as a transaction
	/// fee.
	///
	/// Note that dust limits are specific to each party. An HTLC can be dust for the local
	/// commitment transaction but not for the counterparty's commitment transaction and vice versa.
	pub fn get_is_dust(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_dust;
		*inner_val
	}
	/// Whether the HTLC has an output below the local dust limit. If so, the output will be trimmed
	/// from the local commitment transaction and added to the commitment transaction fee.
	/// For non-anchor channels, this takes into account the cost of the second-stage HTLC
	/// transactions as well.
	///
	/// When the local commitment transaction is broadcasted as part of a unilateral closure,
	/// the value of this HTLC will therefore not be claimable but instead burned as a transaction
	/// fee.
	///
	/// Note that dust limits are specific to each party. An HTLC can be dust for the local
	/// commitment transaction but not for the counterparty's commitment transaction and vice versa.
	pub fn set_is_dust(&self, val: bool) {
		self.inner.write().unwrap().is_dust = val;
	}
	/// Creates a copy of this InboundHTLCDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Exposes the state of pending outbound HTLCs.
///
/// At a high level, an HTLC being forwarded from one Lightning node to another Lightning node goes
/// through the following states in the state machine:
/// - Announced for addition by the originating node through the update_add_htlc message.
/// - Added to the commitment transaction of the receiving node and originating node in turn
///   through the exchange of commitment_signed and revoke_and_ack messages.
/// - Announced for resolution (fulfillment or failure) by the receiving node through either one of
///   the update_fulfill_htlc, update_fail_htlc, and update_fail_malformed_htlc messages.
/// - Removed from the commitment transaction of the originating node and receiving node in turn
///   through the exchange of commitment_signed and revoke_and_ack messages.
///
/// This can be used to inspect what next message an HTLC is waiting for to advance its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OutboundHTLCStateDetails {
	/// We are awaiting the appropriate revoke_and_ack's from the remote before the HTLC is added
	/// on the remote's commitment transaction after update_add_htlc.
	AwaitingRemoteRevokeToAdd,
	/// The HTLC has been added to the remote's commitment transaction by sending commitment_signed
	/// and receiving revoke_and_ack in return.
	///
	/// The HTLC will remain in this state until the remote node resolves the HTLC, or until we
	/// unilaterally close the channel due to a timeout with an uncooperative remote node.
	Committed,
	/// The HTLC has been fulfilled successfully by the remote with a preimage in update_fulfill_htlc,
	/// and we removed the HTLC from our commitment transaction by receiving commitment_signed and
	/// returning revoke_and_ack. We are awaiting the appropriate revoke_and_ack's from the remote
	/// for the removal from its commitment transaction.
	AwaitingRemoteRevokeToRemoveSuccess,
	/// The HTLC has been failed by the remote with update_fail_htlc or update_fail_malformed_htlc,
	/// and we removed the HTLC from our commitment transaction by receiving commitment_signed and
	/// returning revoke_and_ack. We are awaiting the appropriate revoke_and_ack's from the remote
	/// for the removal from its commitment transaction.
	AwaitingRemoteRevokeToRemoveFailure,
}
impl OutboundHTLCStateDetails {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channel_state::OutboundHTLCStateDetails) -> Self {
		match native {
			lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd => OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd,
			lightning::ln::channel_state::OutboundHTLCStateDetails::Committed => OutboundHTLCStateDetails::Committed,
			lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess => OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess,
			lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure => OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of OutboundHTLCStateDetails are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::channel_state::OutboundHTLCStateDetails {
		match self {
			OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd => lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd,
			OutboundHTLCStateDetails::Committed => lightning::ln::channel_state::OutboundHTLCStateDetails::Committed,
			OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess => lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess,
			OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure => lightning::ln::channel_state::OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure,
		}
	}
}

/// Serialize the OutboundHTLCStateDetails into a byte array which can be read by outbound_htlc_state_details_read
#[uniffi::export]
pub fn outbound_htlc_state_details_write(obj: crate::lightning::ln::channel_state::OutboundHTLCStateDetails) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a OutboundHTLCStateDetails from a byte array, created by outbound_htlc_state_details_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn outbound_htlc_state_details_read(ser: Vec<u8>) -> Result<Option<crate::lightning::ln::channel_state::OutboundHTLCStateDetails>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::channel_state::OutboundHTLCStateDetails as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::ln::channel_state::OutboundHTLCStateDetails::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Exposes details around pending outbound HTLCs.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct OutboundHTLCDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::OutboundHTLCDetails>,
}
impl core::fmt::Debug for OutboundHTLCDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OutboundHTLCDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl OutboundHTLCDetails {
	/// Constructs a new OutboundHTLCDetails given each field
	#[uniffi::constructor]
	pub fn new(htlc_id_arg: Option<u64>, amount_msat_arg: u64, cltv_expiry_arg: u32, payment_hash_arg: lightning_types::payment::PaymentHash, state_arg: Option<crate::lightning::ln::channel_state::OutboundHTLCStateDetails>, skimmed_fee_msat_arg: Option<u64>, is_dust_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::OutboundHTLCDetails {
			htlc_id: htlc_id_arg.map(|inner_arg| inner_arg),
			amount_msat: amount_msat_arg,
			cltv_expiry: cltv_expiry_arg,
			payment_hash: payment_hash_arg,
			state: state_arg.map(|inner_arg| inner_arg.into_native()),
			skimmed_fee_msat: skimmed_fee_msat_arg.map(|inner_arg| inner_arg),
			is_dust: is_dust_arg,
		}) }
	}
	/// Serialize the OutboundHTLCDetails object into a byte array which can be read by OutboundHTLCDetails::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OutboundHTLCDetails from a byte array, created by OutboundHTLCDetails::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::OutboundHTLCDetails as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The HTLC ID.
	/// The IDs are incremented by 1 starting from 0 for each offered HTLC.
	/// They are unique per channel and inbound/outbound direction, unless an HTLC was only announced
	/// and not part of any commitment transaction.
	///
	/// Not present when we are awaiting a remote revocation and the HTLC is not added yet.
	pub fn get_htlc_id(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The HTLC ID.
	/// The IDs are incremented by 1 starting from 0 for each offered HTLC.
	/// They are unique per channel and inbound/outbound direction, unless an HTLC was only announced
	/// and not part of any commitment transaction.
	///
	/// Not present when we are awaiting a remote revocation and the HTLC is not added yet.
	pub fn set_htlc_id(&self, val: Option<u64>) {
		self.inner.write().unwrap().htlc_id = val.map(|inner_arg| inner_arg);
	}
	/// The amount in msat.
	pub fn get_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		*inner_val
	}
	/// The amount in msat.
	pub fn set_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().amount_msat = val;
	}
	/// The block height at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry;
		*inner_val
	}
	/// The block height at which this HTLC expires.
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The payment hash.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_hash;
		Clone::clone(inner_val)
	}
	/// The payment hash.
	pub fn set_payment_hash(&self, val: lightning_types::payment::PaymentHash) {
		self.inner.write().unwrap().payment_hash = val;
	}
	/// The state of the HTLC in the state machine.
	///
	/// Determines on which commitment transactions the HTLC is included and what message the HTLC is
	/// waiting for to advance to the next state.
	///
	/// See [`OutboundHTLCStateDetails`] for information on the specific states.
	///
	/// LDK will always fill this field in, but when downgrading to prior versions of LDK, new
	/// states may result in `None` here.
	pub fn get_state(&self) -> Option<crate::lightning::ln::channel_state::OutboundHTLCStateDetails> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).state;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::channel_state::OutboundHTLCStateDetails::from_native(inner_val))
	}
	/// The state of the HTLC in the state machine.
	///
	/// Determines on which commitment transactions the HTLC is included and what message the HTLC is
	/// waiting for to advance to the next state.
	///
	/// See [`OutboundHTLCStateDetails`] for information on the specific states.
	///
	/// LDK will always fill this field in, but when downgrading to prior versions of LDK, new
	/// states may result in `None` here.
	pub fn set_state(&self, val: Option<crate::lightning::ln::channel_state::OutboundHTLCStateDetails>) {
		self.inner.write().unwrap().state = val.map(|inner_arg| inner_arg.into_native());
	}
	/// The extra fee being skimmed off the top of this HTLC.
	pub fn get_skimmed_fee_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).skimmed_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The extra fee being skimmed off the top of this HTLC.
	pub fn set_skimmed_fee_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().skimmed_fee_msat = val.map(|inner_arg| inner_arg);
	}
	/// Whether the HTLC has an output below the local dust limit. If so, the output will be trimmed
	/// from the local commitment transaction and added to the commitment transaction fee.
	/// For non-anchor channels, this takes into account the cost of the second-stage HTLC
	/// transactions as well.
	///
	/// When the local commitment transaction is broadcasted as part of a unilateral closure,
	/// the value of this HTLC will therefore not be claimable but instead burned as a transaction
	/// fee.
	///
	/// Note that dust limits are specific to each party. An HTLC can be dust for the local
	/// commitment transaction but not for the counterparty's commitment transaction and vice versa.
	pub fn get_is_dust(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_dust;
		*inner_val
	}
	/// Whether the HTLC has an output below the local dust limit. If so, the output will be trimmed
	/// from the local commitment transaction and added to the commitment transaction fee.
	/// For non-anchor channels, this takes into account the cost of the second-stage HTLC
	/// transactions as well.
	///
	/// When the local commitment transaction is broadcasted as part of a unilateral closure,
	/// the value of this HTLC will therefore not be claimable but instead burned as a transaction
	/// fee.
	///
	/// Note that dust limits are specific to each party. An HTLC can be dust for the local
	/// commitment transaction but not for the counterparty's commitment transaction and vice versa.
	pub fn set_is_dust(&self, val: bool) {
		self.inner.write().unwrap().is_dust = val;
	}
	/// Creates a copy of this OutboundHTLCDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Information needed for constructing an invoice route hint for this channel.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct CounterpartyForwardingInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::CounterpartyForwardingInfo>,
}
impl core::fmt::Debug for CounterpartyForwardingInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CounterpartyForwardingInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl CounterpartyForwardingInfo {
	/// Constructs a new CounterpartyForwardingInfo given each field
	#[uniffi::constructor]
	pub fn new(fee_base_msat_arg: u32, fee_proportional_millionths_arg: u32, cltv_expiry_delta_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::CounterpartyForwardingInfo {
			fee_base_msat: fee_base_msat_arg,
			fee_proportional_millionths: fee_proportional_millionths_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
		}) }
	}
	/// Serialize the CounterpartyForwardingInfo object into a byte array which can be read by CounterpartyForwardingInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a CounterpartyForwardingInfo from a byte array, created by CounterpartyForwardingInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::CounterpartyForwardingInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Base routing fee in millisatoshis.
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_base_msat;
		*inner_val
	}
	/// Base routing fee in millisatoshis.
	pub fn set_fee_base_msat(&self, val: u32) {
		self.inner.write().unwrap().fee_base_msat = val;
	}
	/// Amount in millionths of a satoshi the channel will charge per transferred satoshi.
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_proportional_millionths;
		*inner_val
	}
	/// Amount in millionths of a satoshi the channel will charge per transferred satoshi.
	pub fn set_fee_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().fee_proportional_millionths = val;
	}
	/// The minimum difference in cltv_expiry between an ingoing HTLC and its outgoing counterpart,
	/// such that the outgoing HTLC is forwardable to this counterparty. See `msgs::ChannelUpdate`'s
	/// `cltv_expiry_delta` for more details.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The minimum difference in cltv_expiry between an ingoing HTLC and its outgoing counterpart,
	/// such that the outgoing HTLC is forwardable to this counterparty. See `msgs::ChannelUpdate`'s
	/// `cltv_expiry_delta` for more details.
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Creates a copy of this CounterpartyForwardingInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Channel parameters which apply to our counterparty. These are split out from [`ChannelDetails`]
/// to better separate parameters.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ChannelCounterparty {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::ChannelCounterparty>,
}
impl core::fmt::Debug for ChannelCounterparty {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelCounterparty {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelCounterparty {
	/// Constructs a new ChannelCounterparty given each field
	#[uniffi::constructor]
	pub fn new(node_id_arg: bitcoin::secp256k1::PublicKey, features_arg: std::sync::Arc<crate::lightning_types::features::InitFeatures>, unspendable_punishment_reserve_arg: u64, forwarding_info_arg: Option<std::sync::Arc<crate::lightning::ln::channel_state::CounterpartyForwardingInfo>>, outbound_htlc_minimum_msat_arg: Option<u64>, outbound_htlc_maximum_msat_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::ChannelCounterparty {
			node_id: node_id_arg,
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			unspendable_punishment_reserve: unspendable_punishment_reserve_arg,
			forwarding_info: forwarding_info_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			outbound_htlc_minimum_msat: outbound_htlc_minimum_msat_arg.map(|inner_arg| inner_arg),
			outbound_htlc_maximum_msat: outbound_htlc_maximum_msat_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the ChannelCounterparty object into a byte array which can be read by ChannelCounterparty::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelCounterparty from a byte array, created by ChannelCounterparty::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::ChannelCounterparty as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The node_id of our counterparty
	pub fn get_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id;
		Clone::clone(inner_val)
	}
	/// The node_id of our counterparty
	pub fn set_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().node_id = val;
	}
	/// The Features the channel counterparty provided upon last connection.
	/// Useful for routing as it is the most up-to-date copy of the counterparty's features and
	/// many routing-relevant features are present in the init context.
	///
	/// The returned value is a copy: changing it does not change this ChannelCounterparty. To change this
	/// ChannelCounterparty, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The Features the channel counterparty provided upon last connection.
	/// Useful for routing as it is the most up-to-date copy of the counterparty's features and
	/// many routing-relevant features are present in the init context.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelCounterparty.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::InitFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The value, in satoshis, that must always be held in the channel for our counterparty. This
	/// value ensures that if our counterparty broadcasts a revoked state, we can punish them by
	/// claiming at least this value on chain.
	///
	/// This value is not included in [`inbound_capacity_msat`] as it can never be spent.
	///
	/// [`inbound_capacity_msat`]: ChannelDetails::inbound_capacity_msat
	pub fn get_unspendable_punishment_reserve(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).unspendable_punishment_reserve;
		*inner_val
	}
	/// The value, in satoshis, that must always be held in the channel for our counterparty. This
	/// value ensures that if our counterparty broadcasts a revoked state, we can punish them by
	/// claiming at least this value on chain.
	///
	/// This value is not included in [`inbound_capacity_msat`] as it can never be spent.
	///
	/// [`inbound_capacity_msat`]: ChannelDetails::inbound_capacity_msat
	pub fn set_unspendable_punishment_reserve(&self, val: u64) {
		self.inner.write().unwrap().unspendable_punishment_reserve = val;
	}
	/// Information on the fees and requirements that the counterparty requires when forwarding
	/// payments to us through this channel.
	///
	/// The returned value is a copy: changing it does not change this ChannelCounterparty. To change this
	/// ChannelCounterparty, pass the changed value to `set_forwarding_info`.
	pub fn get_forwarding_info(&self) -> Option<std::sync::Arc<crate::lightning::ln::channel_state::CounterpartyForwardingInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).forwarding_info;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::CounterpartyForwardingInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Information on the fees and requirements that the counterparty requires when forwarding
	/// payments to us through this channel.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelCounterparty.
	pub fn set_forwarding_info(&self, val: Option<std::sync::Arc<crate::lightning::ln::channel_state::CounterpartyForwardingInfo>>) {
		self.inner.write().unwrap().forwarding_info = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The smallest value HTLC (in msat) the remote peer will accept, for this channel. This field
	/// is only `None` before we have received either the `OpenChannel` or `AcceptChannel` message
	/// from the remote peer, or for `ChannelCounterparty` objects serialized prior to LDK 0.0.107.
	pub fn get_outbound_htlc_minimum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_htlc_minimum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The smallest value HTLC (in msat) the remote peer will accept, for this channel. This field
	/// is only `None` before we have received either the `OpenChannel` or `AcceptChannel` message
	/// from the remote peer, or for `ChannelCounterparty` objects serialized prior to LDK 0.0.107.
	pub fn set_outbound_htlc_minimum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().outbound_htlc_minimum_msat = val.map(|inner_arg| inner_arg);
	}
	/// The largest value HTLC (in msat) the remote peer currently will accept, for this channel.
	pub fn get_outbound_htlc_maximum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_htlc_maximum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The largest value HTLC (in msat) the remote peer currently will accept, for this channel.
	pub fn set_outbound_htlc_maximum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().outbound_htlc_maximum_msat = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ChannelCounterparty: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Details of a channel, as returned by [`ChannelManager::list_channels`] and [`ChannelManager::list_usable_channels`]
///
/// Balances of a channel are available through [`ChainMonitor::get_claimable_balances`] and
/// [`ChannelMonitor::get_claimable_balances`], calculated with respect to the corresponding on-chain
/// transactions.
///
/// When a channel is spliced, most fields continue to refer to the original pre-splice channel
/// state until the splice transaction reaches sufficient confirmations to be locked (and we
/// exchange `splice_locked` messages with our peer). See individual fields for details, and
/// [`SpliceDetails`] for how a splice is negotiated and locked.
///
/// [`ChannelManager::list_channels`]: crate::ln::channelmanager::ChannelManager::list_channels
/// [`ChannelManager::list_usable_channels`]: crate::ln::channelmanager::ChannelManager::list_usable_channels
/// [`ChainMonitor::get_claimable_balances`]: crate::chain::chainmonitor::ChainMonitor::get_claimable_balances
/// [`ChannelMonitor::get_claimable_balances`]: crate::chain::channelmonitor::ChannelMonitor::get_claimable_balances
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ChannelDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::ChannelDetails>,
}
impl core::fmt::Debug for ChannelDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelDetails {
	/// Constructs a new ChannelDetails given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_arg: std::sync::Arc<crate::lightning::ln::channel_state::ChannelCounterparty>, funding_txo_arg: Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>, channel_type_arg: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>, short_channel_id_arg: Option<u64>, outbound_scid_alias_arg: Option<u64>, inbound_scid_alias_arg: Option<u64>, channel_value_satoshis_arg: u64, unspendable_punishment_reserve_arg: Option<u64>, user_channel_id_arg: u128, feerate_sat_per_1000_weight_arg: Option<u32>, outbound_capacity_msat_arg: u64, next_outbound_htlc_limit_msat_arg: u64, next_outbound_htlc_minimum_msat_arg: u64, next_splice_out_maximum_sat_arg: u64, inbound_capacity_msat_arg: u64, confirmations_required_arg: Option<u32>, confirmations_arg: Option<u32>, force_close_spend_delay_arg: Option<u16>, is_outbound_arg: bool, is_channel_ready_arg: bool, channel_shutdown_state_arg: Option<crate::lightning::ln::channel_state::ChannelShutdownState>, is_usable_arg: bool, is_announced_arg: bool, inbound_htlc_minimum_msat_arg: Option<u64>, inbound_htlc_maximum_msat_arg: Option<u64>, config_arg: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfig>>, pending_inbound_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::channel_state::InboundHTLCDetails>>, pending_outbound_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::channel_state::OutboundHTLCDetails>>, funding_redeem_script_arg: Option<bitcoin::script::ScriptBuf>, current_dust_exposure_msat_arg: Option<u64>, splice_details_arg: Option<std::sync::Arc<crate::lightning::ln::channel_state::SpliceDetails>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::ChannelDetails {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			counterparty: { let inner_lock = counterparty_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_txo: funding_txo_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			channel_type: channel_type_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			short_channel_id: short_channel_id_arg.map(|inner_arg| inner_arg),
			outbound_scid_alias: outbound_scid_alias_arg.map(|inner_arg| inner_arg),
			inbound_scid_alias: inbound_scid_alias_arg.map(|inner_arg| inner_arg),
			channel_value_satoshis: channel_value_satoshis_arg,
			unspendable_punishment_reserve: unspendable_punishment_reserve_arg.map(|inner_arg| inner_arg),
			user_channel_id: user_channel_id_arg,
			feerate_sat_per_1000_weight: feerate_sat_per_1000_weight_arg.map(|inner_arg| inner_arg),
			outbound_capacity_msat: outbound_capacity_msat_arg,
			next_outbound_htlc_limit_msat: next_outbound_htlc_limit_msat_arg,
			next_outbound_htlc_minimum_msat: next_outbound_htlc_minimum_msat_arg,
			next_splice_out_maximum_sat: next_splice_out_maximum_sat_arg,
			inbound_capacity_msat: inbound_capacity_msat_arg,
			confirmations_required: confirmations_required_arg.map(|inner_arg| inner_arg),
			confirmations: confirmations_arg.map(|inner_arg| inner_arg),
			force_close_spend_delay: force_close_spend_delay_arg.map(|inner_arg| inner_arg),
			is_outbound: is_outbound_arg,
			is_channel_ready: is_channel_ready_arg,
			channel_shutdown_state: channel_shutdown_state_arg.map(|inner_arg| inner_arg.into_native()),
			is_usable: is_usable_arg,
			is_announced: is_announced_arg,
			inbound_htlc_minimum_msat: inbound_htlc_minimum_msat_arg.map(|inner_arg| inner_arg),
			inbound_htlc_maximum_msat: inbound_htlc_maximum_msat_arg.map(|inner_arg| inner_arg),
			config: config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			pending_inbound_htlcs: pending_inbound_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			pending_outbound_htlcs: pending_outbound_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			funding_redeem_script: funding_redeem_script_arg.map(|inner_arg| inner_arg),
			current_dust_exposure_msat: current_dust_exposure_msat_arg.map(|inner_arg| inner_arg),
			splice_details: splice_details_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the ChannelDetails object into a byte array which can be read by ChannelDetails::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelDetails from a byte array, created by ChannelDetails::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::ChannelDetails as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel's ID (prior to initial channel setup this is a random 32 bytes, thereafter it is
	/// derived from channel funding or key material).
	///
	/// Note that this means this value is *not* persistent - it can change once during the
	/// lifetime of the channel.
	///
	/// Note that for channels established via V1 channel establishment, prior to initial
	/// channel setup this value is chosen by our counterparty for inbound channels, and is
	/// thus only guaranteed to be unique among the channels we have with that counterparty
	/// which are still open.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel's ID (prior to initial channel setup this is a random 32 bytes, thereafter it is
	/// derived from channel funding or key material).
	///
	/// Note that this means this value is *not* persistent - it can change once during the
	/// lifetime of the channel.
	///
	/// Note that for channels established via V1 channel establishment, prior to initial
	/// channel setup this value is chosen by our counterparty for inbound channels, and is
	/// thus only guaranteed to be unique among the channels we have with that counterparty
	/// which are still open.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Parameters which apply to our counterparty. See individual fields for more information.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_counterparty`.
	pub fn get_counterparty(&self) -> std::sync::Arc<crate::lightning::ln::channel_state::ChannelCounterparty> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty;
		std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelCounterparty { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Parameters which apply to our counterparty. See individual fields for more information.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_counterparty(&self, val: std::sync::Arc<crate::lightning::ln::channel_state::ChannelCounterparty>) {
		self.inner.write().unwrap().counterparty = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The Channel's funding transaction output, if we've negotiated the funding transaction with
	/// our counterparty already.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_funding_txo`.
	pub fn get_funding_txo(&self) -> Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_txo;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The Channel's funding transaction output, if we've negotiated the funding transaction with
	/// our counterparty already.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_funding_txo(&self, val: Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>) {
		self.inner.write().unwrap().funding_txo = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The features which this channel operates with. See individual features for more info.
	///
	/// `None` until negotiation completes and the channel type is finalized.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_channel_type`.
	pub fn get_channel_type(&self) -> Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_type;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The features which this channel operates with. See individual features for more info.
	///
	/// `None` until negotiation completes and the channel type is finalized.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_channel_type(&self, val: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>) {
		self.inner.write().unwrap().channel_type = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The position of the funding transaction in the chain. None if the funding transaction has
	/// not yet been confirmed and the channel fully opened.
	///
	/// Note that if [`inbound_scid_alias`] is set, it must be used for invoices and inbound
	/// payments instead of this. See [`get_inbound_payment_scid`].
	///
	/// For channels with [`confirmations_required`] set to `Some(0)`, [`outbound_scid_alias`] may
	/// be used in place of this in outbound routes. See [`get_outbound_payment_scid`].
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// [`inbound_scid_alias`]: Self::inbound_scid_alias
	/// [`outbound_scid_alias`]: Self::outbound_scid_alias
	/// [`get_inbound_payment_scid`]: Self::get_inbound_payment_scid
	/// [`get_outbound_payment_scid`]: Self::get_outbound_payment_scid
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn get_short_channel_id(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The position of the funding transaction in the chain. None if the funding transaction has
	/// not yet been confirmed and the channel fully opened.
	///
	/// Note that if [`inbound_scid_alias`] is set, it must be used for invoices and inbound
	/// payments instead of this. See [`get_inbound_payment_scid`].
	///
	/// For channels with [`confirmations_required`] set to `Some(0)`, [`outbound_scid_alias`] may
	/// be used in place of this in outbound routes. See [`get_outbound_payment_scid`].
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// [`inbound_scid_alias`]: Self::inbound_scid_alias
	/// [`outbound_scid_alias`]: Self::outbound_scid_alias
	/// [`get_inbound_payment_scid`]: Self::get_inbound_payment_scid
	/// [`get_outbound_payment_scid`]: Self::get_outbound_payment_scid
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_short_channel_id(&self, val: Option<u64>) {
		self.inner.write().unwrap().short_channel_id = val.map(|inner_arg| inner_arg);
	}
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by us and
	/// usable in place of [`short_channel_id`] to reference the channel in outbound routes when
	/// the channel has not yet been confirmed (as long as [`confirmations_required`] is
	/// `Some(0)`).
	///
	/// This will be `None` as long as the channel is not available for routing outbound payments.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// [`short_channel_id`]: Self::short_channel_id
	/// [`confirmations_required`]: Self::confirmations_required
	pub fn get_outbound_scid_alias(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_scid_alias;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by us and
	/// usable in place of [`short_channel_id`] to reference the channel in outbound routes when
	/// the channel has not yet been confirmed (as long as [`confirmations_required`] is
	/// `Some(0)`).
	///
	/// This will be `None` as long as the channel is not available for routing outbound payments.
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	///
	/// [`short_channel_id`]: Self::short_channel_id
	/// [`confirmations_required`]: Self::confirmations_required
	pub fn set_outbound_scid_alias(&self, val: Option<u64>) {
		self.inner.write().unwrap().outbound_scid_alias = val.map(|inner_arg| inner_arg);
	}
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by our
	/// counterparty and usable in place of [`short_channel_id`] in invoice route hints. Our
	/// counterparty will recognize the alias provided here in place of the [`short_channel_id`]
	/// when they see a payment to be routed to us.
	///
	/// Our counterparty may choose to rotate this value at any time, though will always recognize
	/// previous values for inbound payment forwarding.
	///
	/// [`short_channel_id`]: Self::short_channel_id
	pub fn get_inbound_scid_alias(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_scid_alias;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// An optional [`short_channel_id`] alias for this channel, randomly generated by our
	/// counterparty and usable in place of [`short_channel_id`] in invoice route hints. Our
	/// counterparty will recognize the alias provided here in place of the [`short_channel_id`]
	/// when they see a payment to be routed to us.
	///
	/// Our counterparty may choose to rotate this value at any time, though will always recognize
	/// previous values for inbound payment forwarding.
	///
	/// [`short_channel_id`]: Self::short_channel_id
	pub fn set_inbound_scid_alias(&self, val: Option<u64>) {
		self.inner.write().unwrap().inbound_scid_alias = val.map(|inner_arg| inner_arg);
	}
	/// The value, in satoshis, of this channel as appears in the funding output
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_value_satoshis;
		*inner_val
	}
	/// The value, in satoshis, of this channel as appears in the funding output
	///
	/// When a channel is spliced, this continues to refer to the original pre-splice channel
	/// state until the splice transaction reaches sufficient confirmations to be locked (and we
	/// exchange `splice_locked` messages with our peer).
	pub fn set_channel_value_satoshis(&self, val: u64) {
		self.inner.write().unwrap().channel_value_satoshis = val;
	}
	/// The value, in satoshis, that must always be held in the channel for us. This value ensures
	/// that if we broadcast a revoked state, our counterparty can punish us by claiming at least
	/// this value on chain.
	///
	/// This value is not included in [`outbound_capacity_msat`] as it can never be spent.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	///
	/// [`outbound_capacity_msat`]: ChannelDetails::outbound_capacity_msat
	pub fn get_unspendable_punishment_reserve(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).unspendable_punishment_reserve;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The value, in satoshis, that must always be held in the channel for us. This value ensures
	/// that if we broadcast a revoked state, our counterparty can punish us by claiming at least
	/// this value on chain.
	///
	/// This value is not included in [`outbound_capacity_msat`] as it can never be spent.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	///
	/// [`outbound_capacity_msat`]: ChannelDetails::outbound_capacity_msat
	pub fn set_unspendable_punishment_reserve(&self, val: Option<u64>) {
		self.inner.write().unwrap().unspendable_punishment_reserve = val.map(|inner_arg| inner_arg);
	}
	/// The `user_channel_id` value passed in to [`ChannelManager::create_channel`] for outbound
	/// channels, or to [`ChannelManager::accept_inbound_channel`] for inbound channels.
	///  This may be zero for objects serialized with LDK versions prior to 0.0.113.
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	pub fn get_user_channel_id(&self) -> u128 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).user_channel_id;
		*inner_val
	}
	/// The `user_channel_id` value passed in to [`ChannelManager::create_channel`] for outbound
	/// channels, or to [`ChannelManager::accept_inbound_channel`] for inbound channels.
	///  This may be zero for objects serialized with LDK versions prior to 0.0.113.
	///
	/// [`ChannelManager::create_channel`]: crate::ln::channelmanager::ChannelManager::create_channel
	/// [`ChannelManager::accept_inbound_channel`]: crate::ln::channelmanager::ChannelManager::accept_inbound_channel
	pub fn set_user_channel_id(&self, val: u128) {
		self.inner.write().unwrap().user_channel_id = val;
	}
	/// The currently negotiated fee rate denominated in satoshi per 1000 weight units,
	/// which is applied to commitment and HTLC transactions.
	///
	/// This value will be `None` for objects serialized with LDK versions prior to 0.0.115.
	pub fn get_feerate_sat_per_1000_weight(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).feerate_sat_per_1000_weight;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The currently negotiated fee rate denominated in satoshi per 1000 weight units,
	/// which is applied to commitment and HTLC transactions.
	///
	/// This value will be `None` for objects serialized with LDK versions prior to 0.0.115.
	pub fn set_feerate_sat_per_1000_weight(&self, val: Option<u32>) {
		self.inner.write().unwrap().feerate_sat_per_1000_weight = val.map(|inner_arg| inner_arg);
	}
	/// The available outbound capacity for sending HTLCs to the remote peer. This does not include
	/// any pending HTLCs which are not yet fully resolved (and, thus, whose balance is not
	/// available for inclusion in new outbound HTLCs). This further does not include any pending
	/// outgoing HTLCs which are awaiting some other resolution to be sent.
	///
	/// This value is not exact. Due to various in-flight changes, feerate changes, and our
	/// conflict-avoidance policy, exactly this amount is not likely to be spendable. However, we
	/// should be able to spend nearly this amount.
	pub fn get_outbound_capacity_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outbound_capacity_msat;
		*inner_val
	}
	/// The available outbound capacity for sending HTLCs to the remote peer. This does not include
	/// any pending HTLCs which are not yet fully resolved (and, thus, whose balance is not
	/// available for inclusion in new outbound HTLCs). This further does not include any pending
	/// outgoing HTLCs which are awaiting some other resolution to be sent.
	///
	/// This value is not exact. Due to various in-flight changes, feerate changes, and our
	/// conflict-avoidance policy, exactly this amount is not likely to be spendable. However, we
	/// should be able to spend nearly this amount.
	pub fn set_outbound_capacity_msat(&self, val: u64) {
		self.inner.write().unwrap().outbound_capacity_msat = val;
	}
	/// The available outbound capacity for sending a single HTLC to the remote peer. This is
	/// similar to [`ChannelDetails::outbound_capacity_msat`] but it may be further restricted by
	/// the current state and per-HTLC limit(s). This is intended for use when routing, allowing us
	/// to use a limit as close as possible to the HTLC limit we can currently send.
	///
	/// See also [`ChannelDetails::next_outbound_htlc_minimum_msat`] and
	/// [`ChannelDetails::outbound_capacity_msat`].
	pub fn get_next_outbound_htlc_limit_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_outbound_htlc_limit_msat;
		*inner_val
	}
	/// The available outbound capacity for sending a single HTLC to the remote peer. This is
	/// similar to [`ChannelDetails::outbound_capacity_msat`] but it may be further restricted by
	/// the current state and per-HTLC limit(s). This is intended for use when routing, allowing us
	/// to use a limit as close as possible to the HTLC limit we can currently send.
	///
	/// See also [`ChannelDetails::next_outbound_htlc_minimum_msat`] and
	/// [`ChannelDetails::outbound_capacity_msat`].
	pub fn set_next_outbound_htlc_limit_msat(&self, val: u64) {
		self.inner.write().unwrap().next_outbound_htlc_limit_msat = val;
	}
	/// The minimum value for sending a single HTLC to the remote peer. This is the equivalent of
	/// [`ChannelDetails::next_outbound_htlc_limit_msat`] but represents a lower-bound, rather than
	/// an upper-bound. This is intended for use when routing, allowing us to ensure we pick a
	/// route which is valid.
	pub fn get_next_outbound_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_outbound_htlc_minimum_msat;
		*inner_val
	}
	/// The minimum value for sending a single HTLC to the remote peer. This is the equivalent of
	/// [`ChannelDetails::next_outbound_htlc_limit_msat`] but represents a lower-bound, rather than
	/// an upper-bound. This is intended for use when routing, allowing us to ensure we pick a
	/// route which is valid.
	pub fn set_next_outbound_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().next_outbound_htlc_minimum_msat = val;
	}
	/// The maximum value of the next splice out from our channel balance.
	pub fn get_next_splice_out_maximum_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_splice_out_maximum_sat;
		*inner_val
	}
	/// The maximum value of the next splice out from our channel balance.
	pub fn set_next_splice_out_maximum_sat(&self, val: u64) {
		self.inner.write().unwrap().next_splice_out_maximum_sat = val;
	}
	/// The available inbound capacity for the remote peer to send HTLCs to us. This does not
	/// include any pending HTLCs which are not yet fully resolved (and, thus, whose balance is not
	/// available for inclusion in new inbound HTLCs).
	/// Note that there are some corner cases not fully handled here, so the actual available
	/// inbound capacity may be slightly higher than this.
	///
	/// This value is not exact. Due to various in-flight changes, feerate changes, and our
	/// counterparty's conflict-avoidance policy, exactly this amount is not likely to be spendable.
	/// However, our counterparty should be able to spend nearly this amount.
	pub fn get_inbound_capacity_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_capacity_msat;
		*inner_val
	}
	/// The available inbound capacity for the remote peer to send HTLCs to us. This does not
	/// include any pending HTLCs which are not yet fully resolved (and, thus, whose balance is not
	/// available for inclusion in new inbound HTLCs).
	/// Note that there are some corner cases not fully handled here, so the actual available
	/// inbound capacity may be slightly higher than this.
	///
	/// This value is not exact. Due to various in-flight changes, feerate changes, and our
	/// counterparty's conflict-avoidance policy, exactly this amount is not likely to be spendable.
	/// However, our counterparty should be able to spend nearly this amount.
	pub fn set_inbound_capacity_msat(&self, val: u64) {
		self.inner.write().unwrap().inbound_capacity_msat = val;
	}
	/// The number of required confirmations on the funding transaction before the funding will be
	/// considered \"locked\". This number is selected by the channel fundee (i.e. us if
	/// [`is_outbound`] is *not* set), and can be selected for inbound channels with
	/// [`ChannelHandshakeConfig::minimum_depth`] or limited for outbound channels with
	/// [`ChannelHandshakeLimits::max_minimum_depth`].
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	///
	/// [`is_outbound`]: ChannelDetails::is_outbound
	/// [`ChannelHandshakeConfig::minimum_depth`]: crate::util::config::ChannelHandshakeConfig::minimum_depth
	/// [`ChannelHandshakeLimits::max_minimum_depth`]: crate::util::config::ChannelHandshakeLimits::max_minimum_depth
	pub fn get_confirmations_required(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmations_required;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The number of required confirmations on the funding transaction before the funding will be
	/// considered \"locked\". This number is selected by the channel fundee (i.e. us if
	/// [`is_outbound`] is *not* set), and can be selected for inbound channels with
	/// [`ChannelHandshakeConfig::minimum_depth`] or limited for outbound channels with
	/// [`ChannelHandshakeLimits::max_minimum_depth`].
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	///
	/// [`is_outbound`]: ChannelDetails::is_outbound
	/// [`ChannelHandshakeConfig::minimum_depth`]: crate::util::config::ChannelHandshakeConfig::minimum_depth
	/// [`ChannelHandshakeLimits::max_minimum_depth`]: crate::util::config::ChannelHandshakeLimits::max_minimum_depth
	pub fn set_confirmations_required(&self, val: Option<u32>) {
		self.inner.write().unwrap().confirmations_required = val.map(|inner_arg| inner_arg);
	}
	/// The current number of confirmations on the funding transaction.
	///
	/// This value will be `None` for objects serialized with LDK versions prior to 0.0.113.
	pub fn get_confirmations(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmations;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The current number of confirmations on the funding transaction.
	///
	/// This value will be `None` for objects serialized with LDK versions prior to 0.0.113.
	pub fn set_confirmations(&self, val: Option<u32>) {
		self.inner.write().unwrap().confirmations = val.map(|inner_arg| inner_arg);
	}
	/// The number of blocks (after our commitment transaction confirms) that we will need to wait
	/// until we can claim our funds after we force-close the channel. During this time our
	/// counterparty is allowed to punish us if we broadcasted a stale state. If our counterparty
	/// force-closes the channel and broadcasts a commitment transaction we do not have to wait any
	/// time to claim our non-HTLC-encumbered funds.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	pub fn get_force_close_spend_delay(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).force_close_spend_delay;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The number of blocks (after our commitment transaction confirms) that we will need to wait
	/// until we can claim our funds after we force-close the channel. During this time our
	/// counterparty is allowed to punish us if we broadcasted a stale state. If our counterparty
	/// force-closes the channel and broadcasts a commitment transaction we do not have to wait any
	/// time to claim our non-HTLC-encumbered funds.
	///
	/// This value will be `None` for outbound channels until the counterparty accepts the channel.
	pub fn set_force_close_spend_delay(&self, val: Option<u16>) {
		self.inner.write().unwrap().force_close_spend_delay = val.map(|inner_arg| inner_arg);
	}
	/// True if the channel was initiated (and thus funded) by us.
	pub fn get_is_outbound(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_outbound;
		*inner_val
	}
	/// True if the channel was initiated (and thus funded) by us.
	pub fn set_is_outbound(&self, val: bool) {
		self.inner.write().unwrap().is_outbound = val;
	}
	/// True if the channel is confirmed, channel_ready messages have been exchanged, and the
	/// channel is not currently being shut down. `channel_ready` message exchange implies the
	/// required confirmation count has been reached (and we were connected to the peer at some
	/// point after the funding transaction received enough confirmations). The required
	/// confirmation count is provided in [`confirmations_required`].
	///
	/// [`confirmations_required`]: ChannelDetails::confirmations_required
	pub fn get_is_channel_ready(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_channel_ready;
		*inner_val
	}
	/// True if the channel is confirmed, channel_ready messages have been exchanged, and the
	/// channel is not currently being shut down. `channel_ready` message exchange implies the
	/// required confirmation count has been reached (and we were connected to the peer at some
	/// point after the funding transaction received enough confirmations). The required
	/// confirmation count is provided in [`confirmations_required`].
	///
	/// [`confirmations_required`]: ChannelDetails::confirmations_required
	pub fn set_is_channel_ready(&self, val: bool) {
		self.inner.write().unwrap().is_channel_ready = val;
	}
	/// The stage of the channel's shutdown.
	/// `None` for `ChannelDetails` serialized on LDK versions prior to 0.0.116.
	pub fn get_channel_shutdown_state(&self) -> Option<crate::lightning::ln::channel_state::ChannelShutdownState> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_shutdown_state;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::channel_state::ChannelShutdownState::from_native(inner_val))
	}
	/// The stage of the channel's shutdown.
	/// `None` for `ChannelDetails` serialized on LDK versions prior to 0.0.116.
	pub fn set_channel_shutdown_state(&self, val: Option<crate::lightning::ln::channel_state::ChannelShutdownState>) {
		self.inner.write().unwrap().channel_shutdown_state = val.map(|inner_arg| inner_arg.into_native());
	}
	/// True if the channel is (a) confirmed and channel_ready messages have been exchanged, (b)
	/// the peer is connected, and (c) the channel is not currently negotiating a shutdown.
	///
	/// This is a strict superset of `is_channel_ready`.
	pub fn get_is_usable(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_usable;
		*inner_val
	}
	/// True if the channel is (a) confirmed and channel_ready messages have been exchanged, (b)
	/// the peer is connected, and (c) the channel is not currently negotiating a shutdown.
	///
	/// This is a strict superset of `is_channel_ready`.
	pub fn set_is_usable(&self, val: bool) {
		self.inner.write().unwrap().is_usable = val;
	}
	/// True if this channel is (or will be) publicly-announced.
	pub fn get_is_announced(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).is_announced;
		*inner_val
	}
	/// True if this channel is (or will be) publicly-announced.
	pub fn set_is_announced(&self, val: bool) {
		self.inner.write().unwrap().is_announced = val;
	}
	/// The smallest value HTLC (in msat) we will accept, for this channel. This field
	/// is only `None` for `ChannelDetails` objects serialized prior to LDK 0.0.107
	pub fn get_inbound_htlc_minimum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_htlc_minimum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The smallest value HTLC (in msat) we will accept, for this channel. This field
	/// is only `None` for `ChannelDetails` objects serialized prior to LDK 0.0.107
	pub fn set_inbound_htlc_minimum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().inbound_htlc_minimum_msat = val.map(|inner_arg| inner_arg);
	}
	/// The largest value HTLC (in msat) we currently will accept, for this channel.
	pub fn get_inbound_htlc_maximum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inbound_htlc_maximum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The largest value HTLC (in msat) we currently will accept, for this channel.
	pub fn set_inbound_htlc_maximum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().inbound_htlc_maximum_msat = val.map(|inner_arg| inner_arg);
	}
	/// Set of configurable parameters that affect channel operation.
	///
	/// This field is only `None` for `ChannelDetails` objects serialized prior to LDK 0.0.109.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_config`.
	pub fn get_config(&self) -> Option<std::sync::Arc<crate::lightning::util::config::ChannelConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::util::config::ChannelConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Set of configurable parameters that affect channel operation.
	///
	/// This field is only `None` for `ChannelDetails` objects serialized prior to LDK 0.0.109.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_config(&self, val: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfig>>) {
		self.inner.write().unwrap().config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Pending inbound HTLCs.
	///
	/// This field is empty for objects serialized with LDK versions prior to 0.0.122.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_pending_inbound_htlcs`.
	pub fn get_pending_inbound_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::InboundHTLCDetails>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).pending_inbound_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::InboundHTLCDetails { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Pending inbound HTLCs.
	///
	/// This field is empty for objects serialized with LDK versions prior to 0.0.122.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_pending_inbound_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::channel_state::InboundHTLCDetails>>) {
		self.inner.write().unwrap().pending_inbound_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Pending outbound HTLCs.
	///
	/// This field is empty for objects serialized with LDK versions prior to 0.0.122.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_pending_outbound_htlcs`.
	pub fn get_pending_outbound_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::OutboundHTLCDetails>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).pending_outbound_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::OutboundHTLCDetails { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Pending outbound HTLCs.
	///
	/// This field is empty for objects serialized with LDK versions prior to 0.0.122.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_pending_outbound_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::channel_state::OutboundHTLCDetails>>) {
		self.inner.write().unwrap().pending_outbound_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The witness script that is used to lock the channel's funding output to commitment
	/// transactions.
	///
	/// When a channel is spliced, this continues to refer to the original funding output (which
	/// was spent by the splice transaction) until the splice transaction reached sufficient
	/// confirmations to be locked (and we exchange `splice_locked` messages with our peer).
	///
	/// This field will be `None` for objects serialized with LDK versions prior to 0.2.0.
	pub fn get_funding_redeem_script(&self) -> Option<bitcoin::script::ScriptBuf> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_redeem_script;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The witness script that is used to lock the channel's funding output to commitment
	/// transactions.
	///
	/// When a channel is spliced, this continues to refer to the original funding output (which
	/// was spent by the splice transaction) until the splice transaction reached sufficient
	/// confirmations to be locked (and we exchange `splice_locked` messages with our peer).
	///
	/// This field will be `None` for objects serialized with LDK versions prior to 0.2.0.
	pub fn set_funding_redeem_script(&self, val: Option<bitcoin::script::ScriptBuf>) {
		self.inner.write().unwrap().funding_redeem_script = val.map(|inner_arg| inner_arg);
	}
	/// The current total dust exposure on this channel, in millisatoshis.
	///
	/// This is the maximum of the dust exposure on the holder and counterparty commitment
	/// transactions, and includes both the value of all pending HTLCs that are below the dust
	/// threshold as well as the portion of commitment transaction fees that contribute to dust
	/// exposure.
	///
	/// The dust exposure is compared against
	/// [`ChannelConfig::max_dust_htlc_exposure`] to determine whether new HTLCs can be
	/// accepted or offered on this channel.
	///
	/// This field will be `None` for objects serialized with LDK versions prior to 0.3.
	///
	/// [`ChannelConfig::max_dust_htlc_exposure`]: crate::util::config::ChannelConfig::max_dust_htlc_exposure
	pub fn get_current_dust_exposure_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).current_dust_exposure_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The current total dust exposure on this channel, in millisatoshis.
	///
	/// This is the maximum of the dust exposure on the holder and counterparty commitment
	/// transactions, and includes both the value of all pending HTLCs that are below the dust
	/// threshold as well as the portion of commitment transaction fees that contribute to dust
	/// exposure.
	///
	/// The dust exposure is compared against
	/// [`ChannelConfig::max_dust_htlc_exposure`] to determine whether new HTLCs can be
	/// accepted or offered on this channel.
	///
	/// This field will be `None` for objects serialized with LDK versions prior to 0.3.
	///
	/// [`ChannelConfig::max_dust_htlc_exposure`]: crate::util::config::ChannelConfig::max_dust_htlc_exposure
	pub fn set_current_dust_exposure_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().current_dust_exposure_msat = val.map(|inner_arg| inner_arg);
	}
	/// Details of any pending splice attempts on this channel, or `None` if no splice is pending.
	///
	/// See [`SpliceDetails`] for what is included. This will be `None` for objects serialized with
	/// LDK versions prior to 0.3.
	///
	/// The returned value is a copy: changing it does not change this ChannelDetails. To change this
	/// ChannelDetails, pass the changed value to `set_splice_details`.
	pub fn get_splice_details(&self) -> Option<std::sync::Arc<crate::lightning::ln::channel_state::SpliceDetails>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).splice_details;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::SpliceDetails { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Details of any pending splice attempts on this channel, or `None` if no splice is pending.
	///
	/// See [`SpliceDetails`] for what is included. This will be `None` for objects serialized with
	/// LDK versions prior to 0.3.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDetails.
	pub fn set_splice_details(&self, val: Option<std::sync::Arc<crate::lightning::ln::channel_state::SpliceDetails>>) {
		self.inner.write().unwrap().splice_details = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ChannelDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Gets the current SCID which should be used to identify this channel for inbound payments.
	/// This should be used for providing invoice hints or in any other context where our
	/// counterparty will forward a payment to us.
	///
	/// This is either the [`ChannelDetails::inbound_scid_alias`], if set, or the
	/// [`ChannelDetails::short_channel_id`]. See those for more information.
	pub fn get_inbound_payment_scid(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_inbound_payment_scid();
		ret.map(|inner_ret| inner_ret)
	}
	/// Gets the current SCID which should be used to identify this channel for outbound payments.
	/// This should be used in [`Route`]s to describe the first hop or in other contexts where
	/// we're sending or forwarding a payment outbound over this channel.
	///
	/// This is either the [`ChannelDetails::short_channel_id`], if set, or the
	/// [`ChannelDetails::outbound_scid_alias`]. See those for more information.
	///
	/// [`Route`]: crate::routing::router::Route
	pub fn get_outbound_payment_scid(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_outbound_payment_scid();
		ret.map(|inner_ret| inner_ret)
	}
	/// Gets the funding output for this channel, if available.
	///
	/// When a channel is spliced, this continues to refer to the original funding output (which
	/// was spent by the splice transaction) until the splice transaction reaches sufficient
	/// confirmations to be locked (and we exchange `splice_locked` messages with our peer).
	pub fn get_funding_output(&self) -> Option<bitcoin::transaction::TxOut> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_funding_output();
		ret.map(|inner_ret| inner_ret)
	}
}

/// Details of pending splice attempts on a channel, as returned in
/// [`ChannelDetails::splice_details`].
///
/// Every splice or RBF round on the channel that has not yet locked is reported as a
/// [`SpliceCandidateDetails`] in [`candidates`], from the moment a contribution is committed
/// through negotiation, signing, and confirmation; see [`SpliceCandidateStatus`] for the stages.
///
/// A splice is initiated by calling [`ChannelManager::splice_channel`] to obtain a
/// [`FundingTemplate`], building a [`FundingContribution`] from it, and committing that
/// contribution with [`ChannelManager::funding_contributed`]. The contribution first appears as a
/// candidate awaiting quiescence; once the channel is quiescent it is negotiated with the
/// counterparty, and a completed negotiation produces a signed *candidate* splice transaction.
/// While a candidate has been negotiated but not yet locked, calling
/// [`ChannelManager::splice_channel`] again and contributing a higher-feerate replacement RBFs it,
/// adding another candidate; the candidates all double-spend the same input, so at most one
/// confirms. A node sends `splice_locked` for a candidate once it has sufficient confirmations
/// (immediately, on a zero-conf channel), and considers the splice locked once it has both sent its
/// own `splice_locked` and received the counterparty's, at which point that candidate is promoted
/// to the channel's funding. The two sides may lock at different times, both because each counts
/// confirmations from its own chain view and because they may require different numbers of
/// confirmations.
///
/// The counterparty may also initiate a splice or RBF. Such a round is reported here as well, so a
/// candidate may appear that we did not initiate; our [`contribution`] to it is `None` unless we
/// added funds of our own.
///
/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
/// [`ChannelManager::funding_contributed`]: crate::ln::channelmanager::ChannelManager::funding_contributed
/// [`FundingTemplate`]: crate::ln::funding::FundingTemplate
/// [`candidates`]: Self::candidates
/// [`contribution`]: SpliceCandidateDetails::contribution
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SpliceDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::SpliceDetails>,
}
impl core::fmt::Debug for SpliceDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SpliceDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SpliceDetails {
	/// Constructs a new SpliceDetails given each field
	#[uniffi::constructor]
	pub fn new(candidates_arg: Vec<std::sync::Arc<crate::lightning::ln::channel_state::SpliceCandidateDetails>>, confirmed_candidate_arg: Option<std::sync::Arc<crate::lightning::ln::channel_state::ConfirmedSpliceCandidate>>, received_splice_locked_txid_arg: Option<bitcoin::hash_types::Txid>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::SpliceDetails {
			candidates: candidates_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			confirmed_candidate: confirmed_candidate_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			received_splice_locked_txid: received_splice_locked_txid_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the SpliceDetails object into a byte array which can be read by SpliceDetails::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a SpliceDetails from a byte array, created by SpliceDetails::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::SpliceDetails as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The splice and RBF rounds on this channel that have not yet locked, in order: any negotiated
	/// candidates awaiting confirmation (oldest first), the round currently under negotiation (if
	/// any), and a contribution we have committed but not yet begun negotiating (last).
	///
	/// More than one entry indicates an in-flight negotiation and/or RBF replacements alongside
	/// negotiated candidates; the candidates all double-spend the same input, so at most one
	/// ultimately confirms.
	///
	/// Note that entries before [`SpliceCandidateStatus::AwaitingSignatures`] do not survive a
	/// restart, as they reflect in-memory negotiation state.
	///
	/// The returned value is a copy: changing it does not change this SpliceDetails. To change this
	/// SpliceDetails, pass the changed value to `set_candidates`.
	pub fn get_candidates(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::SpliceCandidateDetails>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).candidates;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::SpliceCandidateDetails { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The splice and RBF rounds on this channel that have not yet locked, in order: any negotiated
	/// candidates awaiting confirmation (oldest first), the round currently under negotiation (if
	/// any), and a contribution we have committed but not yet begun negotiating (last).
	///
	/// More than one entry indicates an in-flight negotiation and/or RBF replacements alongside
	/// negotiated candidates; the candidates all double-spend the same input, so at most one
	/// ultimately confirms.
	///
	/// Note that entries before [`SpliceCandidateStatus::AwaitingSignatures`] do not survive a
	/// restart, as they reflect in-memory negotiation state.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceDetails.
	pub fn set_candidates(&self, val: Vec<std::sync::Arc<crate::lightning::ln::channel_state::SpliceCandidateDetails>>) {
		self.inner.write().unwrap().candidates = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// The negotiated candidate that has confirmed on-chain (or, on a zero-conf channel, that we
	/// have locked at zero confirmations), if any, along with its confirmation progress.
	///
	/// At most one candidate can confirm, as the candidates all double-spend the same input, so
	/// this identifies the single confirming candidate rather than tracking confirmations on each.
	///
	/// The returned value is a copy: changing it does not change this SpliceDetails. To change this
	/// SpliceDetails, pass the changed value to `set_confirmed_candidate`.
	pub fn get_confirmed_candidate(&self) -> Option<std::sync::Arc<crate::lightning::ln::channel_state::ConfirmedSpliceCandidate>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmed_candidate;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::ConfirmedSpliceCandidate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The negotiated candidate that has confirmed on-chain (or, on a zero-conf channel, that we
	/// have locked at zero confirmations), if any, along with its confirmation progress.
	///
	/// At most one candidate can confirm, as the candidates all double-spend the same input, so
	/// this identifies the single confirming candidate rather than tracking confirmations on each.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceDetails.
	pub fn set_confirmed_candidate(&self, val: Option<std::sync::Arc<crate::lightning::ln::channel_state::ConfirmedSpliceCandidate>>) {
		self.inner.write().unwrap().confirmed_candidate = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The txid announced in the `splice_locked` received from the counterparty, i.e., the
	/// candidate that they consider to have sufficient confirmations.
	///
	/// Unlike the `splice_locked` we sent (see [`ConfirmedSpliceCandidate::splice_locked_sent`]),
	/// this need not match [`confirmed_candidate`]: during a reorg, our counterparty may observe a
	/// different candidate confirm.
	///
	/// [`confirmed_candidate`]: Self::confirmed_candidate
	pub fn get_received_splice_locked_txid(&self) -> Option<bitcoin::hash_types::Txid> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).received_splice_locked_txid;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The txid announced in the `splice_locked` received from the counterparty, i.e., the
	/// candidate that they consider to have sufficient confirmations.
	///
	/// Unlike the `splice_locked` we sent (see [`ConfirmedSpliceCandidate::splice_locked_sent`]),
	/// this need not match [`confirmed_candidate`]: during a reorg, our counterparty may observe a
	/// different candidate confirm.
	///
	/// [`confirmed_candidate`]: Self::confirmed_candidate
	pub fn set_received_splice_locked_txid(&self, val: Option<bitcoin::hash_types::Txid>) {
		self.inner.write().unwrap().received_splice_locked_txid = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this SpliceDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A single splice or RBF round on a channel, as reported in [`SpliceDetails::candidates`].
///
/// The stage this round has reached is given by [`status`]; the details it carries (initiator,
/// feerate, value, txid) become available as it progresses and are accessed through the
/// [`SpliceCandidateStatus`] variant rather than as separate optional fields.
///
/// [`status`]: Self::status
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SpliceCandidateDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::SpliceCandidateDetails>,
}
impl core::fmt::Debug for SpliceCandidateDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SpliceCandidateDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SpliceCandidateDetails {
	/// Constructs a new SpliceCandidateDetails given each field
	#[uniffi::constructor]
	pub fn new(contribution_arg: Option<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>>, status_arg: crate::lightning::ln::channel_state::SpliceCandidateStatus) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::SpliceCandidateDetails {
			contribution: contribution_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			status: status_arg.into_native(),
		}) }
	}
	/// Serialize the SpliceCandidateDetails object into a byte array which can be read by SpliceCandidateDetails::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a SpliceCandidateDetails from a byte array, created by SpliceCandidateDetails::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::SpliceCandidateDetails as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Our contribution to this round, or `None` if we did not contribute (a counterparty-only
	/// round).
	///
	/// Once a round includes our contribution, every later round does as well: RBF attempts carry
	/// the contribution forward (possibly adjusted to a new feerate) rather than dropping it,
	/// preserving the splice intention.
	///
	/// Note that [`FundingContribution::feerate`] is the feerate used when selecting the
	/// contribution's inputs, which is not necessarily the exact feerate of the negotiated
	/// transaction.
	///
	/// The returned value is a copy: changing it does not change this SpliceCandidateDetails. To change this
	/// SpliceCandidateDetails, pass the changed value to `set_contribution`.
	pub fn get_contribution(&self) -> Option<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).contribution;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Our contribution to this round, or `None` if we did not contribute (a counterparty-only
	/// round).
	///
	/// Once a round includes our contribution, every later round does as well: RBF attempts carry
	/// the contribution forward (possibly adjusted to a new feerate) rather than dropping it,
	/// preserving the splice intention.
	///
	/// Note that [`FundingContribution::feerate`] is the feerate used when selecting the
	/// contribution's inputs, which is not necessarily the exact feerate of the negotiated
	/// transaction.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceCandidateDetails.
	pub fn set_contribution(&self, val: Option<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>>) {
		self.inner.write().unwrap().contribution = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The stage this round has reached.
	pub fn get_status(&self) -> crate::lightning::ln::channel_state::SpliceCandidateStatus {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).status;
		crate::lightning::ln::channel_state::SpliceCandidateStatus::from_native(inner_val)
	}
	/// The stage this round has reached.
	pub fn set_status(&self, val: crate::lightning::ln::channel_state::SpliceCandidateStatus) {
		self.inner.write().unwrap().status = val.into_native();
	}
	/// Creates a copy of this SpliceCandidateDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The stage a splice or RBF round has reached, as reported in [`SpliceCandidateDetails::status`].
///
/// A round committed via [`ChannelManager::funding_contributed`] begins in one of the `WaitingOn*`
/// statuses, advances through the negotiation statuses once the channel is quiescent, and finally
/// reaches [`Negotiated`] once signed.
///
/// [`ChannelManager::funding_contributed`]: crate::ln::channelmanager::ChannelManager::funding_contributed
/// [`Negotiated`]: Self::Negotiated
#[derive(Clone, uniffi::Enum)]
pub enum SpliceCandidateStatus {
	/// We have committed a contribution and are awaiting quiescence before it begins negotiating —
	/// the first splice on the channel if there are no other candidates, or an RBF replacing an
	/// existing candidate otherwise. If the counterparty initiates a round first, the contribution
	/// may instead be included in that round.
	WaitingOnQuiescence,
	/// We have committed a contribution but cannot replace the pending candidate via RBF (our
	/// contribution's feerate is too low, the channel is zero-conf, or a candidate is already
	/// locking). Once the pending candidate locks, the contribution will begin a fresh splice if
	/// it does not reuse any inputs or outputs from pending funding; otherwise it will be discarded.
	/// When only the feerate prevents the RBF, it may instead be included sooner if the counterparty
	/// initiates an RBF.
	WaitingOnLock,
	/// We have proposed this round to the counterparty and are awaiting their acknowledgement.
	AwaitingAck {
		/// Whether we are the initiator of this round. When both sides want to splice, a tie-break at
		/// quiescence decides which is the initiator and which is the acceptor. The initiator pays the
		/// fees for the transaction's common fields and for the shared input and output (the previous
		/// and new channel funding).
		is_initiator: bool,
		/// The feerate of the splice transaction under negotiation, denominated in satoshi per 1000
		/// weight units.
		funding_feerate_sat_per_1000_weight: u32,
	},
	/// The splice transaction is being interactively constructed.
	ConstructingTransaction {
		/// Whether we are the initiator of this round. When both sides want to splice, a tie-break at
		/// quiescence decides which is the initiator and which is the acceptor. The initiator pays the
		/// fees for the transaction's common fields and for the shared input and output (the previous
		/// and new channel funding).
		is_initiator: bool,
		/// The feerate of the splice transaction under negotiation, denominated in satoshi per 1000
		/// weight units.
		funding_feerate_sat_per_1000_weight: u32,
		/// The value, in satoshis, of the channel once this round confirms and is promoted.
		new_channel_value_satoshis: u64,
	},
	/// The splice transaction has been negotiated and is awaiting signatures from both
	/// counterparties.
	AwaitingSignatures {
		/// Whether we are the initiator of this round. When both sides want to splice, a tie-break at
		/// quiescence decides which is the initiator and which is the acceptor. The initiator pays the
		/// fees for the transaction's common fields and for the shared input and output (the previous
		/// and new channel funding).
		is_initiator: bool,
		/// The feerate of the splice transaction under negotiation, denominated in satoshi per 1000
		/// weight units.
		funding_feerate_sat_per_1000_weight: u32,
		/// The value, in satoshis, of the channel once this round confirms and is promoted.
		new_channel_value_satoshis: u64,
		/// The txid of the splice transaction.
		txid: bitcoin::hash_types::Txid,
	},
	/// The splice transaction has been signed and is awaiting sufficient on-chain confirmations for
	/// both counterparties to exchange `splice_locked`.
	Negotiated {
		/// The txid of the splice transaction.
		txid: bitcoin::hash_types::Txid,
		/// The value, in satoshis, of the channel once this candidate confirms and is promoted.
		new_channel_value_satoshis: u64,
	},
}
impl SpliceCandidateStatus {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channel_state::SpliceCandidateStatus) -> Self {
		match native {
			lightning::ln::channel_state::SpliceCandidateStatus::WaitingOnQuiescence => SpliceCandidateStatus::WaitingOnQuiescence,
			lightning::ln::channel_state::SpliceCandidateStatus::WaitingOnLock => SpliceCandidateStatus::WaitingOnLock,
			lightning::ln::channel_state::SpliceCandidateStatus::AwaitingAck { is_initiator, funding_feerate_sat_per_1000_weight, .. } => SpliceCandidateStatus::AwaitingAck {
				is_initiator: *is_initiator,
				funding_feerate_sat_per_1000_weight: *funding_feerate_sat_per_1000_weight,
			},
			lightning::ln::channel_state::SpliceCandidateStatus::ConstructingTransaction { is_initiator, funding_feerate_sat_per_1000_weight, new_channel_value_satoshis, .. } => SpliceCandidateStatus::ConstructingTransaction {
				is_initiator: *is_initiator,
				funding_feerate_sat_per_1000_weight: *funding_feerate_sat_per_1000_weight,
				new_channel_value_satoshis: *new_channel_value_satoshis,
			},
			lightning::ln::channel_state::SpliceCandidateStatus::AwaitingSignatures { is_initiator, funding_feerate_sat_per_1000_weight, new_channel_value_satoshis, txid, .. } => SpliceCandidateStatus::AwaitingSignatures {
				is_initiator: *is_initiator,
				funding_feerate_sat_per_1000_weight: *funding_feerate_sat_per_1000_weight,
				new_channel_value_satoshis: *new_channel_value_satoshis,
				txid: Clone::clone(txid),
			},
			lightning::ln::channel_state::SpliceCandidateStatus::Negotiated { txid, new_channel_value_satoshis, .. } => SpliceCandidateStatus::Negotiated {
				txid: Clone::clone(txid),
				new_channel_value_satoshis: *new_channel_value_satoshis,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SpliceCandidateStatus are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::channel_state::SpliceCandidateStatus {
		match self {
			SpliceCandidateStatus::WaitingOnQuiescence => lightning::ln::channel_state::SpliceCandidateStatus::WaitingOnQuiescence,
			SpliceCandidateStatus::WaitingOnLock => lightning::ln::channel_state::SpliceCandidateStatus::WaitingOnLock,
			SpliceCandidateStatus::AwaitingAck { is_initiator, funding_feerate_sat_per_1000_weight, } => lightning::ln::channel_state::SpliceCandidateStatus::AwaitingAck {
				is_initiator: is_initiator,
				funding_feerate_sat_per_1000_weight: funding_feerate_sat_per_1000_weight,
			},
			SpliceCandidateStatus::ConstructingTransaction { is_initiator, funding_feerate_sat_per_1000_weight, new_channel_value_satoshis, } => lightning::ln::channel_state::SpliceCandidateStatus::ConstructingTransaction {
				is_initiator: is_initiator,
				funding_feerate_sat_per_1000_weight: funding_feerate_sat_per_1000_weight,
				new_channel_value_satoshis: new_channel_value_satoshis,
			},
			SpliceCandidateStatus::AwaitingSignatures { is_initiator, funding_feerate_sat_per_1000_weight, new_channel_value_satoshis, txid, } => lightning::ln::channel_state::SpliceCandidateStatus::AwaitingSignatures {
				is_initiator: is_initiator,
				funding_feerate_sat_per_1000_weight: funding_feerate_sat_per_1000_weight,
				new_channel_value_satoshis: new_channel_value_satoshis,
				txid: txid,
			},
			SpliceCandidateStatus::Negotiated { txid, new_channel_value_satoshis, } => lightning::ln::channel_state::SpliceCandidateStatus::Negotiated {
				txid: txid,
				new_channel_value_satoshis: new_channel_value_satoshis,
			},
		}
	}
}

/// Serialize the SpliceCandidateStatus into a byte array which can be read by splice_candidate_status_read
#[uniffi::export]
pub fn splice_candidate_status_write(obj: crate::lightning::ln::channel_state::SpliceCandidateStatus) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a SpliceCandidateStatus from a byte array, created by splice_candidate_status_write
#[uniffi::export]
pub fn splice_candidate_status_read(ser: Vec<u8>) -> Result<crate::lightning::ln::channel_state::SpliceCandidateStatus, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::channel_state::SpliceCandidateStatus as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::ln::channel_state::SpliceCandidateStatus::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// The confirmation progress of the negotiated splice candidate that has confirmed on-chain, as
/// exposed in [`SpliceDetails::confirmed_candidate`].
///
/// At most one candidate can confirm, as the candidates all double-spend the same input, so this
/// identifies the single confirming candidate by its txid.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ConfirmedSpliceCandidate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channel_state::ConfirmedSpliceCandidate>,
}
impl core::fmt::Debug for ConfirmedSpliceCandidate {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ConfirmedSpliceCandidate {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ConfirmedSpliceCandidate {
	/// Constructs a new ConfirmedSpliceCandidate given each field
	#[uniffi::constructor]
	pub fn new(txid_arg: bitcoin::hash_types::Txid, confirmations_arg: u32, confirmations_required_arg: u32, splice_locked_sent_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channel_state::ConfirmedSpliceCandidate {
			txid: txid_arg,
			confirmations: confirmations_arg,
			confirmations_required: confirmations_required_arg,
			splice_locked_sent: splice_locked_sent_arg,
		}) }
	}
	/// Serialize the ConfirmedSpliceCandidate object into a byte array which can be read by ConfirmedSpliceCandidate::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ConfirmedSpliceCandidate from a byte array, created by ConfirmedSpliceCandidate::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::channel_state::ConfirmedSpliceCandidate as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The txid of the candidate that has confirmed on-chain. This matches the txid of the
	/// [`SpliceCandidateStatus::Negotiated`] entry in [`SpliceDetails::candidates`] that confirmed.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).txid;
		Clone::clone(inner_val)
	}
	/// The txid of the candidate that has confirmed on-chain. This matches the txid of the
	/// [`SpliceCandidateStatus::Negotiated`] entry in [`SpliceDetails::candidates`] that confirmed.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// The current number of confirmations of the candidate's transaction.
	pub fn get_confirmations(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmations;
		*inner_val
	}
	/// The current number of confirmations of the candidate's transaction.
	pub fn set_confirmations(&self, val: u32) {
		self.inner.write().unwrap().confirmations = val;
	}
	/// The number of confirmations required before `splice_locked` can be sent for the candidate.
	pub fn get_confirmations_required(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmations_required;
		*inner_val
	}
	/// The number of confirmations required before `splice_locked` can be sent for the candidate.
	pub fn set_confirmations_required(&self, val: u32) {
		self.inner.write().unwrap().confirmations_required = val;
	}
	/// Whether we have sent `splice_locked` for this candidate, i.e., we consider it to have
	/// sufficient confirmations. The `splice_locked` we sent always refers to this confirmed
	/// candidate, so it is tracked here rather than as a separate txid.
	pub fn get_splice_locked_sent(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).splice_locked_sent;
		*inner_val
	}
	/// Whether we have sent `splice_locked` for this candidate, i.e., we consider it to have
	/// sufficient confirmations. The `splice_locked` we sent always refers to this confirmed
	/// candidate, so it is tracked here rather than as a separate txid.
	pub fn set_splice_locked_sent(&self, val: bool) {
		self.inner.write().unwrap().splice_locked_sent = val;
	}
	/// Creates a copy of this ConfirmedSpliceCandidate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Further information on the details of the channel shutdown.
/// Upon channels being forced closed (i.e. commitment transaction confirmation detected
/// by `ChainMonitor`), ChannelShutdownState will be set to `ShutdownComplete` or
/// the channel will be removed shortly.
/// Also note, that in normal operation, peers could disconnect at any of these states
/// and require peer re-connection before making progress onto other states
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ChannelShutdownState {
	/// Channel has not sent or received a shutdown message.
	NotShuttingDown,
	/// Local node has sent a shutdown message for this channel.
	ShutdownInitiated,
	/// Shutdown message exchanges have concluded and the channels are in the midst of
	/// resolving all existing open HTLCs, or waiting for any pending splice to complete,
	/// before closing can continue.
	ResolvingHTLCs,
	/// All HTLCs have been resolved, nodes are currently negotiating channel close onchain fee rates.
	NegotiatingClosingFee,
	/// We've successfully negotiated a closing_signed dance. At this point `ChannelManager` is about
	/// to drop the channel.
	ShutdownComplete,
}
impl ChannelShutdownState {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channel_state::ChannelShutdownState) -> Self {
		match native {
			lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown => ChannelShutdownState::NotShuttingDown,
			lightning::ln::channel_state::ChannelShutdownState::ShutdownInitiated => ChannelShutdownState::ShutdownInitiated,
			lightning::ln::channel_state::ChannelShutdownState::ResolvingHTLCs => ChannelShutdownState::ResolvingHTLCs,
			lightning::ln::channel_state::ChannelShutdownState::NegotiatingClosingFee => ChannelShutdownState::NegotiatingClosingFee,
			lightning::ln::channel_state::ChannelShutdownState::ShutdownComplete => ChannelShutdownState::ShutdownComplete,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ChannelShutdownState are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::channel_state::ChannelShutdownState {
		match self {
			ChannelShutdownState::NotShuttingDown => lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown,
			ChannelShutdownState::ShutdownInitiated => lightning::ln::channel_state::ChannelShutdownState::ShutdownInitiated,
			ChannelShutdownState::ResolvingHTLCs => lightning::ln::channel_state::ChannelShutdownState::ResolvingHTLCs,
			ChannelShutdownState::NegotiatingClosingFee => lightning::ln::channel_state::ChannelShutdownState::NegotiatingClosingFee,
			ChannelShutdownState::ShutdownComplete => lightning::ln::channel_state::ChannelShutdownState::ShutdownComplete,
		}
	}
}

/// Serialize the ChannelShutdownState into a byte array which can be read by channel_shutdown_state_read
#[uniffi::export]
pub fn channel_shutdown_state_write(obj: crate::lightning::ln::channel_state::ChannelShutdownState) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a ChannelShutdownState from a byte array, created by channel_shutdown_state_write
#[uniffi::export]
pub fn channel_shutdown_state_read(ser: Vec<u8>) -> Result<crate::lightning::ln::channel_state::ChannelShutdownState, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::channel_state::ChannelShutdownState as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::ln::channel_state::ChannelShutdownState::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}
