// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities to decode payment onions and do contextless validation of incoming payments.
//!
//! Primarily features [`peel_payment_onion`], which allows the decoding of an onion statelessly
//! and can be used to predict whether we'd accept a payment.

/// Invalid inbound onion payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct InboundHTLCErr {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::onion_payment::InboundHTLCErr>,
}
// (Raised types must implement Display, which the native type does not)
impl core::fmt::Display for InboundHTLCErr {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Debug for InboundHTLCErr {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InboundHTLCErr {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for InboundHTLCErr {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl InboundHTLCErr {
	/// Constructs a new InboundHTLCErr given each field
	#[uniffi::constructor]
	pub fn new(reason_arg: crate::lightning::ln::onion_utils::LocalHTLCFailureReason, err_data_arg: Vec<u8>, msg_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::onion_payment::InboundHTLCErr {
			reason: reason_arg.into_native(),
			err_data: err_data_arg,
			msg: crate::intern_static_str(msg_arg),
		}) }
	}
	/// BOLT 4 error code.
	pub fn get_reason(&self) -> crate::lightning::ln::onion_utils::LocalHTLCFailureReason {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).reason;
		crate::lightning::ln::onion_utils::LocalHTLCFailureReason::from_native(inner_val)
	}
	/// BOLT 4 error code.
	pub fn set_reason(&self, val: crate::lightning::ln::onion_utils::LocalHTLCFailureReason) {
		self.inner.write().unwrap().reason = val.into_native();
	}
	/// Data attached to this error.
	pub fn get_err_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).err_data;
		inner_val.clone()
	}
	/// Data attached to this error.
	pub fn set_err_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().err_data = val;
	}
	/// Error message text.
	pub fn get_msg(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).msg;
		(*inner_val).to_owned()
	}
	/// Error message text.
	pub fn set_msg(&self, val: String) {
		self.inner.write().unwrap().msg = crate::intern_static_str(val);
	}
	/// Creates a copy of this InboundHTLCErr: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Peel one layer off an incoming onion, returning a [`PendingHTLCInfo`] that contains information
/// about the intended next-hop for the HTLC.
///
/// This does all the relevant context-free checks that LDK requires for payment relay or
/// acceptance. If the payment is to be received, and the amount matches the expected amount for
/// a given invoice, this indicates the [`msgs::UpdateAddHTLC`], once fully committed in the
/// channel, will generate an [`Event::PaymentClaimable`].
///
/// [`Event::PaymentClaimable`]: crate::events::Event::PaymentClaimable
#[uniffi::export]
pub fn peel_payment_onion(msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, cur_height: u32, allow_skimmed_fees: bool) -> Result<std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCInfo>, std::sync::Arc<crate::lightning::ln::onion_payment::InboundHTLCErr>> {
	let mut ret = lightning::ln::onion_payment::peel_payment_onion(&*msg.inner.read().unwrap(), crate::lightning::sign::NodeSignerAdapter { inner: node_signer }, crate::lightning::util::logger::LoggerAdapter { inner: logger }, &bitcoin::secp256k1::global::SECP256K1, cur_height, allow_skimmed_fees);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::channelmanager::PendingHTLCInfo { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(std::sync::Arc::new(crate::lightning::ln::onion_payment::InboundHTLCErr { inner: std::sync::RwLock::new(e) })),
	}
}
