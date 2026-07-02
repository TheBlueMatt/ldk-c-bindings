// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities to generate inbound payment information in service of invoice creation.

/// A set of keys that were HKDF-expanded. Returned by [`NodeSigner::get_expanded_key`].
///
/// [`NodeSigner::get_expanded_key`]: crate::sign::NodeSigner::get_expanded_key
#[derive(uniffi::Object)]
pub struct ExpandedKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::inbound_payment::ExpandedKey>,
}
#[uniffi::export]
impl ExpandedKey {
	/// Create a  new [`ExpandedKey`] for generating an inbound payment hash and secret.
	///
	/// It is recommended to cache this value and not regenerate it for each new inbound payment.
	#[uniffi::constructor]
	pub fn new(key_material: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::inbound_payment::ExpandedKey>::new(key_material.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?);
		Ok(Self { inner: std::sync::RwLock::new(ret) })
	}
}

/// Equivalent to [`crate::ln::channelmanager::ChannelManager::create_inbound_payment_for_hash`],
/// but no `ChannelManager` is required. Useful for generating invoices for [phantom node payments]
/// without a `ChannelManager`.
///
/// See [`create`] for information on the `keys` and `current_time` parameters.
///
/// Note that if `min_final_cltv_expiry_delta` is set to some value, then the payment will not be receivable
/// on versions of LDK prior to 0.0.114.
///
/// [phantom node payments]: crate::sign::PhantomKeysManager
#[uniffi::export]
pub fn create_from_hash(keys: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, min_value_msat: Option<u64>, payment_hash: lightning_types::payment::PaymentHash, invoice_expiry_delta_secs: u32, current_time: u64, min_final_cltv_expiry_delta: Option<u16>) -> Result<lightning_types::payment::PaymentSecret, crate::LdkError> {
	let mut ret = lightning::ln::inbound_payment::create_from_hash(&*keys.inner.read().unwrap(), min_value_msat.map(|inner_arg| inner_arg), payment_hash, invoice_expiry_delta_secs, current_time, min_final_cltv_expiry_delta.map(|inner_arg| inner_arg));
	match ret {
		Ok(res) => Ok(res),
		Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
	}
}
