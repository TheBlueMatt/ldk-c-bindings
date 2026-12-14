// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message, request, and other primitive types used to implement bLIP-52 / LSPS2.

/// A request made to an LSP to learn their current channel fees and parameters.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2GetInfoRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2GetInfoRequest>,
}
impl core::fmt::Debug for LSPS2GetInfoRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2GetInfoRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2GetInfoRequest {
	/// Constructs a new LSPS2GetInfoRequest given each field
	#[uniffi::constructor]
	pub fn new(token_arg: Option<String>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2GetInfoRequest {
			token: token_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// An optional token to provide to the LSP.
	pub fn get_token(&self) -> Option<String> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).token;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// An optional token to provide to the LSP.
	pub fn set_token(&self, val: Option<String>) {
		self.inner.write().unwrap().token = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPS2GetInfoRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Fees and parameters for a JIT Channel without the promise.
///
/// The promise will be calculated automatically for the LSP and this type converted
/// into an [`LSPS2OpeningFeeParams`] for transit over the wire.
#[derive(uniffi::Object)]
pub struct LSPS2RawOpeningFeeParams {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2RawOpeningFeeParams>,
}
#[uniffi::export]
impl LSPS2RawOpeningFeeParams {
	/// Constructs a new LSPS2RawOpeningFeeParams given each field
	#[uniffi::constructor]
	pub fn new(min_fee_msat_arg: u64, proportional_arg: u32, valid_until_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, min_lifetime_arg: u32, max_client_to_self_delay_arg: u32, min_payment_size_msat_arg: u64, max_payment_size_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2RawOpeningFeeParams {
			min_fee_msat: min_fee_msat_arg,
			proportional: proportional_arg,
			valid_until: { let inner_lock = valid_until_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			min_lifetime: min_lifetime_arg,
			max_client_to_self_delay: max_client_to_self_delay_arg,
			min_payment_size_msat: min_payment_size_msat_arg,
			max_payment_size_msat: max_payment_size_msat_arg,
		}) }
	}
	/// The minimum fee required for the channel open.
	pub fn get_min_fee_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_fee_msat;
		*inner_val
	}
	/// The minimum fee required for the channel open.
	pub fn set_min_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().min_fee_msat = val;
	}
	/// A fee proportional to the size of the initial payment.
	pub fn get_proportional(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).proportional;
		*inner_val
	}
	/// A fee proportional to the size of the initial payment.
	pub fn set_proportional(&self, val: u32) {
		self.inner.write().unwrap().proportional = val;
	}
	/// An [`ISO8601`](https://www.iso.org/iso-8601-date-and-time-format.html) formatted date for which these params are valid.
	///
	/// The returned value is a copy: changing it does not change this LSPS2RawOpeningFeeParams. To change this
	/// LSPS2RawOpeningFeeParams, pass the changed value to `set_valid_until`.
	pub fn get_valid_until(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).valid_until;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// An [`ISO8601`](https://www.iso.org/iso-8601-date-and-time-format.html) formatted date for which these params are valid.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS2RawOpeningFeeParams.
	pub fn set_valid_until(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().valid_until = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The number of blocks after confirmation that the LSP promises it will keep the channel alive without closing.
	pub fn get_min_lifetime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_lifetime;
		*inner_val
	}
	/// The number of blocks after confirmation that the LSP promises it will keep the channel alive without closing.
	pub fn set_min_lifetime(&self, val: u32) {
		self.inner.write().unwrap().min_lifetime = val;
	}
	/// The maximum number of blocks that the client is allowed to set its `to_self_delay` parameter.
	pub fn get_max_client_to_self_delay(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_client_to_self_delay;
		*inner_val
	}
	/// The maximum number of blocks that the client is allowed to set its `to_self_delay` parameter.
	pub fn set_max_client_to_self_delay(&self, val: u32) {
		self.inner.write().unwrap().max_client_to_self_delay = val;
	}
	/// The minimum payment size that the LSP will accept when opening a channel.
	pub fn get_min_payment_size_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_payment_size_msat;
		*inner_val
	}
	/// The minimum payment size that the LSP will accept when opening a channel.
	pub fn set_min_payment_size_msat(&self, val: u64) {
		self.inner.write().unwrap().min_payment_size_msat = val;
	}
	/// The maximum payment size that the LSP will accept when opening a channel.
	pub fn get_max_payment_size_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_payment_size_msat;
		*inner_val
	}
	/// The maximum payment size that the LSP will accept when opening a channel.
	pub fn set_max_payment_size_msat(&self, val: u64) {
		self.inner.write().unwrap().max_payment_size_msat = val;
	}
}

/// Fees and parameters for a JIT Channel including the promise.
///
/// The promise is an HMAC calculated using a secret known to the LSP and the rest of the fields as input.
/// It exists so the LSP can verify the authenticity of a client provided LSPS2OpeningFeeParams by recalculating
/// the promise using the secret. Once verified they can be confident it was not modified by the client.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2OpeningFeeParams {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>,
}
impl core::fmt::Debug for LSPS2OpeningFeeParams {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2OpeningFeeParams {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2OpeningFeeParams {
	/// Constructs a new LSPS2OpeningFeeParams given each field
	#[uniffi::constructor]
	pub fn new(min_fee_msat_arg: u64, proportional_arg: u32, valid_until_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, min_lifetime_arg: u32, max_client_to_self_delay_arg: u32, min_payment_size_msat_arg: u64, max_payment_size_msat_arg: u64, promise_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams {
			min_fee_msat: min_fee_msat_arg,
			proportional: proportional_arg,
			valid_until: { let inner_lock = valid_until_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			min_lifetime: min_lifetime_arg,
			max_client_to_self_delay: max_client_to_self_delay_arg,
			min_payment_size_msat: min_payment_size_msat_arg,
			max_payment_size_msat: max_payment_size_msat_arg,
			promise: promise_arg,
		}) }
	}
	/// Serialize the LSPS2OpeningFeeParams object into a byte array which can be read by LSPS2OpeningFeeParams::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS2OpeningFeeParams from a byte array, created by LSPS2OpeningFeeParams::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The minimum fee required for the channel open.
	pub fn get_min_fee_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_fee_msat;
		*inner_val
	}
	/// The minimum fee required for the channel open.
	pub fn set_min_fee_msat(&self, val: u64) {
		self.inner.write().unwrap().min_fee_msat = val;
	}
	/// A fee proportional to the size of the initial payment.
	pub fn get_proportional(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).proportional;
		*inner_val
	}
	/// A fee proportional to the size of the initial payment.
	pub fn set_proportional(&self, val: u32) {
		self.inner.write().unwrap().proportional = val;
	}
	/// An [`ISO8601`](https://www.iso.org/iso-8601-date-and-time-format.html) formatted date for which these params are valid.
	///
	/// The returned value is a copy: changing it does not change this LSPS2OpeningFeeParams. To change this
	/// LSPS2OpeningFeeParams, pass the changed value to `set_valid_until`.
	pub fn get_valid_until(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).valid_until;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// An [`ISO8601`](https://www.iso.org/iso-8601-date-and-time-format.html) formatted date for which these params are valid.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS2OpeningFeeParams.
	pub fn set_valid_until(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().valid_until = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The number of blocks after confirmation that the LSP promises it will keep the channel alive without closing.
	pub fn get_min_lifetime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_lifetime;
		*inner_val
	}
	/// The number of blocks after confirmation that the LSP promises it will keep the channel alive without closing.
	pub fn set_min_lifetime(&self, val: u32) {
		self.inner.write().unwrap().min_lifetime = val;
	}
	/// The maximum number of blocks that the client is allowed to set its `to_self_delay` parameter.
	pub fn get_max_client_to_self_delay(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_client_to_self_delay;
		*inner_val
	}
	/// The maximum number of blocks that the client is allowed to set its `to_self_delay` parameter.
	pub fn set_max_client_to_self_delay(&self, val: u32) {
		self.inner.write().unwrap().max_client_to_self_delay = val;
	}
	/// The minimum payment size that the LSP will accept when opening a channel.
	pub fn get_min_payment_size_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_payment_size_msat;
		*inner_val
	}
	/// The minimum payment size that the LSP will accept when opening a channel.
	pub fn set_min_payment_size_msat(&self, val: u64) {
		self.inner.write().unwrap().min_payment_size_msat = val;
	}
	/// The maximum payment size that the LSP will accept when opening a channel.
	pub fn get_max_payment_size_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_payment_size_msat;
		*inner_val
	}
	/// The maximum payment size that the LSP will accept when opening a channel.
	pub fn set_max_payment_size_msat(&self, val: u64) {
		self.inner.write().unwrap().max_payment_size_msat = val;
	}
	/// The HMAC used to verify the authenticity of these parameters.
	pub fn get_promise(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).promise;
		inner_val.clone()
	}
	/// The HMAC used to verify the authenticity of these parameters.
	pub fn set_promise(&self, val: String) {
		self.inner.write().unwrap().promise = val;
	}
	/// Creates a copy of this LSPS2OpeningFeeParams: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A response to a [`LSPS2GetInfoRequest`]
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2GetInfoResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2GetInfoResponse>,
}
impl core::fmt::Debug for LSPS2GetInfoResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2GetInfoResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2GetInfoResponse {
	/// Constructs a new LSPS2GetInfoResponse given each field
	#[uniffi::constructor]
	pub fn new(opening_fee_params_menu_arg: Vec<std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2GetInfoResponse {
			opening_fee_params_menu: opening_fee_params_menu_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
		}) }
	}
	/// A set of opening fee parameters.
	///
	/// The returned value is a copy: changing it does not change this LSPS2GetInfoResponse. To change this
	/// LSPS2GetInfoResponse, pass the changed value to `set_opening_fee_params_menu`.
	pub fn get_opening_fee_params_menu(&self) -> Vec<std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).opening_fee_params_menu;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// A set of opening fee parameters.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS2GetInfoResponse.
	pub fn set_opening_fee_params_menu(&self, val: Vec<std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>>) {
		self.inner.write().unwrap().opening_fee_params_menu = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Creates a copy of this LSPS2GetInfoResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A request to buy a JIT channel.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2BuyRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2BuyRequest>,
}
impl core::fmt::Debug for LSPS2BuyRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2BuyRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2BuyRequest {
	/// Constructs a new LSPS2BuyRequest given each field
	#[uniffi::constructor]
	pub fn new(opening_fee_params_arg: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>, payment_size_msat_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2BuyRequest {
			opening_fee_params: { let inner_lock = opening_fee_params_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			payment_size_msat: payment_size_msat_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The fee parameters you would like to use.
	///
	/// The returned value is a copy: changing it does not change this LSPS2BuyRequest. To change this
	/// LSPS2BuyRequest, pass the changed value to `set_opening_fee_params`.
	pub fn get_opening_fee_params(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).opening_fee_params;
		std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The fee parameters you would like to use.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS2BuyRequest.
	pub fn set_opening_fee_params(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>) {
		self.inner.write().unwrap().opening_fee_params = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The size of the initial payment you expect to receive.
	pub fn get_payment_size_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_size_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The size of the initial payment you expect to receive.
	pub fn set_payment_size_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().payment_size_msat = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPS2BuyRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A newtype that holds a `short_channel_id` in human readable format of BBBxTTTx000.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2InterceptScid {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2InterceptScid>,
}
impl core::fmt::Debug for LSPS2InterceptScid {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2InterceptScid {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2InterceptScid {
	/// Constructs a LSPS2InterceptScid from a U64
	#[uniffi::constructor]
	pub fn from_u64(value: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2InterceptScid::from(value)) }
	}
	/// Creates a copy of this LSPS2InterceptScid: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Try to convert a [`LSPS2InterceptScid`] into a u64 used by LDK.
	pub fn to_scid(&self) -> Result<u64, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_scid();
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// A response to a [`LSPS2BuyRequest`].
///
/// Includes information needed to construct an invoice.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS2BuyResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::msgs::LSPS2BuyResponse>,
}
impl core::fmt::Debug for LSPS2BuyResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS2BuyResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS2BuyResponse {
	/// Constructs a new LSPS2BuyResponse given each field
	#[uniffi::constructor]
	pub fn new(jit_channel_scid_arg: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2InterceptScid>, lsp_cltv_expiry_delta_arg: u32, client_trusts_lsp_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::msgs::LSPS2BuyResponse {
			jit_channel_scid: { let inner_lock = jit_channel_scid_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			lsp_cltv_expiry_delta: lsp_cltv_expiry_delta_arg,
			client_trusts_lsp: client_trusts_lsp_arg,
		}) }
	}
	/// The intercept short channel id used by LSP to identify need to open channel.
	///
	/// The returned value is a copy: changing it does not change this LSPS2BuyResponse. To change this
	/// LSPS2BuyResponse, pass the changed value to `set_jit_channel_scid`.
	pub fn get_jit_channel_scid(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2InterceptScid> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).jit_channel_scid;
		std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2InterceptScid { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The intercept short channel id used by LSP to identify need to open channel.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS2BuyResponse.
	pub fn set_jit_channel_scid(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2InterceptScid>) {
		self.inner.write().unwrap().jit_channel_scid = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The locktime expiry delta the lsp requires.
	pub fn get_lsp_cltv_expiry_delta(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsp_cltv_expiry_delta;
		*inner_val
	}
	/// The locktime expiry delta the lsp requires.
	pub fn set_lsp_cltv_expiry_delta(&self, val: u32) {
		self.inner.write().unwrap().lsp_cltv_expiry_delta = val;
	}
	/// Trust model flag (default: false).
	///
	/// false => \"LSP trusts client\": LSP immediately (or as soon as safe) broadcasts the
	///          funding transaction; client may wait for broadcast / confirmations
	///          before revealing the preimage.
	/// true  => \"Client trusts LSP\": LSP may defer broadcasting until after the client
	///          reveals the preimage; client MUST send the preimage once HTLC(s) are
	///          irrevocably committed.
	pub fn get_client_trusts_lsp(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).client_trusts_lsp;
		*inner_val
	}
	/// Trust model flag (default: false).
	///
	/// false => \"LSP trusts client\": LSP immediately (or as soon as safe) broadcasts the
	///          funding transaction; client may wait for broadcast / confirmations
	///          before revealing the preimage.
	/// true  => \"Client trusts LSP\": LSP may defer broadcasting until after the client
	///          reveals the preimage; client MUST send the preimage once HTLC(s) are
	///          irrevocably committed.
	pub fn set_client_trusts_lsp(&self, val: bool) {
		self.inner.write().unwrap().client_trusts_lsp = val;
	}
	/// Creates a copy of this LSPS2BuyResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An enum that captures all the valid JSON-RPC requests in the bLIP-52 / LSPS2 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS2Request {
	/// A request to learn an LSP's channel fees and parameters.
	GetInfo(std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2GetInfoRequest>),
	/// A request to buy a JIT channel from an LSP.
	Buy(std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2BuyRequest>),
}
impl LSPS2Request {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps2::msgs::LSPS2Request) -> Self {
		match native {
			lightning_liquidity::lsps2::msgs::LSPS2Request::GetInfo(orig_a, ..) => LSPS2Request::GetInfo(std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2GetInfoRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps2::msgs::LSPS2Request::Buy(orig_a, ..) => LSPS2Request::Buy(std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2BuyRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS2Request are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps2::msgs::LSPS2Request {
		match self {
			LSPS2Request::GetInfo(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Request::GetInfo({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS2Request::Buy(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Request::Buy({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An enum that captures all the valid JSON-RPC responses in the bLIP-52 / LSPS2 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS2Response {
	/// A successful response to a [`LSPS2Request::GetInfo`] request.
	GetInfo(std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2GetInfoResponse>),
	/// An error response to a [`LSPS2Request::GetInfo`] request.
	GetInfoError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
	/// A successful response to a [`LSPS2Request::Buy`] request.
	Buy(std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2BuyResponse>),
	/// An error response to a [`LSPS2Request::Buy`] request.
	BuyError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
}
impl LSPS2Response {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps2::msgs::LSPS2Response) -> Self {
		match native {
			lightning_liquidity::lsps2::msgs::LSPS2Response::GetInfo(orig_a, ..) => LSPS2Response::GetInfo(std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2GetInfoResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps2::msgs::LSPS2Response::GetInfoError(orig_a, ..) => LSPS2Response::GetInfoError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps2::msgs::LSPS2Response::Buy(orig_a, ..) => LSPS2Response::Buy(std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2BuyResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps2::msgs::LSPS2Response::BuyError(orig_a, ..) => LSPS2Response::BuyError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS2Response are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps2::msgs::LSPS2Response {
		match self {
			LSPS2Response::GetInfo(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Response::GetInfo({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS2Response::GetInfoError(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Response::GetInfoError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS2Response::Buy(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Response::Buy({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS2Response::BuyError(orig_a) => lightning_liquidity::lsps2::msgs::LSPS2Response::BuyError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An enum that captures all valid JSON-RPC messages in the bLIP-52 / LSPS2 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS2Message {
	/// An LSPS2 JSON-RPC request.
	Request(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps2::msgs::LSPS2Request),
	/// An LSPS2 JSON-RPC response.
	Response(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps2::msgs::LSPS2Response),
}
impl LSPS2Message {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps2::msgs::LSPS2Message) -> Self {
		match native {
			lightning_liquidity::lsps2::msgs::LSPS2Message::Request(orig_a, orig_b, ..) => LSPS2Message::Request(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps2::msgs::LSPS2Request::from_native(orig_b)),
			lightning_liquidity::lsps2::msgs::LSPS2Message::Response(orig_a, orig_b, ..) => LSPS2Message::Response(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps2::msgs::LSPS2Response::from_native(orig_b)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS2Message are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps2::msgs::LSPS2Message {
		match self {
			LSPS2Message::Request(orig_a, orig_b) => lightning_liquidity::lsps2::msgs::LSPS2Message::Request({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
			LSPS2Message::Response(orig_a, orig_b) => lightning_liquidity::lsps2::msgs::LSPS2Message::Response({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
		}
	}
}

/// Tries to convert a LSPSMessage into a LSPS2Message (the native type's `TryFrom<LSPSMessage>` implementation)
#[uniffi::export]
pub fn lsps2_message_try_from_lsps_message(value: crate::lightning_liquidity::lsps0::ser::LSPSMessage) -> Result<crate::lightning_liquidity::lsps2::msgs::LSPS2Message, crate::UnitError> {
	match <lightning_liquidity::lsps2::msgs::LSPS2Message as core::convert::TryFrom<lightning_liquidity::lsps0::ser::LSPSMessage>>::try_from(value.into_native()) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps2::msgs::LSPS2Message::from_native(&res)),
		Err(()) => Err(crate::UnitError::Unit),
	}
}
