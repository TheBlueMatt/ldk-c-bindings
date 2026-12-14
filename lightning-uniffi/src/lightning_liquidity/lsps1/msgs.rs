// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message, request, and other primitive types used to implement bLIP-51 / LSPS1.

/// The identifier of an order.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct LSPS1OrderId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1OrderId>,
}
impl core::fmt::Debug for LSPS1OrderId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1OrderId {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPS1OrderId {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPS1OrderId {
	/// Constructs a new LSPS1OrderId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1OrderId(
			a_arg,
		)) }
	}
	/// Serialize the LSPS1OrderId object into a byte array which can be read by LSPS1OrderId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1OrderId from a byte array, created by LSPS1OrderId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1OrderId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		inner_val.clone()
	}
	pub fn set_a(&self, val: String) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this LSPS1OrderId: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A request made to an LSP to retrieve the supported options.
///
/// Please refer to the [bLIP-51 / LSPS1
/// specification](https://github.com/lightning/blips/blob/master/blip-0051.md#1-lsps1get_info) for
/// more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1GetInfoRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1GetInfoRequest>,
}
impl core::fmt::Debug for LSPS1GetInfoRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1GetInfoRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1GetInfoRequest {
	/// Constructs a new LSPS1GetInfoRequest given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1GetInfoRequest {
		}) }
	}
	/// Constructs a LSPS1GetInfoRequest with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this LSPS1GetInfoRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An object representing the supported protocol options.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1Options {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1Options>,
}
impl core::fmt::Debug for LSPS1Options {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1Options {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1Options {
	/// Constructs a new LSPS1Options given each field
	#[uniffi::constructor]
	pub fn new(min_required_channel_confirmations_arg: u16, min_funding_confirms_within_blocks_arg: u16, supports_zero_channel_reserve_arg: bool, max_channel_expiry_blocks_arg: u32, min_initial_client_balance_sat_arg: u64, max_initial_client_balance_sat_arg: u64, min_initial_lsp_balance_sat_arg: u64, max_initial_lsp_balance_sat_arg: u64, min_channel_balance_sat_arg: u64, max_channel_balance_sat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1Options {
			min_required_channel_confirmations: min_required_channel_confirmations_arg,
			min_funding_confirms_within_blocks: min_funding_confirms_within_blocks_arg,
			supports_zero_channel_reserve: supports_zero_channel_reserve_arg,
			max_channel_expiry_blocks: max_channel_expiry_blocks_arg,
			min_initial_client_balance_sat: min_initial_client_balance_sat_arg,
			max_initial_client_balance_sat: max_initial_client_balance_sat_arg,
			min_initial_lsp_balance_sat: min_initial_lsp_balance_sat_arg,
			max_initial_lsp_balance_sat: max_initial_lsp_balance_sat_arg,
			min_channel_balance_sat: min_channel_balance_sat_arg,
			max_channel_balance_sat: max_channel_balance_sat_arg,
		}) }
	}
	/// The smallest number of confirmations needed for the LSP to accept a channel as confirmed.
	pub fn get_min_required_channel_confirmations(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_required_channel_confirmations;
		*inner_val
	}
	/// The smallest number of confirmations needed for the LSP to accept a channel as confirmed.
	pub fn set_min_required_channel_confirmations(&self, val: u16) {
		self.inner.write().unwrap().min_required_channel_confirmations = val;
	}
	/// The smallest number of blocks in which the LSP can confirm the funding transaction.
	pub fn get_min_funding_confirms_within_blocks(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_funding_confirms_within_blocks;
		*inner_val
	}
	/// The smallest number of blocks in which the LSP can confirm the funding transaction.
	pub fn set_min_funding_confirms_within_blocks(&self, val: u16) {
		self.inner.write().unwrap().min_funding_confirms_within_blocks = val;
	}
	/// Indicates if the LSP supports zero reserve.
	pub fn get_supports_zero_channel_reserve(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).supports_zero_channel_reserve;
		*inner_val
	}
	/// Indicates if the LSP supports zero reserve.
	pub fn set_supports_zero_channel_reserve(&self, val: bool) {
		self.inner.write().unwrap().supports_zero_channel_reserve = val;
	}
	/// The maximum number of blocks a channel can be leased for.
	pub fn get_max_channel_expiry_blocks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_expiry_blocks;
		*inner_val
	}
	/// The maximum number of blocks a channel can be leased for.
	pub fn set_max_channel_expiry_blocks(&self, val: u32) {
		self.inner.write().unwrap().max_channel_expiry_blocks = val;
	}
	/// The minimum number of satoshi that the client MUST request.
	pub fn get_min_initial_client_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_initial_client_balance_sat;
		*inner_val
	}
	/// The minimum number of satoshi that the client MUST request.
	pub fn set_min_initial_client_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().min_initial_client_balance_sat = val;
	}
	/// The maximum number of satoshi that the client MUST request.
	pub fn get_max_initial_client_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_initial_client_balance_sat;
		*inner_val
	}
	/// The maximum number of satoshi that the client MUST request.
	pub fn set_max_initial_client_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().max_initial_client_balance_sat = val;
	}
	/// The minimum number of satoshi that the LSP will provide to the channel.
	pub fn get_min_initial_lsp_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_initial_lsp_balance_sat;
		*inner_val
	}
	/// The minimum number of satoshi that the LSP will provide to the channel.
	pub fn set_min_initial_lsp_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().min_initial_lsp_balance_sat = val;
	}
	/// The maximum number of satoshi that the LSP will provide to the channel.
	pub fn get_max_initial_lsp_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_initial_lsp_balance_sat;
		*inner_val
	}
	/// The maximum number of satoshi that the LSP will provide to the channel.
	pub fn set_max_initial_lsp_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().max_initial_lsp_balance_sat = val;
	}
	/// The minimal channel size.
	pub fn get_min_channel_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_channel_balance_sat;
		*inner_val
	}
	/// The minimal channel size.
	pub fn set_min_channel_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().min_channel_balance_sat = val;
	}
	/// The maximal channel size.
	pub fn get_max_channel_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_balance_sat;
		*inner_val
	}
	/// The maximal channel size.
	pub fn set_max_channel_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().max_channel_balance_sat = val;
	}
	/// Creates a copy of this LSPS1Options: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A response to a [`LSPS1GetInfoRequest`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1GetInfoResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1GetInfoResponse>,
}
impl core::fmt::Debug for LSPS1GetInfoResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1GetInfoResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1GetInfoResponse {
	/// Constructs a new LSPS1GetInfoResponse given each field
	#[uniffi::constructor]
	pub fn new(options_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1GetInfoResponse {
			options: { let inner_lock = options_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// All options supported by the LSP.
	///
	/// The returned value is a copy: changing it does not change this LSPS1GetInfoResponse. To change this
	/// LSPS1GetInfoResponse, pass the changed value to `set_options`.
	pub fn get_options(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).options;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1Options { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// All options supported by the LSP.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1GetInfoResponse.
	pub fn set_options(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options>) {
		self.inner.write().unwrap().options = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this LSPS1GetInfoResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A request made to an LSP to create an order.
///
/// Please refer to the [bLIP-51 / LSPS1
/// specification](https://github.com/lightning/blips/blob/master/blip-0051.md#2-lsps1create_order)
/// for more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1CreateOrderRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1CreateOrderRequest>,
}
impl core::fmt::Debug for LSPS1CreateOrderRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1CreateOrderRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1CreateOrderRequest {
	/// Constructs a new LSPS1CreateOrderRequest given each field
	#[uniffi::constructor]
	pub fn new(order_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>, refund_onchain_address_arg: Option<bitcoin::Address>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1CreateOrderRequest {
			order: { let inner_lock = order_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			refund_onchain_address: refund_onchain_address_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The order made.
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderRequest. To change this
	/// LSPS1CreateOrderRequest, pass the changed value to `set_order`.
	pub fn get_order(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The order made.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderRequest.
	pub fn set_order(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>) {
		self.inner.write().unwrap().order = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The address where the LSP will send the funds if the order fails.
	pub fn get_refund_onchain_address(&self) -> Option<bitcoin::Address> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).refund_onchain_address;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The address where the LSP will send the funds if the order fails.
	pub fn set_refund_onchain_address(&self, val: Option<bitcoin::Address>) {
		self.inner.write().unwrap().refund_onchain_address = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPS1CreateOrderRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An object representing an bLIP-51 / LSPS1 channel order.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1OrderParams {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1OrderParams>,
}
impl core::fmt::Debug for LSPS1OrderParams {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1OrderParams {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1OrderParams {
	/// Constructs a new LSPS1OrderParams given each field
	#[uniffi::constructor]
	pub fn new(lsp_balance_sat_arg: u64, client_balance_sat_arg: u64, required_channel_confirmations_arg: u16, funding_confirms_within_blocks_arg: u16, channel_expiry_blocks_arg: u32, token_arg: Option<String>, announce_channel_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1OrderParams {
			lsp_balance_sat: lsp_balance_sat_arg,
			client_balance_sat: client_balance_sat_arg,
			required_channel_confirmations: required_channel_confirmations_arg,
			funding_confirms_within_blocks: funding_confirms_within_blocks_arg,
			channel_expiry_blocks: channel_expiry_blocks_arg,
			token: token_arg.map(|inner_arg| inner_arg),
			announce_channel: announce_channel_arg,
		}) }
	}
	/// Serialize the LSPS1OrderParams object into a byte array which can be read by LSPS1OrderParams::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1OrderParams from a byte array, created by LSPS1OrderParams::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1OrderParams as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Indicates how many satoshi the LSP will provide on their side.
	pub fn get_lsp_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsp_balance_sat;
		*inner_val
	}
	/// Indicates how many satoshi the LSP will provide on their side.
	pub fn set_lsp_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().lsp_balance_sat = val;
	}
	/// Indicates how many satoshi the client will provide on their side.
	///
	/// The client sends these funds to the LSP, who will push them back to the client upon opening
	/// the channel.
	pub fn get_client_balance_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).client_balance_sat;
		*inner_val
	}
	/// Indicates how many satoshi the client will provide on their side.
	///
	/// The client sends these funds to the LSP, who will push them back to the client upon opening
	/// the channel.
	pub fn set_client_balance_sat(&self, val: u64) {
		self.inner.write().unwrap().client_balance_sat = val;
	}
	/// The number of confirmations the funding tx must have before the LSP sends `channel_ready`.
	pub fn get_required_channel_confirmations(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).required_channel_confirmations;
		*inner_val
	}
	/// The number of confirmations the funding tx must have before the LSP sends `channel_ready`.
	pub fn set_required_channel_confirmations(&self, val: u16) {
		self.inner.write().unwrap().required_channel_confirmations = val;
	}
	/// The maximum number of blocks the client wants to wait until the funding transaction is confirmed.
	pub fn get_funding_confirms_within_blocks(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_confirms_within_blocks;
		*inner_val
	}
	/// The maximum number of blocks the client wants to wait until the funding transaction is confirmed.
	pub fn set_funding_confirms_within_blocks(&self, val: u16) {
		self.inner.write().unwrap().funding_confirms_within_blocks = val;
	}
	/// Indicates how long the channel is leased for in block time.
	pub fn get_channel_expiry_blocks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_expiry_blocks;
		*inner_val
	}
	/// Indicates how long the channel is leased for in block time.
	pub fn set_channel_expiry_blocks(&self, val: u32) {
		self.inner.write().unwrap().channel_expiry_blocks = val;
	}
	/// May contain arbitrary associated data like a coupon code or a authentication token.
	pub fn get_token(&self) -> Option<String> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).token;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// May contain arbitrary associated data like a coupon code or a authentication token.
	pub fn set_token(&self, val: Option<String>) {
		self.inner.write().unwrap().token = val.map(|inner_arg| inner_arg);
	}
	/// Indicates if the channel should be announced to the network.
	pub fn get_announce_channel(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).announce_channel;
		*inner_val
	}
	/// Indicates if the channel should be announced to the network.
	pub fn set_announce_channel(&self, val: bool) {
		self.inner.write().unwrap().announce_channel = val;
	}
	/// Creates a copy of this LSPS1OrderParams: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A response to a [`LSPS1CreateOrderRequest`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1CreateOrderResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse>,
}
impl core::fmt::Debug for LSPS1CreateOrderResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1CreateOrderResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1CreateOrderResponse {
	/// Constructs a new LSPS1CreateOrderResponse given each field
	#[uniffi::constructor]
	pub fn new(order_id_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>, order_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>, created_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, order_state_arg: crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState, payment_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>, channel_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse {
			order_id: { let inner_lock = order_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			order: { let inner_lock = order_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			created_at: { let inner_lock = created_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			order_state: order_state_arg.into_native(),
			payment: { let inner_lock = payment_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel: channel_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// The id of the channel order.
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderResponse. To change this
	/// LSPS1CreateOrderResponse, pass the changed value to `set_order_id`.
	pub fn get_order_id(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_id;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The id of the channel order.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderResponse.
	pub fn set_order_id(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>) {
		self.inner.write().unwrap().order_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The parameters of channel order.
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderResponse. To change this
	/// LSPS1CreateOrderResponse, pass the changed value to `set_order`.
	pub fn get_order(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The parameters of channel order.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderResponse.
	pub fn set_order(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>) {
		self.inner.write().unwrap().order = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The datetime when the order was created
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderResponse. To change this
	/// LSPS1CreateOrderResponse, pass the changed value to `set_created_at`.
	pub fn get_created_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).created_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The datetime when the order was created
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderResponse.
	pub fn set_created_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().created_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The current state of the order.
	pub fn get_order_state(&self) -> crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_state;
		crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState::from_native(inner_val)
	}
	/// The current state of the order.
	pub fn set_order_state(&self, val: crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState) {
		self.inner.write().unwrap().order_state = val.into_native();
	}
	/// Contains details about how to pay for the order.
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderResponse. To change this
	/// LSPS1CreateOrderResponse, pass the changed value to `set_payment`.
	pub fn get_payment(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Contains details about how to pay for the order.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderResponse.
	pub fn set_payment(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>) {
		self.inner.write().unwrap().payment = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Contains information about the channel state.
	///
	/// The returned value is a copy: changing it does not change this LSPS1CreateOrderResponse. To change this
	/// LSPS1CreateOrderResponse, pass the changed value to `set_channel`.
	pub fn get_channel(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Contains information about the channel state.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1CreateOrderResponse.
	pub fn set_channel(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>>) {
		self.inner.write().unwrap().channel = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this LSPS1CreateOrderResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An object representing the status of an order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LSPS1OrderState {
	/// The order has been created.
	Created,
	/// The LSP has opened the channel and published the funding transaction.
	Completed,
	/// The order failed.
	Failed,
}
impl LSPS1OrderState {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::msgs::LSPS1OrderState) -> Self {
		match native {
			lightning_liquidity::lsps1::msgs::LSPS1OrderState::Created => LSPS1OrderState::Created,
			lightning_liquidity::lsps1::msgs::LSPS1OrderState::Completed => LSPS1OrderState::Completed,
			lightning_liquidity::lsps1::msgs::LSPS1OrderState::Failed => LSPS1OrderState::Failed,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1OrderState are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_liquidity::lsps1::msgs::LSPS1OrderState {
		match self {
			LSPS1OrderState::Created => lightning_liquidity::lsps1::msgs::LSPS1OrderState::Created,
			LSPS1OrderState::Completed => lightning_liquidity::lsps1::msgs::LSPS1OrderState::Completed,
			LSPS1OrderState::Failed => lightning_liquidity::lsps1::msgs::LSPS1OrderState::Failed,
		}
	}
}

/// Serialize the LSPS1OrderState into a byte array which can be read by lsps1_order_state_read
#[uniffi::export]
pub fn lsps1_order_state_write(obj: crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a LSPS1OrderState from a byte array, created by lsps1_order_state_write
#[uniffi::export]
pub fn lsps1_order_state_read(ser: Vec<u8>) -> Result<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState, crate::lightning::ln::msgs::DecodeError> {
	match <lightning_liquidity::lsps1::msgs::LSPS1OrderState as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderState::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Details regarding how to pay for an order.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1PaymentInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>,
}
impl core::fmt::Debug for LSPS1PaymentInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1PaymentInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1PaymentInfo {
	/// Constructs a new LSPS1PaymentInfo given each field
	#[uniffi::constructor]
	pub fn new(bolt11_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo>>, bolt12_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo>>, onchain_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo {
			bolt11: bolt11_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			bolt12: bolt12_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			onchain: onchain_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the LSPS1PaymentInfo object into a byte array which can be read by LSPS1PaymentInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1PaymentInfo from a byte array, created by LSPS1PaymentInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// A Lightning payment using BOLT 11.
	///
	/// The returned value is a copy: changing it does not change this LSPS1PaymentInfo. To change this
	/// LSPS1PaymentInfo, pass the changed value to `set_bolt11`.
	pub fn get_bolt11(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bolt11;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A Lightning payment using BOLT 11.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1PaymentInfo.
	pub fn set_bolt11(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo>>) {
		self.inner.write().unwrap().bolt11 = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// A Lightning payment using BOLT 12.
	///
	/// The returned value is a copy: changing it does not change this LSPS1PaymentInfo. To change this
	/// LSPS1PaymentInfo, pass the changed value to `set_bolt12`.
	pub fn get_bolt12(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bolt12;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A Lightning payment using BOLT 12.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1PaymentInfo.
	pub fn set_bolt12(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo>>) {
		self.inner.write().unwrap().bolt12 = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// An onchain payment.
	///
	/// The returned value is a copy: changing it does not change this LSPS1PaymentInfo. To change this
	/// LSPS1PaymentInfo, pass the changed value to `set_onchain`.
	pub fn get_onchain(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).onchain;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// An onchain payment.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1PaymentInfo.
	pub fn set_onchain(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo>>) {
		self.inner.write().unwrap().onchain = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this LSPS1PaymentInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A Lightning payment using BOLT 11.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1Bolt11PaymentInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo>,
}
impl core::fmt::Debug for LSPS1Bolt11PaymentInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1Bolt11PaymentInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1Bolt11PaymentInfo {
	/// Constructs a new LSPS1Bolt11PaymentInfo given each field
	#[uniffi::constructor]
	pub fn new(state_arg: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState, expires_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, fee_total_sat_arg: u64, order_total_sat_arg: u64, invoice_arg: std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo {
			state: state_arg.into_native(),
			expires_at: { let inner_lock = expires_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_total_sat: fee_total_sat_arg,
			order_total_sat: order_total_sat_arg,
			invoice: { let inner_lock = invoice_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the LSPS1Bolt11PaymentInfo object into a byte array which can be read by LSPS1Bolt11PaymentInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1Bolt11PaymentInfo from a byte array, created by LSPS1Bolt11PaymentInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1Bolt11PaymentInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Indicates the current state of the payment.
	pub fn get_state(&self) -> crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).state;
		crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState::from_native(inner_val)
	}
	/// Indicates the current state of the payment.
	pub fn set_state(&self, val: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState) {
		self.inner.write().unwrap().state = val.into_native();
	}
	/// The datetime when the payment option expires.
	///
	/// The returned value is a copy: changing it does not change this LSPS1Bolt11PaymentInfo. To change this
	/// LSPS1Bolt11PaymentInfo, pass the changed value to `set_expires_at`.
	pub fn get_expires_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expires_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The datetime when the payment option expires.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1Bolt11PaymentInfo.
	pub fn set_expires_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().expires_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn get_fee_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_total_sat;
		*inner_val
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn set_fee_total_sat(&self, val: u64) {
		self.inner.write().unwrap().fee_total_sat = val;
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn get_order_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_total_sat;
		*inner_val
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn set_order_total_sat(&self, val: u64) {
		self.inner.write().unwrap().order_total_sat = val;
	}
	/// A BOLT11 invoice the client can pay to have to channel opened.
	///
	/// The returned value is a copy: changing it does not change this LSPS1Bolt11PaymentInfo. To change this
	/// LSPS1Bolt11PaymentInfo, pass the changed value to `set_invoice`.
	pub fn get_invoice(&self) -> std::sync::Arc<crate::lightning_invoice::Bolt11Invoice> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).invoice;
		std::sync::Arc::new(crate::lightning_invoice::Bolt11Invoice { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// A BOLT11 invoice the client can pay to have to channel opened.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1Bolt11PaymentInfo.
	pub fn set_invoice(&self, val: std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>) {
		self.inner.write().unwrap().invoice = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this LSPS1Bolt11PaymentInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A Lightning payment using BOLT 12.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1Bolt12PaymentInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo>,
}
impl core::fmt::Debug for LSPS1Bolt12PaymentInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1Bolt12PaymentInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1Bolt12PaymentInfo {
	/// Constructs a new LSPS1Bolt12PaymentInfo given each field
	#[uniffi::constructor]
	pub fn new(state_arg: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState, expires_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, fee_total_sat_arg: u64, order_total_sat_arg: u64, offer_arg: std::sync::Arc<crate::lightning::offers::offer::Offer>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo {
			state: state_arg.into_native(),
			expires_at: { let inner_lock = expires_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_total_sat: fee_total_sat_arg,
			order_total_sat: order_total_sat_arg,
			offer: { let inner_lock = offer_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) },
		}) }
	}
	/// Serialize the LSPS1Bolt12PaymentInfo object into a byte array which can be read by LSPS1Bolt12PaymentInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1Bolt12PaymentInfo from a byte array, created by LSPS1Bolt12PaymentInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1Bolt12PaymentInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Indicates the current state of the payment.
	pub fn get_state(&self) -> crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).state;
		crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState::from_native(inner_val)
	}
	/// Indicates the current state of the payment.
	pub fn set_state(&self, val: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState) {
		self.inner.write().unwrap().state = val.into_native();
	}
	/// The datetime when the payment option expires.
	///
	/// The returned value is a copy: changing it does not change this LSPS1Bolt12PaymentInfo. To change this
	/// LSPS1Bolt12PaymentInfo, pass the changed value to `set_expires_at`.
	pub fn get_expires_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expires_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The datetime when the payment option expires.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1Bolt12PaymentInfo.
	pub fn set_expires_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().expires_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn get_fee_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_total_sat;
		*inner_val
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn set_fee_total_sat(&self, val: u64) {
		self.inner.write().unwrap().fee_total_sat = val;
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn get_order_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_total_sat;
		*inner_val
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn set_order_total_sat(&self, val: u64) {
		self.inner.write().unwrap().order_total_sat = val;
	}
	/// A BOLT12 offer the client can pay to have to channel opened.
	///
	/// The returned value is a copy: changing it does not change this LSPS1Bolt12PaymentInfo. To change this
	/// LSPS1Bolt12PaymentInfo, pass the changed value to `set_offer`.
	pub fn get_offer(&self) -> std::sync::Arc<crate::lightning::offers::offer::Offer> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).offer;
		std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(inner_val))) })
	}
	/// A BOLT12 offer the client can pay to have to channel opened.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1Bolt12PaymentInfo.
	pub fn set_offer(&self, val: std::sync::Arc<crate::lightning::offers::offer::Offer>) {
		self.inner.write().unwrap().offer = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&**inner_lock) };
	}
	/// Creates a copy of this LSPS1Bolt12PaymentInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An onchain payment.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1OnchainPaymentInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo>,
}
impl core::fmt::Debug for LSPS1OnchainPaymentInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1OnchainPaymentInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1OnchainPaymentInfo {
	/// Constructs a new LSPS1OnchainPaymentInfo given each field
	#[uniffi::constructor]
	pub fn new(state_arg: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState, expires_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, fee_total_sat_arg: u64, order_total_sat_arg: u64, address_arg: bitcoin::Address, min_onchain_payment_confirmations_arg: Option<u16>, min_fee_for_0conf_arg: bitcoin::FeeRate, refund_onchain_address_arg: Option<bitcoin::Address>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo {
			state: state_arg.into_native(),
			expires_at: { let inner_lock = expires_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_total_sat: fee_total_sat_arg,
			order_total_sat: order_total_sat_arg,
			address: address_arg,
			min_onchain_payment_confirmations: min_onchain_payment_confirmations_arg.map(|inner_arg| inner_arg),
			min_fee_for_0conf: min_fee_for_0conf_arg,
			refund_onchain_address: refund_onchain_address_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the LSPS1OnchainPaymentInfo object into a byte array which can be read by LSPS1OnchainPaymentInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1OnchainPaymentInfo from a byte array, created by LSPS1OnchainPaymentInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1OnchainPaymentInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Indicates the current state of the payment.
	pub fn get_state(&self) -> crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).state;
		crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState::from_native(inner_val)
	}
	/// Indicates the current state of the payment.
	pub fn set_state(&self, val: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState) {
		self.inner.write().unwrap().state = val.into_native();
	}
	/// The datetime when the payment option expires.
	///
	/// The returned value is a copy: changing it does not change this LSPS1OnchainPaymentInfo. To change this
	/// LSPS1OnchainPaymentInfo, pass the changed value to `set_expires_at`.
	pub fn get_expires_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expires_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The datetime when the payment option expires.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1OnchainPaymentInfo.
	pub fn set_expires_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().expires_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn get_fee_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_total_sat;
		*inner_val
	}
	/// The total fee the LSP will charge to open this channel in satoshi.
	pub fn set_fee_total_sat(&self, val: u64) {
		self.inner.write().unwrap().fee_total_sat = val;
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn get_order_total_sat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_total_sat;
		*inner_val
	}
	/// The amount the client needs to pay to have the requested channel openend.
	pub fn set_order_total_sat(&self, val: u64) {
		self.inner.write().unwrap().order_total_sat = val;
	}
	/// An on-chain address the client can send [`Self::order_total_sat`] to to have the channel
	/// opened.
	pub fn get_address(&self) -> bitcoin::Address {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).address;
		Clone::clone(inner_val)
	}
	/// An on-chain address the client can send [`Self::order_total_sat`] to to have the channel
	/// opened.
	pub fn set_address(&self, val: bitcoin::Address) {
		self.inner.write().unwrap().address = val;
	}
	/// The minimum number of block confirmations that are required for the on-chain payment to be
	/// considered confirmed.
	pub fn get_min_onchain_payment_confirmations(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_onchain_payment_confirmations;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum number of block confirmations that are required for the on-chain payment to be
	/// considered confirmed.
	pub fn set_min_onchain_payment_confirmations(&self, val: Option<u16>) {
		self.inner.write().unwrap().min_onchain_payment_confirmations = val.map(|inner_arg| inner_arg);
	}
	/// The minimum fee rate for the on-chain payment in case the client wants the payment to be
	/// confirmed without a confirmation.
	pub fn get_min_fee_for_0conf(&self) -> bitcoin::FeeRate {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_fee_for_0conf;
		Clone::clone(inner_val)
	}
	/// The minimum fee rate for the on-chain payment in case the client wants the payment to be
	/// confirmed without a confirmation.
	pub fn set_min_fee_for_0conf(&self, val: bitcoin::FeeRate) {
		self.inner.write().unwrap().min_fee_for_0conf = val;
	}
	/// The address where the LSP will send the funds if the order fails.
	pub fn get_refund_onchain_address(&self) -> Option<bitcoin::Address> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).refund_onchain_address;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The address where the LSP will send the funds if the order fails.
	pub fn set_refund_onchain_address(&self, val: Option<bitcoin::Address>) {
		self.inner.write().unwrap().refund_onchain_address = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPS1OnchainPaymentInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The state of a payment.
///
/// *Note*: Previously, the spec also knew a `CANCELLED` state for BOLT11 payments, which has since
/// been deprecated and `REFUNDED` should be used instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LSPS1PaymentState {
	/// A payment is expected.
	ExpectPayment,
	/// A payment has been received but the channel has not yet been opened.
	///
	/// This indicates the LSP has received the payment (e.g., Lightning HTLC held,
	/// or on-chain transaction detected) but has not yet published the funding transaction.
	Hold,
	/// A sufficient payment has been received and the channel has been opened.
	Paid,
	/// The payment has been refunded.
	Refunded,
}
impl LSPS1PaymentState {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::msgs::LSPS1PaymentState) -> Self {
		match native {
			lightning_liquidity::lsps1::msgs::LSPS1PaymentState::ExpectPayment => LSPS1PaymentState::ExpectPayment,
			lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Hold => LSPS1PaymentState::Hold,
			lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Paid => LSPS1PaymentState::Paid,
			lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Refunded => LSPS1PaymentState::Refunded,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1PaymentState are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_liquidity::lsps1::msgs::LSPS1PaymentState {
		match self {
			LSPS1PaymentState::ExpectPayment => lightning_liquidity::lsps1::msgs::LSPS1PaymentState::ExpectPayment,
			LSPS1PaymentState::Hold => lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Hold,
			LSPS1PaymentState::Paid => lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Paid,
			LSPS1PaymentState::Refunded => lightning_liquidity::lsps1::msgs::LSPS1PaymentState::Refunded,
		}
	}
}

/// Serialize the LSPS1PaymentState into a byte array which can be read by lsps1_payment_state_read
#[uniffi::export]
pub fn lsps1_payment_state_write(obj: crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a LSPS1PaymentState from a byte array, created by lsps1_payment_state_write
#[uniffi::export]
pub fn lsps1_payment_state_read(ser: Vec<u8>) -> Result<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState, crate::lightning::ln::msgs::DecodeError> {
	match <lightning_liquidity::lsps1::msgs::LSPS1PaymentState as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentState::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Details regarding the state of an ordered channel.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1ChannelInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>,
}
impl core::fmt::Debug for LSPS1ChannelInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1ChannelInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1ChannelInfo {
	/// Constructs a new LSPS1ChannelInfo given each field
	#[uniffi::constructor]
	pub fn new(funded_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, funding_outpoint_arg: bitcoin::transaction::OutPoint, expires_at_arg: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo {
			funded_at: { let inner_lock = funded_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_outpoint: funding_outpoint_arg,
			expires_at: { let inner_lock = expires_at_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the LSPS1ChannelInfo object into a byte array which can be read by LSPS1ChannelInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS1ChannelInfo from a byte array, created by LSPS1ChannelInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The datetime when the funding transaction has been published.
	///
	/// The returned value is a copy: changing it does not change this LSPS1ChannelInfo. To change this
	/// LSPS1ChannelInfo, pass the changed value to `set_funded_at`.
	pub fn get_funded_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funded_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The datetime when the funding transaction has been published.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1ChannelInfo.
	pub fn set_funded_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().funded_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The outpoint of the funding transaction.
	pub fn get_funding_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_outpoint;
		Clone::clone(inner_val)
	}
	/// The outpoint of the funding transaction.
	pub fn set_funding_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().funding_outpoint = val;
	}
	/// The earliest datetime when the channel may be closed by the LSP.
	///
	/// The returned value is a copy: changing it does not change this LSPS1ChannelInfo. To change this
	/// LSPS1ChannelInfo, pass the changed value to `set_expires_at`.
	pub fn get_expires_at(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).expires_at;
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSDateTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The earliest datetime when the channel may be closed by the LSP.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1ChannelInfo.
	pub fn set_expires_at(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) {
		self.inner.write().unwrap().expires_at = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this LSPS1ChannelInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A request made to an LSP to retrieve information about an previously made order.
///
/// Please refer to the [bLIP-51 / LSPS1
/// specification](https://github.com/lightning/blips/blob/master/blip-0051.md#21-lsps1get_order)
/// for more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS1GetOrderRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::msgs::LSPS1GetOrderRequest>,
}
impl core::fmt::Debug for LSPS1GetOrderRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS1GetOrderRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS1GetOrderRequest {
	/// Constructs a new LSPS1GetOrderRequest given each field
	#[uniffi::constructor]
	pub fn new(order_id_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::msgs::LSPS1GetOrderRequest {
			order_id: { let inner_lock = order_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// The id of the order.
	///
	/// The returned value is a copy: changing it does not change this LSPS1GetOrderRequest. To change this
	/// LSPS1GetOrderRequest, pass the changed value to `set_order_id`.
	pub fn get_order_id(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).order_id;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The id of the order.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1GetOrderRequest.
	pub fn set_order_id(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>) {
		self.inner.write().unwrap().order_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this LSPS1GetOrderRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An enum that captures all the valid JSON-RPC requests in the bLIP-51 / LSPS1 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS1Request {
	/// A request to learn about the options supported by the LSP.
	GetInfo(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1GetInfoRequest>),
	/// A request to create a channel order.
	CreateOrder(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderRequest>),
	/// A request to query a previously created channel order.
	GetOrder(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1GetOrderRequest>),
}
impl LSPS1Request {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::msgs::LSPS1Request) -> Self {
		match native {
			lightning_liquidity::lsps1::msgs::LSPS1Request::GetInfo(orig_a, ..) => LSPS1Request::GetInfo(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1GetInfoRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Request::CreateOrder(orig_a, ..) => LSPS1Request::CreateOrder(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Request::GetOrder(orig_a, ..) => LSPS1Request::GetOrder(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1GetOrderRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1Request are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps1::msgs::LSPS1Request {
		match self {
			LSPS1Request::GetInfo(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Request::GetInfo({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Request::CreateOrder(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Request::CreateOrder({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Request::GetOrder(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Request::GetOrder({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An enum that captures all the valid JSON-RPC responses in the bLIP-51 / LSPS1 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS1Response {
	/// A successful response to a [`LSPS1GetInfoRequest`].
	GetInfo(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1GetInfoResponse>),
	/// An error response to a [`LSPS1GetInfoRequest`].
	GetInfoError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
	/// A successful response to a [`LSPS1CreateOrderRequest`].
	CreateOrder(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse>),
	/// An error response to a [`LSPS1CreateOrderRequest`].
	CreateOrderError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
	/// A successful response to a [`LSPS1GetOrderRequest`].
	GetOrder(std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse>),
	/// An error response to a [`LSPS1GetOrderRequest`].
	GetOrderError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
}
impl LSPS1Response {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::msgs::LSPS1Response) -> Self {
		match native {
			lightning_liquidity::lsps1::msgs::LSPS1Response::GetInfo(orig_a, ..) => LSPS1Response::GetInfo(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1GetInfoResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Response::GetInfoError(orig_a, ..) => LSPS1Response::GetInfoError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Response::CreateOrder(orig_a, ..) => LSPS1Response::CreateOrder(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Response::CreateOrderError(orig_a, ..) => LSPS1Response::CreateOrderError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Response::GetOrder(orig_a, ..) => LSPS1Response::GetOrder(std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1CreateOrderResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps1::msgs::LSPS1Response::GetOrderError(orig_a, ..) => LSPS1Response::GetOrderError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1Response are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps1::msgs::LSPS1Response {
		match self {
			LSPS1Response::GetInfo(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::GetInfo({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Response::GetInfoError(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::GetInfoError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Response::CreateOrder(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::CreateOrder({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Response::CreateOrderError(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::CreateOrderError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Response::GetOrder(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::GetOrder({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS1Response::GetOrderError(orig_a) => lightning_liquidity::lsps1::msgs::LSPS1Response::GetOrderError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An enum that captures all valid JSON-RPC messages in the bLIP-51 / LSPS1 protocol.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS1Message {
	/// An LSPS1 JSON-RPC request.
	Request(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps1::msgs::LSPS1Request),
	/// An LSPS1 JSON-RPC response.
	Response(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps1::msgs::LSPS1Response),
}
impl LSPS1Message {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::msgs::LSPS1Message) -> Self {
		match native {
			lightning_liquidity::lsps1::msgs::LSPS1Message::Request(orig_a, orig_b, ..) => LSPS1Message::Request(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps1::msgs::LSPS1Request::from_native(orig_b)),
			lightning_liquidity::lsps1::msgs::LSPS1Message::Response(orig_a, orig_b, ..) => LSPS1Message::Response(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps1::msgs::LSPS1Response::from_native(orig_b)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1Message are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps1::msgs::LSPS1Message {
		match self {
			LSPS1Message::Request(orig_a, orig_b) => lightning_liquidity::lsps1::msgs::LSPS1Message::Request({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
			LSPS1Message::Response(orig_a, orig_b) => lightning_liquidity::lsps1::msgs::LSPS1Message::Response({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
		}
	}
}

/// Tries to convert a LSPSMessage into a LSPS1Message (the native type's `TryFrom<LSPSMessage>` implementation)
#[uniffi::export]
pub fn lsps1_message_try_from_lsps_message(value: crate::lightning_liquidity::lsps0::ser::LSPSMessage) -> Result<crate::lightning_liquidity::lsps1::msgs::LSPS1Message, crate::UnitError> {
	match <lightning_liquidity::lsps1::msgs::LSPS1Message as core::convert::TryFrom<lightning_liquidity::lsps0::ser::LSPSMessage>>::try_from(value.into_native()) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps1::msgs::LSPS1Message::from_native(&res)),
		Err(()) => Err(crate::UnitError::Unit),
	}
}
