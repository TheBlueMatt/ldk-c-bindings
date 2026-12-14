// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Various types which describe routes or information about partial routes within the lightning
//! network.

/// Fees for routing via a given channel or a node
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RoutingFees {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::routing::RoutingFees>,
}
impl core::fmt::Debug for RoutingFees {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RoutingFees {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RoutingFees {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RoutingFees {
	/// Constructs a new RoutingFees given each field
	#[uniffi::constructor]
	pub fn new(base_msat_arg: u32, proportional_millionths_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_types::routing::RoutingFees {
			base_msat: base_msat_arg,
			proportional_millionths: proportional_millionths_arg,
		}) }
	}
	/// Serialize the RoutingFees object into a byte array which can be read by RoutingFees::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RoutingFees from a byte array, created by RoutingFees::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::routing::RoutingFees as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Flat routing fee in millisatoshis.
	pub fn get_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).base_msat;
		*inner_val
	}
	/// Flat routing fee in millisatoshis.
	pub fn set_base_msat(&self, val: u32) {
		self.inner.write().unwrap().base_msat = val;
	}
	/// Liquidity-based routing fee in millionths of a routed amount.
	/// In other words, 10000 is 1%.
	pub fn get_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).proportional_millionths;
		*inner_val
	}
	/// Liquidity-based routing fee in millionths of a routed amount.
	/// In other words, 10000 is 1%.
	pub fn set_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().proportional_millionths = val;
	}
	/// Creates a copy of this RoutingFees: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A list of hops along a payment path terminating with a channel to the recipient.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RouteHint {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::routing::RouteHint>,
}
impl core::fmt::Debug for RouteHint {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RouteHint {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RouteHint {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RouteHint {
	/// Constructs a new RouteHint given each field
	#[uniffi::constructor]
	pub fn new(a_arg: Vec<std::sync::Arc<crate::lightning_types::routing::RouteHintHop>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_types::routing::RouteHint(
			a_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
		)) }
	}
	/// Constructs a RouteHint from a PrivateRoute
	#[uniffi::constructor]
	pub fn from_private_route(value: std::sync::Arc<crate::lightning_invoice::PrivateRoute>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_types::routing::RouteHint::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) })) }
	}
	/// Serialize the RouteHint object into a byte array which can be read by RouteHint::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RouteHint from a byte array, created by RouteHint::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::routing::RouteHint as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The returned value is a copy: changing it does not change this RouteHint. To change this
	/// RouteHint, pass the changed value to `set_a`.
	pub fn get_a(&self) -> Vec<std::sync::Arc<crate::lightning_types::routing::RouteHintHop>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_types::routing::RouteHintHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// This stores a copy of `val`: later changes to the value passed do not change this RouteHint.
	pub fn set_a(&self, val: Vec<std::sync::Arc<crate::lightning_types::routing::RouteHintHop>>) {
		self.inner.write().unwrap().0 = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Creates a copy of this RouteHint: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A channel descriptor for a hop along a payment path.
///
/// While this generally comes from BOLT 11's `r` field, this struct includes more fields than are
/// available in BOLT 11. Thus, encoding and decoding this via `lightning-invoice` is lossy, as
/// fields not supported in BOLT 11 will be stripped.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RouteHintHop {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_types::routing::RouteHintHop>,
}
impl core::fmt::Debug for RouteHintHop {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RouteHintHop {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RouteHintHop {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RouteHintHop {
	/// Constructs a new RouteHintHop given each field
	#[uniffi::constructor]
	pub fn new(src_node_id_arg: bitcoin::secp256k1::PublicKey, short_channel_id_arg: u64, fees_arg: std::sync::Arc<crate::lightning_types::routing::RoutingFees>, cltv_expiry_delta_arg: u16, htlc_minimum_msat_arg: Option<u64>, htlc_maximum_msat_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_types::routing::RouteHintHop {
			src_node_id: src_node_id_arg,
			short_channel_id: short_channel_id_arg,
			fees: { let inner_lock = fees_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			cltv_expiry_delta: cltv_expiry_delta_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg.map(|inner_arg| inner_arg),
			htlc_maximum_msat: htlc_maximum_msat_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the RouteHintHop object into a byte array which can be read by RouteHintHop::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RouteHintHop from a byte array, created by RouteHintHop::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_types::routing::RouteHintHop as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The node_id of the non-target end of the route
	pub fn get_src_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).src_node_id;
		Clone::clone(inner_val)
	}
	/// The node_id of the non-target end of the route
	pub fn set_src_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().src_node_id = val;
	}
	/// The short_channel_id of this channel
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		*inner_val
	}
	/// The short_channel_id of this channel
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// The fees which must be paid to use this channel
	///
	/// The returned value is a copy: changing it does not change this RouteHintHop. To change this
	/// RouteHintHop, pass the changed value to `set_fees`.
	pub fn get_fees(&self) -> std::sync::Arc<crate::lightning_types::routing::RoutingFees> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fees;
		std::sync::Arc::new(crate::lightning_types::routing::RoutingFees { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The fees which must be paid to use this channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RouteHintHop.
	pub fn set_fees(&self, val: std::sync::Arc<crate::lightning_types::routing::RoutingFees>) {
		self.inner.write().unwrap().fees = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The difference in CLTV values between this node and the next node.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The difference in CLTV values between this node and the next node.
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// The minimum value, in msat, which must be relayed to the next hop.
	pub fn get_htlc_minimum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum value, in msat, which must be relayed to the next hop.
	pub fn set_htlc_minimum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().htlc_minimum_msat = val.map(|inner_arg| inner_arg);
	}
	/// The maximum value in msat available for routing with a single HTLC.
	pub fn get_htlc_maximum_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_maximum_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The maximum value in msat available for routing with a single HTLC.
	pub fn set_htlc_maximum_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().htlc_maximum_msat = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this RouteHintHop: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
