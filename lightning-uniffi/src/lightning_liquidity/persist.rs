// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types and utils for persistence.

/// The primary namespace under which the [`LiquidityManager`] will be persisted.
///
/// [`LiquidityManager`]: crate::LiquidityManager
///
/// (The native constant `lightning_liquidity::persist::LIQUIDITY_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn liquidity_manager_persistence_primary_namespace() -> String {
	let mut ret = lightning_liquidity::persist::LIQUIDITY_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE;
	ret.to_owned()
}

/// The secondary namespace under which the [`LiquidityManager`] event queue will be persisted.
///
/// [`LiquidityManager`]: crate::LiquidityManager
///
/// (The native constant `lightning_liquidity::persist::LIQUIDITY_MANAGER_EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn liquidity_manager_event_queue_persistence_secondary_namespace() -> String {
	let mut ret = lightning_liquidity::persist::LIQUIDITY_MANAGER_EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE;
	ret.to_owned()
}

/// The key under which the [`LiquidityManager`] event queue will be persisted.
///
/// [`LiquidityManager`]: crate::LiquidityManager
///
/// (The native constant `lightning_liquidity::persist::LIQUIDITY_MANAGER_EVENT_QUEUE_PERSISTENCE_KEY`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn liquidity_manager_event_queue_persistence_key() -> String {
	let mut ret = lightning_liquidity::persist::LIQUIDITY_MANAGER_EVENT_QUEUE_PERSISTENCE_KEY;
	ret.to_owned()
}

/// The secondary namespace under which the [`LSPS1ServiceHandler`] data will be persisted.
///
/// [`LSPS1ServiceHandler`]: crate::lsps1::service::LSPS1ServiceHandler
///
/// (The native constant `lightning_liquidity::persist::LSPS1_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps1_service_persistence_secondary_namespace() -> String {
	let mut ret = lightning_liquidity::persist::LSPS1_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE;
	ret.to_owned()
}

/// The secondary namespace under which the [`LSPS2ServiceHandler`] data will be persisted.
///
/// [`LSPS2ServiceHandler`]: crate::lsps2::service::LSPS2ServiceHandler
///
/// (The native constant `lightning_liquidity::persist::LSPS2_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps2_service_persistence_secondary_namespace() -> String {
	let mut ret = lightning_liquidity::persist::LSPS2_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE;
	ret.to_owned()
}

/// The secondary namespace under which the [`LSPS5ServiceHandler`] data will be persisted.
///
/// [`LSPS5ServiceHandler`]: crate::lsps5::service::LSPS5ServiceHandler
///
/// (The native constant `lightning_liquidity::persist::LSPS5_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_service_persistence_secondary_namespace() -> String {
	let mut ret = lightning_liquidity::persist::LSPS5_SERVICE_PERSISTENCE_SECONDARY_NAMESPACE;
	ret.to_owned()
}
