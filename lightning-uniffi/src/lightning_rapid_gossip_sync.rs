// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This crate exposes client functionality to rapidly sync gossip data, aimed primarily at mobile
//! devices.
//!
//! The rapid gossip sync server will provide a compressed response containing differential gossip
//! data. The gossip data is formatted compactly, omitting signatures and opportunistically
//! incremental where previous channel updates are known. This mechanism is enabled when the
//! timestamp of the last known channel update is communicated. A reference server implementation
//! can be found [on Github](https://github.com/lightningdevkit/rapid-gossip-sync-server).
//!
//! The primary benefit of this syncing mechanism is that it allows a low-powered client to offload
//! the validation of gossip signatures to a semi-trusted server. This enables the client to
//! privately calculate routes for payments, and to do so much faster than requiring a full
//! peer-to-peer gossip sync to complete.
//!
//! The server calculates its response on the basis of a client-provided `latest_seen` timestamp,
//! i.e., the server will return all rapid gossip sync data it has seen after the given timestamp.
//!
//! # Getting Started
//! Firstly, the data needs to be retrieved from the server. For example, you could use the server
//! at <https://rapidsync.lightningdevkit.org> with the following request format:
//!
//! ```shell
//! curl -o rapid_sync.lngossip https://rapidsync.lightningdevkit.org/snapshot/<last_sync_timestamp>
//! ```
//! Note that the first ever rapid sync should use `0` for `last_sync_timestamp`.
//!
//! After the gossip data snapshot has been downloaded, one of the client's graph processing
//! functions needs to be called.
//!In this example, we process the update by reading its contents from disk, which we do by calling [`RapidGossipSync::update_network_graph`]:
//!
//! ```
//! use bitcoin::constants::genesis_block;
//! use bitcoin::Network;
//! use lightning::routing::gossip::NetworkGraph;
//! use lightning_rapid_gossip_sync::RapidGossipSync;
//!
//! # use lightning::util::logger::{Logger, Record};
//! # struct FakeLogger {}
//! # impl Logger for FakeLogger {
//! #     fn log(&self, record: Record) { }
//! # }
//! # let logger = FakeLogger {};
//!
//! let network_graph = NetworkGraph::new(Network::Bitcoin, &logger);
//! let rapid_sync = RapidGossipSync::new(&network_graph, &logger);
//! let snapshot_contents: &[u8] = &[0; 0];
//! // In non-`std` environments you need to provide the current time in unix epoch seconds
//! // otherwise you can use `update_network_graph`:
//!let new_last_sync_timestamp_result = rapid_sync.update_network_graph(snapshot_contents);
//! ```

/// All-encompassing standard error type that processing can return
#[derive(Clone, uniffi::Enum)]
pub enum GraphSyncError {
	/// Error trying to read the update data, typically due to an erroneous data length indication
	/// that is greater than the actual amount of data provided
	DecodeError(std::sync::Arc<crate::lightning::ln::msgs::DecodeError>),
	/// Error applying the patch to the network graph, usually the result of updates that are too
	/// old or missing prerequisite data to the application of updates out of order
	LightningError(std::sync::Arc<crate::lightning::ln::msgs::LightningError>),
}
impl GraphSyncError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_rapid_gossip_sync::GraphSyncError) -> Self {
		match native {
			lightning_rapid_gossip_sync::GraphSyncError::DecodeError(orig_a, ..) => GraphSyncError::DecodeError(std::sync::Arc::new(crate::lightning::ln::msgs::DecodeError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_rapid_gossip_sync::GraphSyncError::LightningError(orig_a, ..) => GraphSyncError::LightningError(std::sync::Arc::new(crate::lightning::ln::msgs::LightningError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of GraphSyncError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_rapid_gossip_sync::GraphSyncError {
		match self {
			GraphSyncError::DecodeError(orig_a) => lightning_rapid_gossip_sync::GraphSyncError::DecodeError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			GraphSyncError::LightningError(orig_a) => lightning_rapid_gossip_sync::GraphSyncError::LightningError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Constructs a GraphSyncError from a DecodeError
#[uniffi::export]
pub fn graph_sync_error_from_decode_error(value: std::sync::Arc<crate::lightning::ln::msgs::DecodeError>) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) }))
}

/// Constructs a GraphSyncError from a LightningError
#[uniffi::export]
pub fn graph_sync_error_from_lightning_error(value: std::sync::Arc<crate::lightning::ln::msgs::LightningError>) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) }))
}

/// The main Rapid Gossip Sync object.
///
/// See [crate-level documentation] for usage.
///
/// [crate-level documentation]: crate
#[derive(uniffi::Object)]
pub struct RapidGossipSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl RapidGossipSync {
	/// Instantiate a new [`RapidGossipSync`] instance.
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::new(std::sync::Arc::clone(&network_graph.inner), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }));
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Sync gossip data from a file.
	/// Returns the last sync timestamp to be used the next time rapid sync data is queried.
	///
	/// You should consider the gossip data source as semi-trusted. It is generally the case that it
	/// can DoS the client either by omitting data which leads to pathfinding failure or by bloating
	/// the graph such that it leads to eventual OOM on the client.
	///
	/// `network_graph`: The network graph to apply the updates to
	///
	/// `sync_path`: Path to the file where the gossip update data is located
	///
	pub fn sync_network_graph_with_file_path(&self, sync_path: String) -> Result<u32, crate::LdkError> {
		let mut ret = self.inner.sync_network_graph_with_file_path(&sync_path);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Update network graph from binary data.
	/// Returns the last sync timestamp to be used the next time rapid sync data is queried.
	///
	/// You should consider the gossip data source as semi-trusted. It is generally the case that it
	/// can DoS the client either by omitting data which leads to pathfinding failure or by bloating
	/// the graph such that it leads to eventual OOM on the client.
	///
	/// `update_data`: `&[u8]` binary stream that comprises the update data
	pub fn update_network_graph(&self, update_data: Vec<u8>) -> Result<u32, crate::LdkError> {
		let mut ret = self.inner.update_network_graph(&update_data);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Update network graph from binary data.
	/// Returns the last sync timestamp to be used the next time rapid sync data is queried.
	///
	/// You should consider the gossip data source as semi-trusted. It is generally the case that it
	/// can DoS the client either by omitting data which leads to pathfinding failure or by bloating
	/// the graph such that it leads to eventual OOM on the client.
	///
	/// `update_data`: `&[u8]` binary stream that comprises the update data
	/// `current_time_unix`: `Option<u64>` optional current timestamp to verify data age
	pub fn update_network_graph_no_std(&self, update_data: Vec<u8>, current_time_unix: Option<u64>) -> Result<u32, crate::LdkError> {
		let mut ret = self.inner.update_network_graph_no_std(&update_data, current_time_unix.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns whether a rapid gossip sync has completed at least once.
	pub fn is_initial_sync_complete(&self) -> bool {
		let mut ret = self.inner.is_initial_sync_complete();
		ret
	}
}
