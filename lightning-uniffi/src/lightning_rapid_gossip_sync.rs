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
#[derive(Clone, uniffi::Error)]
pub enum GraphSyncError {
	/// Error trying to read the update data, typically due to an erroneous data length indication
	/// that is greater than the actual amount of data provided
	///
	/// (Natively the `DecodeError` variant: exported as `DecodeErrorVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	DecodeErrorVariant(crate::lightning::ln::msgs::DecodeError),
	/// Error applying the patch to the network graph, usually the result of updates that are too
	/// old or missing prerequisite data to the application of updates out of order
	///
	/// (Natively the `LightningError` variant: exported as `LightningErrorVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	LightningErrorVariant(crate::lightning::ln::msgs::LightningError),
}
impl GraphSyncError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_rapid_gossip_sync::GraphSyncError) -> Self {
		match native {
			lightning_rapid_gossip_sync::GraphSyncError::DecodeError(orig_a, ..) => GraphSyncError::DecodeErrorVariant(crate::lightning::ln::msgs::DecodeError::from_native(orig_a)),
			lightning_rapid_gossip_sync::GraphSyncError::LightningError(orig_a, ..) => GraphSyncError::LightningErrorVariant(crate::lightning::ln::msgs::LightningError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of GraphSyncError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_rapid_gossip_sync::GraphSyncError {
		match self {
			GraphSyncError::DecodeErrorVariant(orig_a) => lightning_rapid_gossip_sync::GraphSyncError::DecodeError(orig_a.into_native()),
			GraphSyncError::LightningErrorVariant(orig_a) => lightning_rapid_gossip_sync::GraphSyncError::LightningError(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for GraphSyncError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			GraphSyncError::DecodeErrorVariant { .. } => "DecodeError",
			GraphSyncError::LightningErrorVariant { .. } => "LightningError",
		})
	}
}
impl core::fmt::Debug for GraphSyncError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for GraphSyncError {}

/// Constructs a GraphSyncError from a IoError
#[uniffi::export]
pub fn graph_sync_error_from_io_error(value: crate::IoError) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from(<lightning::io::Error>::from(value.into_native())))
}

/// Constructs a GraphSyncError from a Secp256k1Error
#[uniffi::export]
pub fn graph_sync_error_from_secp256k1_error(value: crate::Secp256k1Error) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from(<bitcoin::secp256k1::Error>::from(value.into_native())))
}

/// Constructs a GraphSyncError from a DecodeError
#[uniffi::export]
pub fn graph_sync_error_from_decode_error(value: crate::lightning::ln::msgs::DecodeError) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from(value.into_native()))
}

/// Constructs a GraphSyncError from a LightningError
#[uniffi::export]
pub fn graph_sync_error_from_lightning_error(value: crate::lightning::ln::msgs::LightningError) -> crate::lightning_rapid_gossip_sync::GraphSyncError {
	crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&lightning_rapid_gossip_sync::GraphSyncError::from(value.into_native()))
}

/// The main Rapid Gossip Sync object.
///
/// See [crate-level documentation] for usage.
///
/// [crate-level documentation]: crate
///
/// A RapidGossipSync keeps the trait implementations it is given alive for as long as it holds
/// them. An implementation given to a RapidGossipSync must not, in turn, keep that RapidGossipSync
/// alive - directly or through other objects: neither would ever be freed. An implementation which
/// needs the RapidGossipSync holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object)]
pub struct RapidGossipSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger>>,
}
#[uniffi::export]
impl RapidGossipSync {
	/// Instantiate a new [`RapidGossipSync`] instance.
	///
	/// The returned RapidGossipSync keeps the implementation passed as `logger` alive for as long as it
	/// holds it.
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Self {
		let mut ret = <lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger>>::new(std::sync::Arc::clone(&network_graph.inner), Clone::clone(&*logger));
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
	pub fn sync_network_graph_with_file_path(&self, sync_path: String) -> Result<u32, crate::lightning_rapid_gossip_sync::GraphSyncError> {
		let mut ret = self.inner.sync_network_graph_with_file_path(&sync_path);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&e)),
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
	pub fn update_network_graph(&self, update_data: Vec<u8>) -> Result<u32, crate::lightning_rapid_gossip_sync::GraphSyncError> {
		let mut ret = self.inner.update_network_graph(&update_data);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&e)),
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
	pub fn update_network_graph_no_std(&self, update_data: Vec<u8>, current_time_unix: Option<u64>) -> Result<u32, crate::lightning_rapid_gossip_sync::GraphSyncError> {
		let mut ret = self.inner.update_network_graph_no_std(&update_data, current_time_unix.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning_rapid_gossip_sync::GraphSyncError::from_native(&e)),
		}
	}
	/// Gets a reference to the underlying [`NetworkGraph`] which was provided in
	/// [`RapidGossipSync::new`].
	pub fn network_graph(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph> {
		let mut ret = self.inner.network_graph();
		std::sync::Arc::new(crate::lightning::routing::gossip::NetworkGraph { inner: std::sync::Arc::clone(ret) })
	}
	/// Returns whether a rapid gossip sync has completed at least once.
	pub fn is_initial_sync_complete(&self) -> bool {
		let mut ret = self.inner.is_initial_sync_complete();
		ret
	}
}
