// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains bLIP-50 / LSPS0 event types.

/// An event which an bLIP-50 / LSPS0 client may want to take some action in response to.
///
/// **Note: ** This event will *not* be persisted across restarts.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS0ClientEvent {
	/// Information from the LSP about the protocols they support.
	ListProtocolsResponse {
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// A list of supported protocols.
		protocols: Vec<u16>,
	},
}
impl LSPS0ClientEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps0::event::LSPS0ClientEvent) -> Self {
		match native {
			lightning_liquidity::lsps0::event::LSPS0ClientEvent::ListProtocolsResponse { counterparty_node_id, protocols, .. } => LSPS0ClientEvent::ListProtocolsResponse {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				protocols: protocols.iter().map(|inner_val| *inner_val).collect(),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS0ClientEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps0::event::LSPS0ClientEvent {
		match self {
			LSPS0ClientEvent::ListProtocolsResponse { counterparty_node_id, protocols, } => lightning_liquidity::lsps0::event::LSPS0ClientEvent::ListProtocolsResponse {
				counterparty_node_id: counterparty_node_id,
				protocols: protocols.into_iter().map(|inner_arg| inner_arg).collect(),
			},
		}
	}
}
