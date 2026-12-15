// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Events are surfaced by the library to indicate some action must be taken
//! by the end-user.
//!
//! Because we don't have a built-in runtime, it's up to the end-user to poll
//! [`LiquidityManager::get_and_clear_pending_events`] to receive events.
//!
//! [`LiquidityManager::get_and_clear_pending_events`]: crate::LiquidityManager::get_and_clear_pending_events

/// An event which you should probably take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LiquidityEvent {
	/// An LSPS0 client event.
	LSPS0Client(crate::lightning_liquidity::lsps0::event::LSPS0ClientEvent),
	/// An LSPS1 (Channel Request) client event.
	LSPS1Client(crate::lightning_liquidity::lsps1::event::LSPS1ClientEvent),
	/// An LSPS1 (Channel Request) server event.
	LSPS1Service(crate::lightning_liquidity::lsps1::event::LSPS1ServiceEvent),
	/// An LSPS2 (JIT Channel) client event.
	LSPS2Client(crate::lightning_liquidity::lsps2::event::LSPS2ClientEvent),
	/// An LSPS2 (JIT Channel) server event.
	LSPS2Service(crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent),
	/// An LSPS5 (Webhook) client event.
	LSPS5Client(crate::lightning_liquidity::lsps5::event::LSPS5ClientEvent),
	/// An LSPS5 (Webhook) server event.
	LSPS5Service(crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent),
}
impl LiquidityEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::events::LiquidityEvent) -> Self {
		match native {
			lightning_liquidity::events::LiquidityEvent::LSPS0Client(orig_a, ..) => LiquidityEvent::LSPS0Client(crate::lightning_liquidity::lsps0::event::LSPS0ClientEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS1Client(orig_a, ..) => LiquidityEvent::LSPS1Client(crate::lightning_liquidity::lsps1::event::LSPS1ClientEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS1Service(orig_a, ..) => LiquidityEvent::LSPS1Service(crate::lightning_liquidity::lsps1::event::LSPS1ServiceEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS2Client(orig_a, ..) => LiquidityEvent::LSPS2Client(crate::lightning_liquidity::lsps2::event::LSPS2ClientEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS2Service(orig_a, ..) => LiquidityEvent::LSPS2Service(crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS5Client(orig_a, ..) => LiquidityEvent::LSPS5Client(crate::lightning_liquidity::lsps5::event::LSPS5ClientEvent::from_native(orig_a)),
			lightning_liquidity::events::LiquidityEvent::LSPS5Service(orig_a, ..) => LiquidityEvent::LSPS5Service(crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LiquidityEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::events::LiquidityEvent {
		match self {
			LiquidityEvent::LSPS0Client(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS0Client(orig_a.into_native()),
			LiquidityEvent::LSPS1Client(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS1Client(orig_a.into_native()),
			LiquidityEvent::LSPS1Service(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS1Service(orig_a.into_native()),
			LiquidityEvent::LSPS2Client(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS2Client(orig_a.into_native()),
			LiquidityEvent::LSPS2Service(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS2Service(orig_a.into_native()),
			LiquidityEvent::LSPS5Client(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS5Client(orig_a.into_native()),
			LiquidityEvent::LSPS5Service(orig_a) => lightning_liquidity::events::LiquidityEvent::LSPS5Service(orig_a.into_native()),
		}
	}
}

/// Constructs a LiquidityEvent from a LSPS0ClientEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps0_client_event(value: crate::lightning_liquidity::lsps0::event::LSPS0ClientEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS1ClientEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps1_client_event(value: crate::lightning_liquidity::lsps1::event::LSPS1ClientEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS1ServiceEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps1_service_event(value: crate::lightning_liquidity::lsps1::event::LSPS1ServiceEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS2ClientEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps2_client_event(value: crate::lightning_liquidity::lsps2::event::LSPS2ClientEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS2ServiceEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps2_service_event(value: crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS5ClientEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps5_client_event(value: crate::lightning_liquidity::lsps5::event::LSPS5ClientEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// Constructs a LiquidityEvent from a LSPS5ServiceEvent
#[uniffi::export]
pub fn liquidity_event_from_lsps5_service_event(value: crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent) -> crate::lightning_liquidity::events::LiquidityEvent {
	crate::lightning_liquidity::events::LiquidityEvent::from_native(&lightning_liquidity::events::LiquidityEvent::from(value.into_native()))
}

/// The maximum queue size we allow before starting to drop events.
///
/// (The native constant `lightning_liquidity::events::MAX_EVENT_QUEUE_SIZE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_event_queue_size() -> u64 {
	let mut ret = lightning_liquidity::events::MAX_EVENT_QUEUE_SIZE;
	ret as u64
}
