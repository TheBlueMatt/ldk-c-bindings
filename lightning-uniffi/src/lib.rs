// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Multi-language bindings to the LDK, exported via uniffi.
//!
//! # Object lifetimes and reference cycles
//!
//! Every object of these bindings refers to a native object, and native objects are shared: one is
//! kept alive by every foreign-language object referring to it (each call returning it makes a new
//! one) and by every native object holding it, and is freed when the last of them has released it.
//! A foreign-language object releases the native one when it is freed itself - collected, or
//! destroyed explicitly where the language has that, as with Kotlin's `destroy()`/`close()`. That
//! does not free a native object which native code still holds, and such an object goes on working:
//! the application need not hold on to anything it has passed to native code.
//!
//! The same goes for the implementations of traits written in a foreign language. Whatever was
//! given an implementation (wrapped in its `Any{Trait}` handle) keeps it alive for as long as it
//! holds it, whether or not the application still refers to it: a `ChainMonitor` its `Persist`, a
//! `PeerManager` the socket descriptors of its connected peers. The constructors, setters and
//! methods which keep what they are passed say so in their documentation; everything else only uses
//! an implementation for the duration of the call.
//!
//! **Cycles are never freed.** An implementation which keeps alive - directly, through other
//! objects, or through one of their handles - an object which holds that implementation forms a
//! cycle through native memory, which no garbage collector sees: neither is ever freed, nor is
//! anything either of them holds. A `Persist` implementation with a reference to the `ChainMonitor`
//! it persists for (to call `channel_monitor_updated`), a socket with a reference to the
//! `PeerManager` it delivers data to, or an event handler with a reference to the
//! `BackgroundProcessor` it was given to (usually through an application object which has
//! everything; the processor's thread then never stops) keeps most of a node alive after the
//! application has dropped all of it. What makes a cycle is the object holding the implementation:
//! an event handler which holds only the `ChannelManager` forms none, as nothing the
//! `ChannelManager` holds leads back to the handler.
//!
//! The shortest cycle is an implementation which stores a handle of itself (`val handle =
//! AnySocketDescriptor(this)`). Make handles where they are passed instead (or keep one in a weak
//! reference, and make a new one when that is empty): they are cheap, and all handles of one
//! implementation are the same implementation to native code (compared by the implementation's own
//! `eq`/`hash` where the trait has them).
//!
//! **Hold weakly in the implementation, strongly in the application - the same object.** The way to
//! avoid a cycle is the language's own weak reference (`WeakReference` in Kotlin and Java, `weak
//! var` in Swift, `weakref.ref` in Python): the implementation holds a weak reference to the
//! foreign-language object it needs, and the application holds that very object for as long as the
//! node runs. When the application drops its objects, everything is freed.
//!
//! ```kotlin
//! class NodePersister : Persist {
//!     // (`var chainMonitor: ChainMonitor?` would be the cycle: the ChainMonitor keeps this
//!     // persister alive, and this persister would keep the ChainMonitor alive.)
//!     var chainMonitor: WeakReference<ChainMonitor>? = null
//!
//!     // Called once an update which was reported as in progress is safely stored
//!     fun stored(channelId: ChannelId, updateId: ULong) {
//!         chainMonitor?.get()?.channelMonitorUpdated(channelId, updateId)
//!     }
//!     // ... persistNewChannel, updatePersistedChannel, ...
//! }
//!
//! class Node(broadcaster: AnyBroadcasterInterface, logger: AnyLogger, fees: AnyFeeEstimator,
//!         keys: KeysManager) {
//!     private val persister = NodePersister()
//!     // Held here for as long as the node runs: the very object the persister refers to weakly
//!     val chainMonitor = ChainMonitor(null, broadcaster, logger, fees, AnyPersist(persister),
//!         keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)
//!     init { persister.chainMonitor = WeakReference(chainMonitor) }
//! }
//! ```
//!
//! The weak reference is to that one foreign-language object, not to the native object behind it.
//! If the application does not keep the very object the weak reference points at - keeping, say,
//! only the `ChannelManager`, which holds the `ChainMonitor` natively - the weak reference is
//! cleared while the native object is still in use (at once where objects are reference counted, at
//! some later collection otherwise), and what the implementation does through it silently stops
//! happening. A `Persist` implementation which completes its writes later then still receives every
//! update but can report none as complete: the channel stays paused without any error - payments
//! simply never leave - and nothing can complete the update afterwards, as no call returns a
//! `ChainMonitor` object again. An implementation which finds its weak reference empty should fail
//! loudly rather than skip the call. An object received as an argument of a callback or returned
//! from a call is a new foreign-language object each time, so a weak reference to one of those does
//! not last either.
//!
//! **Or release at shutdown.** A cycle is also gone once the implementation releases what it holds:
//! clears its reference, or destroys the object where the language has that. To shut down a node
//! whose implementations hold its objects: stop the `BackgroundProcessor` (which joins its thread,
//! after which native code calls implementations only from within calls the application makes),
//! disconnect the peers (a `PeerManager` releases a socket descriptor when its peer is
//! disconnected), then have every implementation release the objects it holds.
#![allow(unknown_lints)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_mut)]
#![allow(unused_parens)]
#![allow(unused_unsafe)]
#![allow(unused_braces)]
#![allow(dead_code)]

uniffi::setup_scaffolding!("ldk");

// None of the error types foreign trait implementations raise converts uniffi's
// UnexpectedUniFFICallbackError: an unexpected exception thrown by a foreign implementation
// (anything but the method's declared error type, including a return value of the wrong type)
// is a bug in that implementation, which uniffi turns into a panic inside the native call
// rather than being passed off as some error the native code would then handle.

/// The error of native APIs which fail with the unit type `()`, carrying no information beyond
/// the failure itself (eg `Features::set_required_feature_bit`, or `NodeSigner::sign_invoice` when
/// a signer is unavailable). It is raised, rather than the result being made Option-al, so that
/// failure can no more be ignored than a native `Result` can; foreign implementations of such
/// trait methods raise it to fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum UnitError {
	/// The failure, mirroring the native `Err(())`
	Unit,
}
impl core::fmt::Display for UnitError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result { f.write_str("()") }
}
impl std::error::Error for UnitError {}

/// The error of native APIs which fail with a bare message (a `&'static str` or `String`)
/// rather than a structured error type, eg `Router::find_route` and `build_route_from_hops`.
/// Foreign implementations of such trait methods raise it (the message is then interned,
/// see `intern_static_str`, where the native signature requires a static str).
#[derive(Clone, Debug, uniffi::Error)]
pub enum StrError {
	/// The error, carrying its message
	Str {
		/// The error message
		msg: String,
	},
}
impl core::fmt::Display for StrError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		match self { StrError::Str { msg } => f.write_str(msg) }
	}
}
impl std::error::Error for StrError {}

/// A secp256k1 error, mirroring `bitcoin::secp256k1::Error` (as raised by eg `NodeId::as_pubkey`
/// and `recover_pk`, and carried by eg `Bolt11ParseError::MalformedSignature`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum Secp256k1Error {
	/// The native `IncorrectSignature` error
	IncorrectSignature,
	/// The native `InvalidMessage` error
	InvalidMessage,
	/// The native `InvalidPublicKey` error
	InvalidPublicKey,
	/// The native `InvalidSignature` error
	InvalidSignature,
	/// The native `InvalidSecretKey` error
	InvalidSecretKey,
	/// The native `InvalidSharedSecret` error
	InvalidSharedSecret,
	/// The native `InvalidRecoveryId` error
	InvalidRecoveryId,
	/// The native `InvalidTweak` error
	InvalidTweak,
	/// The native `NotEnoughMemory` error
	NotEnoughMemory,
	/// The native `InvalidPublicKeySum` error
	InvalidPublicKeySum,
	/// The native `InvalidParityValue` error (whose invalid value, which is not readable, is not carried)
	InvalidParityValue,
	/// The native `InvalidEllSwift` error
	InvalidEllSwift,
}
impl Secp256k1Error {
	#[allow(unused)]
	pub(crate) fn from_native(native: &bitcoin::secp256k1::Error) -> Self {
		match native {
			bitcoin::secp256k1::Error::IncorrectSignature => Secp256k1Error::IncorrectSignature,
			bitcoin::secp256k1::Error::InvalidMessage => Secp256k1Error::InvalidMessage,
			bitcoin::secp256k1::Error::InvalidPublicKey => Secp256k1Error::InvalidPublicKey,
			bitcoin::secp256k1::Error::InvalidSignature => Secp256k1Error::InvalidSignature,
			bitcoin::secp256k1::Error::InvalidSecretKey => Secp256k1Error::InvalidSecretKey,
			bitcoin::secp256k1::Error::InvalidSharedSecret => Secp256k1Error::InvalidSharedSecret,
			bitcoin::secp256k1::Error::InvalidRecoveryId => Secp256k1Error::InvalidRecoveryId,
			bitcoin::secp256k1::Error::InvalidTweak => Secp256k1Error::InvalidTweak,
			bitcoin::secp256k1::Error::NotEnoughMemory => Secp256k1Error::NotEnoughMemory,
			bitcoin::secp256k1::Error::InvalidPublicKeySum => Secp256k1Error::InvalidPublicKeySum,
			bitcoin::secp256k1::Error::InvalidParityValue(..) => Secp256k1Error::InvalidParityValue,
			bitcoin::secp256k1::Error::InvalidEllSwift => Secp256k1Error::InvalidEllSwift,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> bitcoin::secp256k1::Error {
		match self {
			Secp256k1Error::IncorrectSignature => bitcoin::secp256k1::Error::IncorrectSignature,
			Secp256k1Error::InvalidMessage => bitcoin::secp256k1::Error::InvalidMessage,
			Secp256k1Error::InvalidPublicKey => bitcoin::secp256k1::Error::InvalidPublicKey,
			Secp256k1Error::InvalidSignature => bitcoin::secp256k1::Error::InvalidSignature,
			Secp256k1Error::InvalidSecretKey => bitcoin::secp256k1::Error::InvalidSecretKey,
			Secp256k1Error::InvalidSharedSecret => bitcoin::secp256k1::Error::InvalidSharedSecret,
			Secp256k1Error::InvalidRecoveryId => bitcoin::secp256k1::Error::InvalidRecoveryId,
			Secp256k1Error::InvalidTweak => bitcoin::secp256k1::Error::InvalidTweak,
			Secp256k1Error::NotEnoughMemory => bitcoin::secp256k1::Error::NotEnoughMemory,
			Secp256k1Error::InvalidPublicKeySum => bitcoin::secp256k1::Error::InvalidPublicKeySum,
			Secp256k1Error::InvalidParityValue => bitcoin::secp256k1::Error::InvalidParityValue(bitcoin::secp256k1::Parity::from_i32(2).expect_err("2 is not a parity")),
			Secp256k1Error::InvalidEllSwift => bitcoin::secp256k1::Error::InvalidEllSwift,
		}
	}
}
impl core::fmt::Display for Secp256k1Error {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(self, f)
	}
}
impl std::error::Error for Secp256k1Error {}

/// The kind of an I/O error, mirroring `std::io::ErrorKind` (as re-exported by `lightning::io`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum IoErrorKind {
	NotFound,
	PermissionDenied,
	ConnectionRefused,
	ConnectionReset,
	ConnectionAborted,
	NotConnected,
	AddrInUse,
	AddrNotAvailable,
	BrokenPipe,
	AlreadyExists,
	WouldBlock,
	InvalidInput,
	InvalidData,
	TimedOut,
	WriteZero,
	Interrupted,
	UnexpectedEof,
	Other,
}
impl IoErrorKind {
	#[allow(unused)]
	pub(crate) fn from_native(native: &::lightning::io::ErrorKind) -> Self {
		match *native {
			::lightning::io::ErrorKind::NotFound => IoErrorKind::NotFound,
			::lightning::io::ErrorKind::PermissionDenied => IoErrorKind::PermissionDenied,
			::lightning::io::ErrorKind::ConnectionRefused => IoErrorKind::ConnectionRefused,
			::lightning::io::ErrorKind::ConnectionReset => IoErrorKind::ConnectionReset,
			::lightning::io::ErrorKind::ConnectionAborted => IoErrorKind::ConnectionAborted,
			::lightning::io::ErrorKind::NotConnected => IoErrorKind::NotConnected,
			::lightning::io::ErrorKind::AddrInUse => IoErrorKind::AddrInUse,
			::lightning::io::ErrorKind::AddrNotAvailable => IoErrorKind::AddrNotAvailable,
			::lightning::io::ErrorKind::BrokenPipe => IoErrorKind::BrokenPipe,
			::lightning::io::ErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
			::lightning::io::ErrorKind::WouldBlock => IoErrorKind::WouldBlock,
			::lightning::io::ErrorKind::InvalidInput => IoErrorKind::InvalidInput,
			::lightning::io::ErrorKind::InvalidData => IoErrorKind::InvalidData,
			::lightning::io::ErrorKind::TimedOut => IoErrorKind::TimedOut,
			::lightning::io::ErrorKind::WriteZero => IoErrorKind::WriteZero,
			::lightning::io::ErrorKind::Interrupted => IoErrorKind::Interrupted,
			::lightning::io::ErrorKind::UnexpectedEof => IoErrorKind::UnexpectedEof,
			::lightning::io::ErrorKind::Other => IoErrorKind::Other,
			#[allow(unreachable_patterns)]
			_ => IoErrorKind::Other,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_std(native: std::io::ErrorKind) -> Self {
		match native {
			std::io::ErrorKind::NotFound => IoErrorKind::NotFound,
			std::io::ErrorKind::PermissionDenied => IoErrorKind::PermissionDenied,
			std::io::ErrorKind::ConnectionRefused => IoErrorKind::ConnectionRefused,
			std::io::ErrorKind::ConnectionReset => IoErrorKind::ConnectionReset,
			std::io::ErrorKind::ConnectionAborted => IoErrorKind::ConnectionAborted,
			std::io::ErrorKind::NotConnected => IoErrorKind::NotConnected,
			std::io::ErrorKind::AddrInUse => IoErrorKind::AddrInUse,
			std::io::ErrorKind::AddrNotAvailable => IoErrorKind::AddrNotAvailable,
			std::io::ErrorKind::BrokenPipe => IoErrorKind::BrokenPipe,
			std::io::ErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
			std::io::ErrorKind::WouldBlock => IoErrorKind::WouldBlock,
			std::io::ErrorKind::InvalidInput => IoErrorKind::InvalidInput,
			std::io::ErrorKind::InvalidData => IoErrorKind::InvalidData,
			std::io::ErrorKind::TimedOut => IoErrorKind::TimedOut,
			std::io::ErrorKind::WriteZero => IoErrorKind::WriteZero,
			std::io::ErrorKind::Interrupted => IoErrorKind::Interrupted,
			std::io::ErrorKind::UnexpectedEof => IoErrorKind::UnexpectedEof,
			std::io::ErrorKind::Other => IoErrorKind::Other,
			_ => IoErrorKind::Other,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> ::lightning::io::ErrorKind {
		match self {
			IoErrorKind::NotFound => ::lightning::io::ErrorKind::NotFound,
			IoErrorKind::PermissionDenied => ::lightning::io::ErrorKind::PermissionDenied,
			IoErrorKind::ConnectionRefused => ::lightning::io::ErrorKind::ConnectionRefused,
			IoErrorKind::ConnectionReset => ::lightning::io::ErrorKind::ConnectionReset,
			IoErrorKind::ConnectionAborted => ::lightning::io::ErrorKind::ConnectionAborted,
			IoErrorKind::NotConnected => ::lightning::io::ErrorKind::NotConnected,
			IoErrorKind::AddrInUse => ::lightning::io::ErrorKind::AddrInUse,
			IoErrorKind::AddrNotAvailable => ::lightning::io::ErrorKind::AddrNotAvailable,
			IoErrorKind::BrokenPipe => ::lightning::io::ErrorKind::BrokenPipe,
			IoErrorKind::AlreadyExists => ::lightning::io::ErrorKind::AlreadyExists,
			IoErrorKind::WouldBlock => ::lightning::io::ErrorKind::WouldBlock,
			IoErrorKind::InvalidInput => ::lightning::io::ErrorKind::InvalidInput,
			IoErrorKind::InvalidData => ::lightning::io::ErrorKind::InvalidData,
			IoErrorKind::TimedOut => ::lightning::io::ErrorKind::TimedOut,
			IoErrorKind::WriteZero => ::lightning::io::ErrorKind::WriteZero,
			IoErrorKind::Interrupted => ::lightning::io::ErrorKind::Interrupted,
			IoErrorKind::UnexpectedEof => ::lightning::io::ErrorKind::UnexpectedEof,
			IoErrorKind::Other => ::lightning::io::ErrorKind::Other,
		}
	}
}

/// An I/O error, as raised by (and expected from, eg in `KVStoreSync` implementations - which
/// must raise `NotFound` for missing keys) I/O-performing APIs. One variant per error kind
/// (see [`IoErrorKind`]), each carrying the error's message.
#[derive(Clone, Debug, uniffi::Error)]
pub enum IoError {
	/// An error of kind `NotFound`
	NotFound {
		/// The error's message
		msg: String,
	},
	/// An error of kind `PermissionDenied`
	PermissionDenied {
		/// The error's message
		msg: String,
	},
	/// An error of kind `ConnectionRefused`
	ConnectionRefused {
		/// The error's message
		msg: String,
	},
	/// An error of kind `ConnectionReset`
	ConnectionReset {
		/// The error's message
		msg: String,
	},
	/// An error of kind `ConnectionAborted`
	ConnectionAborted {
		/// The error's message
		msg: String,
	},
	/// An error of kind `NotConnected`
	NotConnected {
		/// The error's message
		msg: String,
	},
	/// An error of kind `AddrInUse`
	AddrInUse {
		/// The error's message
		msg: String,
	},
	/// An error of kind `AddrNotAvailable`
	AddrNotAvailable {
		/// The error's message
		msg: String,
	},
	/// An error of kind `BrokenPipe`
	BrokenPipe {
		/// The error's message
		msg: String,
	},
	/// An error of kind `AlreadyExists`
	AlreadyExists {
		/// The error's message
		msg: String,
	},
	/// An error of kind `WouldBlock`
	WouldBlock {
		/// The error's message
		msg: String,
	},
	/// An error of kind `InvalidInput`
	InvalidInput {
		/// The error's message
		msg: String,
	},
	/// An error of kind `InvalidData`
	InvalidData {
		/// The error's message
		msg: String,
	},
	/// An error of kind `TimedOut`
	TimedOut {
		/// The error's message
		msg: String,
	},
	/// An error of kind `WriteZero`
	WriteZero {
		/// The error's message
		msg: String,
	},
	/// An error of kind `Interrupted`
	Interrupted {
		/// The error's message
		msg: String,
	},
	/// An error of kind `UnexpectedEof`
	UnexpectedEof {
		/// The error's message
		msg: String,
	},
	/// An error of kind `Other`
	Other {
		/// The error's message
		msg: String,
	},
}
/// The native I/O error types mirrored by [`IoError`]
pub(crate) trait IoErrorLike {
	fn io_kind(&self) -> IoErrorKind;
	fn io_msg(&self) -> String;
}
impl IoErrorLike for ::lightning::io::Error {
	fn io_kind(&self) -> IoErrorKind { IoErrorKind::from_native(&self.kind()) }
	fn io_msg(&self) -> String { format!("{}", self) }
}
impl IoErrorLike for std::io::Error {
	fn io_kind(&self) -> IoErrorKind { IoErrorKind::from_std(self.kind()) }
	fn io_msg(&self) -> String { format!("{}", self) }
}
impl IoError {
	#[allow(unused)]
	pub(crate) fn from_native<E: IoErrorLike>(native: &E) -> Self {
		let msg = native.io_msg();
		match native.io_kind() {
			IoErrorKind::NotFound => IoError::NotFound { msg },
			IoErrorKind::PermissionDenied => IoError::PermissionDenied { msg },
			IoErrorKind::ConnectionRefused => IoError::ConnectionRefused { msg },
			IoErrorKind::ConnectionReset => IoError::ConnectionReset { msg },
			IoErrorKind::ConnectionAborted => IoError::ConnectionAborted { msg },
			IoErrorKind::NotConnected => IoError::NotConnected { msg },
			IoErrorKind::AddrInUse => IoError::AddrInUse { msg },
			IoErrorKind::AddrNotAvailable => IoError::AddrNotAvailable { msg },
			IoErrorKind::BrokenPipe => IoError::BrokenPipe { msg },
			IoErrorKind::AlreadyExists => IoError::AlreadyExists { msg },
			IoErrorKind::WouldBlock => IoError::WouldBlock { msg },
			IoErrorKind::InvalidInput => IoError::InvalidInput { msg },
			IoErrorKind::InvalidData => IoError::InvalidData { msg },
			IoErrorKind::TimedOut => IoError::TimedOut { msg },
			IoErrorKind::WriteZero => IoError::WriteZero { msg },
			IoErrorKind::Interrupted => IoError::Interrupted { msg },
			IoErrorKind::UnexpectedEof => IoError::UnexpectedEof { msg },
			IoErrorKind::Other => IoError::Other { msg },
		}
	}
	/// The error's kind
	pub fn kind(&self) -> IoErrorKind {
		match self {
			IoError::NotFound { .. } => IoErrorKind::NotFound,
			IoError::PermissionDenied { .. } => IoErrorKind::PermissionDenied,
			IoError::ConnectionRefused { .. } => IoErrorKind::ConnectionRefused,
			IoError::ConnectionReset { .. } => IoErrorKind::ConnectionReset,
			IoError::ConnectionAborted { .. } => IoErrorKind::ConnectionAborted,
			IoError::NotConnected { .. } => IoErrorKind::NotConnected,
			IoError::AddrInUse { .. } => IoErrorKind::AddrInUse,
			IoError::AddrNotAvailable { .. } => IoErrorKind::AddrNotAvailable,
			IoError::BrokenPipe { .. } => IoErrorKind::BrokenPipe,
			IoError::AlreadyExists { .. } => IoErrorKind::AlreadyExists,
			IoError::WouldBlock { .. } => IoErrorKind::WouldBlock,
			IoError::InvalidInput { .. } => IoErrorKind::InvalidInput,
			IoError::InvalidData { .. } => IoErrorKind::InvalidData,
			IoError::TimedOut { .. } => IoErrorKind::TimedOut,
			IoError::WriteZero { .. } => IoErrorKind::WriteZero,
			IoError::Interrupted { .. } => IoErrorKind::Interrupted,
			IoError::UnexpectedEof { .. } => IoErrorKind::UnexpectedEof,
			IoError::Other { .. } => IoErrorKind::Other,
		}
	}
	/// The error's message
	pub fn msg(&self) -> &str {
		match self {
			IoError::NotFound { msg } => msg,
			IoError::PermissionDenied { msg } => msg,
			IoError::ConnectionRefused { msg } => msg,
			IoError::ConnectionReset { msg } => msg,
			IoError::ConnectionAborted { msg } => msg,
			IoError::NotConnected { msg } => msg,
			IoError::AddrInUse { msg } => msg,
			IoError::AddrNotAvailable { msg } => msg,
			IoError::BrokenPipe { msg } => msg,
			IoError::AlreadyExists { msg } => msg,
			IoError::WouldBlock { msg } => msg,
			IoError::InvalidInput { msg } => msg,
			IoError::InvalidData { msg } => msg,
			IoError::TimedOut { msg } => msg,
			IoError::WriteZero { msg } => msg,
			IoError::Interrupted { msg } => msg,
			IoError::UnexpectedEof { msg } => msg,
			IoError::Other { msg } => msg,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> ::lightning::io::Error {
		::lightning::io::Error::new(self.kind().into_native(), self.msg().to_owned())
	}
}
impl core::fmt::Display for IoError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		write!(f, "{:?}: {}", self.kind(), self.msg())
	}
}
impl std::error::Error for IoError {}

/// Interns the strings foreign code provides where the native API requires a `&'static str`
/// (the error messages returned by foreign implementations of Router::find_route, values of
/// fields like Record::file), so that repeated strings do not leak: each distinct string is
/// leaked once, up to a cap after which a fixed string is returned instead.
pub(crate) fn intern_static_str(msg: String) -> &'static str {
	static INTERNED: std::sync::Mutex<Option<std::collections::HashSet<&'static str>>> = std::sync::Mutex::new(None);
	let mut interned = INTERNED.lock().unwrap();
	let interned = interned.get_or_insert_with(std::collections::HashSet::new);
	if let Some(existing) = interned.get(&msg[..]) { return existing; }
	if interned.len() >= 1024 { return "(too many distinct static strings to retain)"; }
	let leaked: &'static str = Box::leak(msg.into_boxed_str());
	interned.insert(leaked);
	leaked
}

/// Names a native lifetime-bound guard type (eg `TrustedCommitmentTransaction<'a>`) at any
/// lifetime, so that [`OwnedGuard`] can be generic over guard types. Implemented by a marker
/// type next to each view object. (A guard type with several lifetime parameters is named with
/// all of them set to the one lifetime.)
pub(crate) trait GuardLifetime: 'static {
	/// The native guard, borrowing for `'a`
	type Guard<'a>;
	/// Shortens the lifetime a guard claims to borrow for. Every implementation's body is just
	/// `guard`, which only compiles if the guard type is covariant in its lifetime (ie if
	/// shortening it is sound), so no guard for which it is not can be put in an [`OwnedGuard`].
	fn shorten<'s, 'a>(guard: &'s Self::Guard<'static>) -> &'s Self::Guard<'a>;
}

/// A native lifetime-bound guard (eg the `TrustedCommitmentTransaction<'_>` returned by
/// `CommitmentTransaction::trust`, or an offer builder borrowing its `ChannelManager`'s signing
/// context) stored alongside a share of the native value it borrows from, which is what a view
/// object holds.
///
/// The guard's real lifetime - "for as long as `owner` is alive" - cannot be written down, so
/// it is stored as `'static` and never handed out as that. All the `unsafe` this takes is the
/// one line in [`Self::try_new`]; the comment there is the argument for why it is sound, and
/// every other function here is safe code which that argument covers.
pub(crate) struct OwnedGuard<G: GuardLifetime> {
	// NOTE: `guard` must stay declared before `owner`: fields are dropped in declaration order,
	// and the guard borrows from the owner.
	guard: G::Guard<'static>,
	/// The object the guard borrows from, of whichever type (nothing is ever done with it but to
	/// drop it), or None for a guard which really is `'static` (see [`Self::unowned`])
	owner: Option<std::sync::Arc<dyn Send + Sync>>,
}

impl<G: GuardLifetime> OwnedGuard<G> {
	/// Runs `make` (once) against the given owner, storing the guard it returns next to the
	/// owner it borrows from. Whatever else `make` returns (alongside the guard, or instead of
	/// one) is handed back as is; as `X` and `E` are chosen by the caller outside of the
	/// borrow's lifetime, neither can borrow from the owner.
	pub(crate) fn try_new<O: Send + Sync + 'static, X, E>(
		owner: std::sync::Arc<O>, make: impl for<'a> FnOnce(&'a O) -> Result<(G::Guard<'a>, X), E>,
	) -> Result<(Self, X), E> {
		// SAFETY: this extends the borrow of the owner's value (and with it the lifetime of the
		// guard `make` derives from it) beyond what the compiler can check, to `'static`. That is
		// sound because the reference never outlives, and never sees a change to, what it points
		// at, and because the made-up `'static` never becomes visible:
		//  * The value lives in the heap allocation of `owner`, an `Arc` which is stored in
		//    `Self` right next to the guard, is never taken back out of it or replaced while the
		//    guard (or anything made from it) is around, and is dropped after the guard (field
		//    order above; `consume` and `try_map`, which take `Self` apart, keep it until the
		//    guard has been dealt with). Moving the `Arc` (into `Self`, or `Self` around), or
		//    forgetting its concrete type, does not move the value. If `make` fails or panics, no
		//    guard exists by the time `owner` is dropped at the end of this function, as `E` and
		//    `X` cannot borrow (see above).
		//  * The value is not mutated while it is borrowed here: an `Arc` only ever hands out
		//    shared references, `Arc::get_mut` is never called on `self.owner` (the field is
		//    private to this type, which does not call it), and `Arc::get_mut`/`Arc::make_mut`
		//    on anyone else's clone of the `Arc` find it shared for as long as `self.owner`
		//    exists and thus refuse or copy the value instead (this is how the objects views
		//    borrow from are mutated, see their `inner` field). Interior mutability inside the
		//    value is as visible through the extended borrow as through any shared reference.
		//  * No code outside of this function ever sees the lifetime `'static` on the guard or on
		//    anything borrowed through it. `make` must work for every lifetime (`for<'a>`), so it
		//    cannot tell that it was given `'static` and cannot stash the reference or the guard
		//    anywhere outliving its call. Afterwards the guard is only handed out
		//     - by `get`, as a shared reference at a lifetime no longer than the borrow of `self`
		//       (see there), which is sound as the guard is covariant (see `shorten`) and nothing
		//       can be stored through a shared reference to it, and
		//     - by `with_mut`, `consume`, `try_map` and `derive`, mutably, by value or to be
		//       copied, to a closure which must likewise work for every lifetime the guard could
		//       have (see `with_mut`); a guard `derive` makes is held with a share of the same
		//       owner.
		let owner_ref: &'static O = unsafe { &*std::sync::Arc::as_ptr(&owner) };
		let (guard, extra) = make(owner_ref)?;
		Ok((Self { guard, owner: Some(owner) }, extra))
	}

	/// Holds a guard which borrows from nothing that could go away, for a view built by one of
	/// the guard type's own constructors rather than by a method of the object it borrows from.
	/// The guard is taken at `'static` - which, here, it really is: the compiler checks every
	/// reference it was built from at the call site - so there is no owner to keep alive.
	pub(crate) fn unowned(guard: G::Guard<'static>) -> Self {
		Self { guard, owner: None }
	}

	/// The native guard, claiming to borrow only for as long as `self` is borrowed (rather than
	/// the `'static` it is stored as): references obtained through it cannot outlive that borrow
	/// of `self`, during which neither the guard nor the owner can be dropped, so callers convert
	/// whatever they return from them into owned values first.
	pub(crate) fn get<'a>(&'a self) -> &'a G::Guard<'a> {
		G::shorten(&self.guard)
	}

	/// Lends the native guard out mutably, for the methods taking it as `&mut self`.
	///
	/// A mutable reference cannot be handed out the way `get` hands out a shared one: through a
	/// `&mut Guard<'short>` the caller could store a reference which only lives for `'short` in a
	/// guard which lives on. Instead the guard is passed to a closure which must compile for
	/// *every* lifetime `'a` the guard might have (`for<'a>`), and so with none it can name:
	///  * Whatever `access` stores in the guard has to be valid for that unknown `'a`. Only two
	///    kinds of things are: `'static` data, and what it got out of the guard itself (which
	///    borrows from the owner, like the guard did before). A reference to anything
	///    shorter-lived - a local of the caller, a temporary made for the call - does not
	///    type-check, as the compiler cannot show it to outlive `'a`.
	///  * Nothing borrowed from the guard can leave the closure: `R` is chosen by the caller
	///    outside of the `for<'a>`, so cannot mention `'a`, and neither can the type of anything
	///    the closure captured. The caller thus converts what the native method returns into
	///    owned values inside the closure.
	/// The stored `'static` is therefore as invisible to `access` as it was to `make`, and the
	/// guard still borrows from nothing but the owner (or `'static` data) afterwards - which is
	/// all that `try_new`'s argument needs. There is no `unsafe` here: the body is an ordinary
	/// call of `access` at `'a = 'static`.
	pub(crate) fn with_mut<R>(&mut self, access: impl for<'a> FnOnce(&mut G::Guard<'a>) -> R) -> R {
		access(&mut self.guard)
	}

	/// Hands the native guard over by value, for the methods consuming it (`self`), dropping the
	/// owner once `access` is done with the guard. `access` must again work for every lifetime
	/// (see `with_mut`), so it can neither keep the guard, nor return anything borrowing from
	/// it or from the owner.
	pub(crate) fn consume<R>(self, access: impl for<'a> FnOnce(G::Guard<'a>) -> R) -> R {
		// (The guard is moved into `access`, so it is gone by the time `owner` is dropped: below,
		// or - if `access` panics - when the unwinding gets from `access` back to here)
		let Self { guard, owner } = self;
		let res = access(guard);
		drop(owner);
		res
	}

	/// Replaces the native guard by what `map` makes of it, for the methods consuming the guard
	/// and returning a new one (`self -> Self`). The new guard has the lifetime of the old one,
	/// whatever that is (see `with_mut`), so it borrows from the same owner (or from `'static`
	/// data) and is stored next to it again. If `map` fails the guard is gone, and the owner
	/// with it. (The second, empty argument of `map` only serves to name the lifetime: a
	/// closure's return type may only mention a lifetime which one of its argument types pins
	/// down, which a projection like `G::Guard<'a>` does not count as doing.)
	pub(crate) fn try_map<E>(
		self, map: impl for<'a> FnOnce(G::Guard<'a>, core::marker::PhantomData<&'a ()>) -> Result<G::Guard<'a>, E>,
	) -> Result<Self, E> {
		// (As in `consume`, the owner outlives whatever `map` does with the guard)
		let Self { guard, owner } = self;
		let guard = map(guard, core::marker::PhantomData)?;
		Ok(Self { guard, owner })
	}

	/// Makes a second, independent holder out of this one, for copying a view (`clone`): `make`
	/// is lent the guard and returns a new one of the same lifetime, whatever that is (see
	/// `with_mut`, and `try_map` on the empty argument). The new guard thus borrows from the
	/// same owner as this one (or from `'static` data), and is stored next to a share of its own
	/// of that owner.
	pub(crate) fn derive(
		&self, make: impl for<'a> FnOnce(&G::Guard<'a>, core::marker::PhantomData<&'a ()>) -> G::Guard<'a>,
	) -> Self {
		let guard = make(&self.guard, core::marker::PhantomData);
		Self { guard, owner: self.owner.clone() }
	}
}

/// Like `Arc::make_mut`, for a value which is not `Clone` but which `copy` can make a copy of:
/// if anything else (a view, see [`OwnedGuard`]) shares the value, the `Arc` is pointed at a copy,
/// which is then the caller's alone to change.
pub(crate) fn make_mut_with<T>(arc: &mut std::sync::Arc<T>, copy: impl FnOnce(&T) -> T) -> &mut T {
	if std::sync::Arc::get_mut(arc).is_none() {
		let copied = copy(&**arc);
		*arc = std::sync::Arc::new(copied);
	}
	std::sync::Arc::get_mut(arc).expect("nothing else can share an Arc which was just created or found to be unshared")
}

/// Takes the write lock of an object which views borrow from but whose value cannot be copied,
/// for changing that value in place - which takes the value being the object's alone. If a view
/// (or builder) borrowing from it is still alive this panics, having released the lock again so
/// that it is not poisoned and the object stays usable. While the returned guard is held nothing
/// can start sharing the value: that takes the lock.
pub(crate) fn write_unshared<'a, T>(lock: &'a std::sync::RwLock<std::sync::Arc<T>>, what: &str) -> UnsharedWrite<'a, T> {
	let mut guard = lock.write().unwrap();
	if std::sync::Arc::get_mut(&mut *guard).is_none() {
		drop(guard);
		panic!("{} cannot be changed while an object borrowing from it (a view or builder which one of its methods returned) is alive: free that first", what);
	}
	UnsharedWrite(guard)
}
/// The write guard [`write_unshared`] returns, dereferencing to the value itself
pub(crate) struct UnsharedWrite<'a, T>(std::sync::RwLockWriteGuard<'a, std::sync::Arc<T>>);
impl<'a, T> core::ops::Deref for UnsharedWrite<'a, T> {
	type Target = T;
	fn deref(&self) -> &T { &**self.0 }
}
impl<'a, T> core::ops::DerefMut for UnsharedWrite<'a, T> {
	fn deref_mut(&mut self) -> &mut T {
		std::sync::Arc::get_mut(&mut *self.0).expect("the value was found unshared under the write lock this holds")
	}
}

pub mod version;
pub mod custom_types;
pub mod tuples;
pub mod lightning;
pub mod lightning_types;
pub mod lightning_persister;
pub mod lightning_background_processor;
pub mod lightning_invoice;
pub mod lightning_rapid_gossip_sync;
pub mod lightning_liquidity;
