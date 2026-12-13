// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Multi-language bindings to the LDK, exported via uniffi.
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
/// type next to each view object.
pub(crate) trait GuardLifetime: 'static {
	/// The native guard, borrowing for `'a`
	type Guard<'a>;
	/// Shortens the lifetime a guard claims to borrow for. Every implementation's body is just
	/// `guard`, which only compiles if the guard type is covariant in its lifetime (ie if
	/// shortening it is sound), so no guard for which it is not can be put in an [`OwnedGuard`].
	fn shorten<'s, 'a>(guard: &'s Self::Guard<'static>) -> &'s Self::Guard<'a>;
}

/// A native lifetime-bound guard (eg the `TrustedCommitmentTransaction<'_>` returned by
/// `CommitmentTransaction::trust`) stored alongside a share of the native value it borrows from,
/// which is what a view object holds.
pub(crate) struct OwnedGuard<O: 'static, G: GuardLifetime> {
	// NOTE: `guard` must stay declared before `owner`: fields are dropped in declaration order,
	// and the guard borrows from the owner.
	guard: G::Guard<'static>,
	owner: std::sync::Arc<O>,
}

impl<O: 'static, G: GuardLifetime> OwnedGuard<O, G> {
	/// Runs `make` (once) against the given owner, storing the guard it returns next to the
	/// owner it borrows from. Whatever else `make` returns (alongside the guard, or instead of
	/// one) is handed back as is; as `X` and `E` are chosen by the caller outside of the
	/// borrow's lifetime, neither can borrow from the owner.
	pub(crate) fn try_new<X, E>(
		owner: std::sync::Arc<O>, make: impl for<'a> FnOnce(&'a O) -> Result<(G::Guard<'a>, X), E>,
	) -> Result<(Self, X), E> {
		// SAFETY: this extends the borrow of the owner's value (and with it the lifetime of the
		// guard `make` derives from it) beyond what the compiler can check, to `'static`. That is
		// sound because the reference never outlives, and never sees a change to, what it points
		// at, and because the made-up `'static` never becomes visible:
		//  * The value lives in the heap allocation of `owner`, an `Arc` which is stored in
		//    `Self` right next to the guard, is never taken back out of it, and is dropped after
		//    the guard (field order above). Moving the `Arc` (into `Self`, or `Self` around) does
		//    not move the value. If `make` fails or panics, no guard exists by the time `owner`
		//    is dropped at the end of this function, as `E` and `X` cannot borrow (see above).
		//  * The value is not mutated while it is borrowed here: an `Arc` only ever hands out
		//    shared references, `Arc::get_mut` is never called on `self.owner` (the field is
		//    private to this type, which does not call it), and `Arc::get_mut`/`Arc::make_mut`
		//    on anyone else's clone of the `Arc` find it shared for as long as `self.owner`
		//    exists and thus refuse or copy the value instead (this is how the objects views
		//    borrow from are mutated, see their `inner` field). Interior mutability inside the
		//    value is as visible through the extended borrow as through any shared reference.
		//  * `make` must work for every lifetime (`for<'a>`), so it cannot tell that it was given
		//    `'static` and cannot stash the reference or the guard anywhere outliving its call,
		//    and the guard is only ever handed out again by `get`, at a lifetime no longer than
		//    the borrow of `self` (see there).
		let owner_ref: &'static O = unsafe { &*std::sync::Arc::as_ptr(&owner) };
		let (guard, extra) = make(owner_ref)?;
		Ok((Self { guard, owner }, extra))
	}

	/// The native guard, claiming to borrow only for as long as `self` is borrowed (rather than
	/// the `'static` it is stored as): references obtained through it cannot outlive that borrow
	/// of `self`, during which neither the guard nor the owner can be dropped, so callers convert
	/// whatever they return from them into owned values first.
	pub(crate) fn get<'a>(&'a self) -> &'a G::Guard<'a> {
		G::shorten(&self.guard)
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
