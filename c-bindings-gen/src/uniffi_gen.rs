// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Converts a rust crate into a rust crate containing a number of uniffi-exported wrapper
//! objects, in parallel to the C-exported wrappers built in main.rs.
//!
//! This is currently substantially less complete than the C bindings, mapping (working towards
//! full coverage iteratively):
//!  * structs (and enums which are not mapped as plain uniffi enums) as uniffi `Object`s wrapping
//!    the underlying native Rust type,
//!  * enums where all variants have no fields as plain (mirrored) uniffi `Enum`s,
//!  * (de)serialization of objects as `write` methods and `read` constructors where the native
//!    type implements the relevant `lightning::util::ser` traits,
//!  * getters for public fields of objects where the field type is trivially mappable (ints,
//!    bools, Strings, byte arrays/Vecs, other mapped objects or enums, and Options/Vecs thereof).

use std::collections::{HashMap, HashSet};
use std::io::Write;

use proc_macro2::TokenTree;

use crate::types::*;
use crate::blocks::writeln_docs;

/// Writes out the docs for a module as `//!`-style inner docs, irrespective of whether they were
/// written as outer docs (on the `mod` item) or inner docs (in the module body) upstream. This is
/// needed as we write module docs at the top of a fresh file, where outer (`///`) docs would
/// otherwise have no item to document.
fn writeln_mod_docs<W: Write>(w: &mut W, attrs: &[syn::Attribute]) {
	for attr in attrs.iter() {
		let tokens_clone = attr.tokens.clone();
		let mut token_iter = tokens_clone.into_iter();
		if let Some(token) = token_iter.next() {
			match token {
				TokenTree::Punct(c) if c.as_char() == '=' => {
					// syn gets '=' from '///' or '//!' as it is syntax for #[doc = ""]
				},
				_ => continue,
			}
		} else { continue; }
		match token_iter.next().unwrap() {
			TokenTree::Literal(lit) => {
				// Drop the first and last chars from lit as they are always "
				let doc = format!("{}", lit).trim().replace("\n", "\n//!");
				writeln!(w, "//!{}", &doc[1..doc.len() - 1]).unwrap();
			},
			_ => unimplemented!(),
		}
	}
}

/// Writes out docs like writeln_docs, but capped at roughly the given number of bytes. uniffi
/// embeds docstrings in fixed-size (16KB) per-item constant metadata buffers, which very long
/// docs (eg ChannelManager's) would overflow.
fn writeln_docs_capped<W: Write>(w: &mut W, attrs: &[syn::Attribute], prefix: &str, max_bytes: usize) {
	let mut buf = Vec::new();
	writeln_docs(&mut buf, attrs, prefix);
	if buf.len() <= max_bytes {
		w.write_all(&buf).unwrap();
		return;
	}
	let mut end = 0;
	for (idx, byte) in buf.iter().enumerate() {
		if *byte == b'\n' {
			if idx >= max_bytes { break; }
			end = idx + 1;
		}
	}
	w.write_all(&buf[..end]).unwrap();
	writeln!(w, "{}///", prefix).unwrap();
	writeln!(w, "{}/// (documentation truncated - see the rust-lightning documentation)", prefix).unwrap();
}

/// Tracking of the types which we will map in the uniffi crate, keyed by the (resolved) native
/// path of the type being mapped.
pub struct UniffiTypes<'a> {
	/// Types which are mapped as uniffi Objects (opaque wrappers around the native type). This
	/// includes structs as well as enums which we cannot map as a plain uniffi enum.
	///
	/// The value's Option is None for non-generic types, whose objects hold the native type by
	/// value, or, for generic types, the concrete instantiation of the native type (with all
	/// generic parameters substituted with adapters or other mapped objects), which objects hold
	/// via an Arc (so that they can be shared between the various pieces of machinery consuming
	/// them, matching how the native generic types are used).
	pub objects: HashMap<String, (Option<String>, &'a syn::Ident)>,
	/// Enums with only unit (field-less) variants, which are mapped as plain uniffi enums,
	/// mirroring the native enum.
	pub unit_enums: HashMap<String, &'a syn::ItemEnum>,
	/// Enums with (mappable) fields, which are mapped as uniffi enums with fields, mirroring the
	/// native enum. The value indicates whether converting the mirrored enum back into the
	/// native one is fallible (ie whether any field requires a length-checked byte array
	/// conversion).
	pub mirror_enums: HashMap<String, bool>,
	/// Traits which are mapped as uniffi callback interfaces (implementable in foreign
	/// languages), with an adapter struct implementing the native trait.
	pub traits: HashMap<String, MappedTrait<'a>>,
	/// Exported structs with no fields, which can be constructed out of thin air (eg to map
	/// foreign errors into native ones). The value is the suffix required to construct the
	/// struct ("" for unit structs, "()" for empty tuple structs, " {}" for empty structs
	/// with named-field syntax).
	pub unit_structs: HashMap<String, &'static str>,
	/// Generic structs which are pure aggregations of their parameters (eg MessageHandler),
	/// mapped as constructible one-shot objects which are consumed when passed to a native
	/// function (like the C bindings' take_inner move semantics).
	pub consumable: HashSet<String>,
	/// Generic structs implementing ScoreUpdate (ie scorers), held via
	/// Arc<MultiThreadedLockableScore<native>> so that they can be locked for score updates and
	/// shared with routers requiring a LockableScore (the C bindings similarly instantiate
	/// MultiThreadedLockableScore with their Score trait struct).
	pub lock_shared: HashSet<String>,
	/// Native tuple types encountered while mapping, which are mapped as synthesized uniffi
	/// Records (in the generated tuples module) with fields lettered a, b, c... The key is the
	/// record's name (derived from the element types) and the value the elements' uniffi types.
	/// Filled lazily (from map_field_ty) as tuples are encountered, hence the RefCell; a BTreeMap
	/// keeps the generated module deterministic.
	pub tuples: std::cell::RefCell<std::collections::BTreeMap<String, Vec<String>>>,
	/// The mapped traits whose adapters appear in some substitution (a generic instantiation or
	/// an associated-type projection). An object filling such a trait's slot must export that
	/// trait's impl, so these win method-name conflicts among an object's exported trait impls
	/// (see write_object_trait_impls).
	pub slot_traits: HashSet<String>,
	/// The field names of non-generic structs whose fields are all public and named. Value
	/// objects wrapping such structs can be passed to native functions taking them by value
	/// even when the struct is not Clone, by rebuilding it field-by-field (eg
	/// OptionalOfferPaymentParams, see ArgConv::OwnedRebuild).
	pub value_fields: HashMap<String, Vec<String>>,
	/// Types with (possibly cross-module) FromStr impls, which get from_str constructors
	pub fromstr_impls: HashSet<String>,
	/// Types with (possibly cross-module) Display impls, which get to_str methods
	pub display_impls: HashSet<String>,
}

/// A trait mapped as a uniffi callback interface (see UniffiTypes::traits)
pub struct MappedTrait<'a> {
	/// The trait's AST item
	pub t: &'a syn::ItemTrait,
	/// The substitutions for any generic parameters, used to instantiate the native trait in
	/// the adapter's impl
	pub subst_tys: Vec<String>,
	/// The concrete substitutions for any associated types (name, native path). Associated
	/// types bounded by a mapped trait are projected to that trait's adapter.
	pub assoc_substs: Vec<(String, String)>,
	/// Whether an adapter (implementing the native trait for foreign implementations) exists -
	/// traits with param-generic methods have no adapter and are usable only via objects'
	/// native implementations.
	pub has_adapter: bool,
	pub foreign_implementable: bool,
	/// The trait's exported-trait supertraits (transitively) plus the trait itself (always
	/// last). uniffi has no trait inheritance, so a mapped trait flattens its supertraits'
	/// methods into a single interface, and its adapter implements each chain member's native
	/// trait separately (the C bindings similarly embed supertrait jump tables in the subtrait
	/// struct). Contains (path, module, item) for each; single-element for plain traits.
	pub chain: Vec<(String, String, &'a syn::ItemTrait)>,
	/// Whether Debug/Eq/Hash appear among the (whole chain's) supertraits
	pub has_debug: bool,
	pub has_eq: bool,
	pub has_hash: bool,
}

/// Well-known (mostly rust-bitcoin) types which we map into uniffi as "custom types" wrapping a
/// byte Vec (see the generated bitcoin_types.rs). Maps the resolved path of the type as it
/// appears in the source to the canonical rust path which we use in generated code, plus the
/// (unique) name the type is exposed under in uniffi's namespace.
fn well_known_custom_type(resolved_path: &str) -> Option<(&'static str, &'static str)> {
	match resolved_path {
		"secp256k1::PublicKey"|"bitcoin::secp256k1::PublicKey" =>
			Some(("bitcoin::secp256k1::PublicKey", "PublicKey")),
		"bitcoin::secp256k1::SecretKey" =>
			Some(("bitcoin::secp256k1::SecretKey", "SecretKey")),
		"bitcoin::secp256k1::ecdsa::Signature" =>
			Some(("bitcoin::secp256k1::ecdsa::Signature", "ECDSASignature")),
		"bitcoin::secp256k1::schnorr::Signature" =>
			Some(("bitcoin::secp256k1::schnorr::Signature", "SchnorrSignature")),
		"bitcoin::Txid"|"bitcoin::hash_types::Txid" =>
			Some(("bitcoin::hash_types::Txid", "Txid")),
		"bitcoin::BlockHash"|"bitcoin::hash_types::BlockHash" =>
			Some(("bitcoin::hash_types::BlockHash", "BlockHash")),
		"bitcoin::hashes::sha256::Hash" =>
			Some(("bitcoin::hashes::sha256::Hash", "Sha256Hash")),
		"bitcoin::constants::ChainHash"|"bitcoin::blockdata::constants::ChainHash" =>
			Some(("bitcoin::constants::ChainHash", "ChainHash")),
		"bitcoin::ScriptBuf"|"bitcoin::script::ScriptBuf"|"bitcoin::blockdata::script::ScriptBuf" =>
			Some(("bitcoin::script::ScriptBuf", "ScriptBuf")),
		"bitcoin::Transaction"|"bitcoin::transaction::Transaction"|"bitcoin::blockdata::transaction::Transaction" =>
			Some(("bitcoin::transaction::Transaction", "Transaction")),
		"bitcoin::block::Header"|"bitcoin::blockdata::block::Header" =>
			Some(("bitcoin::block::Header", "Header")),
		"bitcoin::Psbt"|"bitcoin::psbt::Psbt" =>
			Some(("bitcoin::psbt::Psbt", "Psbt")),
		"bitcoin::TxIn"|"bitcoin::transaction::TxIn"|"bitcoin::blockdata::transaction::TxIn" =>
			Some(("bitcoin::transaction::TxIn", "TxIn")),
		"bitcoin::TxOut"|"bitcoin::transaction::TxOut"|"bitcoin::blockdata::transaction::TxOut" =>
			Some(("bitcoin::transaction::TxOut", "TxOut")),
		"bitcoin::OutPoint"|"bitcoin::transaction::OutPoint"|"bitcoin::blockdata::transaction::OutPoint" =>
			Some(("bitcoin::transaction::OutPoint", "BitcoinOutPoint")),
		"bitcoin::Network"|"bitcoin::network::Network"|"bitcoin::network::constants::Network" =>
			Some(("bitcoin::network::Network", "Network")),
		// Named (and printed at use sites as) SatAmount so the flat-namespace name "Amount"
		// stays free for the BOLT12 offers Amount enum
		"bitcoin::Amount"|"bitcoin::amount::Amount" =>
			Some(("crate::custom_types::SatAmount", "SatAmount")),
		"bitcoin::Weight"|"bitcoin::weight::Weight" =>
			Some(("bitcoin::Weight", "Weight")),
		"bitcoin::FeeRate"|"bitcoin::fee_rate::FeeRate" =>
			Some(("bitcoin::FeeRate", "FeeRate")),
		"bitcoin::absolute::LockTime"|"bitcoin::locktime::absolute::LockTime"|"bitcoin::blockdata::locktime::absolute::LockTime" =>
			Some(("bitcoin::locktime::absolute::LockTime", "LockTime")),
		// rust-lightning newtypes wrapping [u8; 32] which are deliberately not exported to
		// bindings (mapped as raw bytes in the C bindings as well).
		"lightning::types::payment::PaymentHash"|"lightning_types::payment::PaymentHash" =>
			Some(("lightning_types::payment::PaymentHash", "PaymentHash")),
		"lightning::types::payment::PaymentPreimage"|"lightning_types::payment::PaymentPreimage" =>
			Some(("lightning_types::payment::PaymentPreimage", "PaymentPreimage")),
		"lightning::types::payment::PaymentSecret"|"lightning_types::payment::PaymentSecret" =>
			Some(("lightning_types::payment::PaymentSecret", "PaymentSecret")),
		"lightning::ln::channelmanager::PaymentId" =>
			Some(("lightning::ln::channelmanager::PaymentId", "PaymentId")),
		"lightning::ln::channelmanager::InterceptId" =>
			Some(("lightning::ln::channelmanager::InterceptId", "InterceptId")),
		"lightning::chain::ClaimId" =>
			Some(("lightning::chain::ClaimId", "ClaimId")),
		"std::path::PathBuf" =>
			Some(("std::path::PathBuf", "PathBuf")),
		"bitcoin::secp256k1::Scalar"|"secp256k1::Scalar" =>
			Some(("bitcoin::secp256k1::Scalar", "Scalar")),
		"bitcoin::secp256k1::ecdh::SharedSecret" =>
			Some(("bitcoin::secp256k1::ecdh::SharedSecret", "SharedSecret")),
		"bitcoin::secp256k1::ecdsa::RecoverableSignature" =>
			Some(("bitcoin::secp256k1::ecdsa::RecoverableSignature", "RecoverableSignature")),
		_ => None,
	}
}

/// The names which well_known_custom_type types are exposed under in uniffi's flat namespace.
/// Mapped types with conflicting names must be skipped.
fn well_known_custom_type_names() -> &'static [&'static str] {
	&["PublicKey", "SecretKey", "ECDSASignature", "SchnorrSignature", "Txid", "BlockHash", "Header", "Psbt",
	  "Sha256Hash", "ChainHash", "ScriptBuf", "PaymentHash", "PaymentPreimage", "PaymentSecret",
	  "PaymentId", "InterceptId", "ClaimId", "Transaction", "TxIn", "TxOut", "BitcoinOutPoint",
	  "Network", "SatAmount", "Weight", "FeeRate", "LockTime", "PathBuf", "Scalar", "SharedSecret",
	  "RecoverableSignature"]
}

/// Returns true if the given enum can be mapped as a plain (mirrored) uniffi enum, ie if all its
/// variants are exported and have no fields.
fn is_unit_enum(e: &syn::ItemEnum) -> bool {
	if e.variants.is_empty() { return false; }
	for var in e.variants.iter() {
		if let syn::Fields::Unit = var.fields {} else { return false; }
		match export_status(&var.attrs) {
			ExportStatus::Export => {},
			_ => return false,
		}
	}
	true
}

/// Returns true if the given resolved path is the secp256k1 context type, arguments of which
/// are skipped entirely (the global context is used when calling native functions), mirroring
/// the C bindings.
fn is_secp_ctx_path(resolved: &str) -> bool {
	resolved == "bitcoin::secp256k1::Secp256k1" || resolved == "secp256k1::Secp256k1"
}

/// If the given method generics contain only lifetimes and secp256k1 context bounds
/// (Signing/Verification), returns the string to print the generics with in a native context
/// (empty for no generics). Returns None for any other generic parameters.
fn secp_only_generics(generics: &syn::Generics, resolver: &ImportResolver) -> Option<String> {
	let mut res = String::new();
	for param in generics.params.iter() {
		match param {
			syn::GenericParam::Lifetime(_) => {},
			syn::GenericParam::Type(tp) => {
				if tp.bounds.is_empty() { return None; }
				let mut bounds = Vec::new();
				for bound in tp.bounds.iter() {
					if let syn::TypeParamBound::Trait(tr) = bound {
						match resolver.maybe_resolve_path(&tr.path, None).as_deref() {
							Some("bitcoin::secp256k1::Signing")|Some("secp256k1::Signing") =>
								bounds.push("bitcoin::secp256k1::Signing"),
							Some("bitcoin::secp256k1::Verification")|Some("secp256k1::Verification") =>
								bounds.push("bitcoin::secp256k1::Verification"),
							_ => return None,
						}
					} else { return None; }
				}
				if !res.is_empty() { res.push_str(", "); }
				res.push_str(&format!("{}: {}", tp.ident, bounds.join(" + ")));
			},
			syn::GenericParam::Const(_) => return None,
		}
	}
	Some(if res.is_empty() { res } else { format!("<{}>", res) })
}

/// Resolves a trait bound (on a Deref target) to a parameter substitution: either the trait is
/// mapped (foreign-implementable, substituted with its adapter), or exactly one mapped shared
/// object implements it natively (eg chain::Watch, implemented by ChainMonitor), in which case
/// that object is substituted (shared with the object's wrapper).
fn trait_bound_subst(trait_path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_traits: &HashSet<String>, pending_structs: &HashSet<String>) -> Option<ParamSubst> {
	if let Some(mt) = uniffi.traits.get(trait_path) {
		// Flattened traits (those with exported-trait supertraits, eg the message-handler
		// family) are not substituted for Deref-bound parameters: existing machinery (eg
		// PeerManager) instantiates concrete handler stacks via the implementor fallbacks
		// below, and flipping those to adapters would churn every dependent instantiation.
		// They are still used for direct (by-value) bounds and associated-type projections
		// (the signer chain), see resolve_generic_params.
		if mt.has_adapter && mt.chain.len() == 1 {
			return Some(ParamSubst::TraitAdapter(trait_path.to_owned()));
		}
		if mt.chain.len() == 1 {
			return None;
		}
	}
	// LockableScore/WriteableScore-bound parameters (eg DefaultRouter's scorer) are
	// substituted with the canonical ProbabilisticScorer behind its
	// MultiThreadedLockableScore (the C bindings similarly instantiate
	// MultiThreadedLockableScore with their Score trait struct).
	if trait_path == "lightning::routing::scoring::LockableScore" ||
			trait_path == "lightning::routing::scoring::WriteableScore" {
		let scorer = "lightning::routing::scoring::ProbabilisticScorer";
		if pending_structs.contains(scorer) { return None; }
		if let Some((Some(instantiation), _)) = uniffi.objects.get(scorer) {
			return Some(ParamSubst::SharedObjParam(scorer.to_owned(),
				format!("lightning::routing::scoring::MultiThreadedLockableScore<{}>", instantiation)));
		}
		return None;
	}
	// A trait which may still be mapped in a later decision round must not (yet) fall back to
	// an implementor substitution, as the final mapping must be used consistently.
	if pending_traits.contains(trait_path) { return None; }
	if let Some(implementors) = crate_types.traits_impld.get(trait_path) {
		let unique: HashSet<&String> = implementors.iter().collect();
		// Defer while any implementor may still be decided in a later round, so that decisions
		// and later re-derivations (eg when emitting impl blocks) never disagree.
		if unique.iter().any(|imp| pending_structs.contains(*imp)) { return None; }
		let mut mapped = unique.iter().filter_map(|imp| {
			match uniffi.objects.get(*imp) {
				Some((Some(instantiation), _)) => {
					let wrapped = if uniffi.lock_shared.contains(*imp) {
						format!("lightning::routing::scoring::MultiThreadedLockableScore<{}>", instantiation)
					} else {
						instantiation.clone()
					};
					Some(((**imp).clone(), wrapped))
				},
				_ => None,
			}
		});
		if let Some((path, wrapped)) = mapped.next() {
			if mapped.next().is_none() {
				return Some(ParamSubst::SharedObjParam(path, wrapped));
			}
		}
		// Failing that, a unique empty-struct implementor (eg IgnoringMessageHandler) is
		// substituted with a freshly-constructed instance
		let mut empties = unique.iter().filter_map(|imp| {
			uniffi.unit_structs.get(*imp).map(|suffix| ((**imp).clone(), suffix.to_string()))
		});
		if let Some((path, suffix)) = empties.next() {
			if empties.next().is_none() {
				return Some(ParamSubst::EmptyArc(path, suffix));
			}
		}
	}
	None
}

/// Attempts to resolve each generic type parameter of a generic type (or impl block) to a
/// concrete substitution, returning None if any parameter cannot (yet) be substituted.
///
/// Parameters which are `Deref` bound with their `Target` bound to a mapped trait (whether via
/// `where P::Target: Trait`, or inline via `P: Deref<Target: Trait>`) are substituted with an
/// Arc of the trait's adapter struct. Parameters `Deref` bound with their `Target` bound to
/// (an instantiation of) an already-mapped generic type (`P: Deref<Target = Ty<...>>`) are
/// substituted with the Arc shared with the object wrapping that type.
fn resolve_generic_params(generics: &syn::Generics, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_traits: &HashSet<String>, pending_structs: &HashSet<String>) -> Option<Vec<(String, ParamSubst)>> {
	// First learn any `where P::Target: Trait` bounds
	let mut where_target_traits = HashMap::new();
	if let Some(wc) = &generics.where_clause {
		for pred in wc.predicates.iter() {
			if let syn::WherePredicate::Type(t) = pred {
				if let syn::Type::Path(p) = &t.bounded_ty {
					if p.qself.is_none() && p.path.segments.len() == 2 &&
							format!("{}", p.path.segments[1].ident) == "Target" {
						let param = format!("{}", p.path.segments[0].ident);
						for bound in t.bounds.iter() {
							if let syn::TypeParamBound::Trait(tr) = bound {
								if let Some(resolved) = resolver.maybe_resolve_path(&tr.path, None) {
									if trait_bound_subst(&resolved, crate_types, uniffi, pending_traits, pending_structs).is_some() {
										where_target_traits.insert(param.clone(), resolved);
									}
								}
							}
						}
					}
				}
			}
		}
	}

	let mut substs = Vec::new();
	for param in generics.params.iter() {
		let type_param = match param {
			syn::GenericParam::Type(t) => t,
			// Lifetimes (eg on BackgroundProcessor::start) don't need substitution
			syn::GenericParam::Lifetime(_) => continue,
			syn::GenericParam::Const(_) => return None,
		};
		let param_name = format!("{}", type_param.ident);
		let mut subst = None;
		for bound in type_param.bounds.iter() {
			let trait_bound = if let syn::TypeParamBound::Trait(t) = bound { t } else { continue; };
			if format!("{}", trait_bound.path.segments.last().unwrap().ident) != "Deref" {
				if let Some(resolved) = resolver.maybe_resolve_path(&trait_bound.path, None) {
					if uniffi.traits.get(&resolved).map(|mt| mt.has_adapter).unwrap_or(false) {
						// Parameters directly bounded by a mapped trait (eg
						// Descriptor: SocketDescriptor, Signer: EcdsaChannelSigner) are
						// substituted with the trait's adapter struct itself
						if !pending_traits.contains(&resolved) {
							subst = Some(ParamSubst::DirectAdapter(resolved));
						}
					} else if resolved == "lightning::routing::scoring::WriteableScore" ||
							resolved == "lightning::routing::scoring::LockableScore" {
						// Score-lock-bound params (eg BackgroundProcessor's SC) resolve like
						// Deref targets bound by the same traits. Note that such params only
						// appear as other parameters' Deref targets, never as arguments.
						subst = trait_bound_subst(&resolved, crate_types, uniffi, pending_traits, pending_structs);
					}
				}
				continue;
			}
			// A Deref bound - resolve its Target from inline arguments, if any, falling back to
			// any where-clause bound.
			if let syn::PathArguments::AngleBracketed(args) = &trait_bound.path.segments.last().unwrap().arguments {
				for arg in args.args.iter() {
					match arg {
						syn::GenericArgument::Binding(binding) if format!("{}", binding.ident) == "Target" => {
							// P: Deref<Target = Ty<...>>
							if let syn::Type::Path(target_p) = &binding.ty {
								if target_p.qself.is_none() {
									// P: Deref<Target = Q> where Q is another parameter (eg
									// BackgroundProcessor's S: Deref<Target = SC>): resolve
									// via Q's own trait bounds
									if let Some(target_ident) = target_p.path.get_ident() {
										for other in generics.params.iter() {
											if let syn::GenericParam::Type(other_tp) = other {
												if other_tp.ident == *target_ident {
													for other_bound in other_tp.bounds.iter() {
														if let syn::TypeParamBound::Trait(tr) = other_bound {
															if let Some(other_resolved) = resolver.maybe_resolve_path(&tr.path, None) {
																if let Some(s) = trait_bound_subst(&other_resolved, crate_types, uniffi, pending_traits, pending_structs) {
																	subst = Some(s);
																}
															}
														}
													}
												}
											}
										}
									}
									if let Some(resolved) = resolver.maybe_resolve_path(&target_p.path, None) {
										if uniffi.traits.contains_key(&resolved) {
											subst = Some(ParamSubst::TraitAdapter(resolved));
										} else if let Some((Some(instantiation), _)) = uniffi.objects.get(&resolved) {
											// Note that we blindly assume the target's generic
											// arguments match the instantiation we mapped it
											// with. rust-lightning is consistent about this,
											// and inconsistencies fail to compile.
											let wrapped = if uniffi.lock_shared.contains(&resolved) {
												format!("lightning::routing::scoring::MultiThreadedLockableScore<{}>", instantiation)
											} else {
												instantiation.clone()
											};
											subst = Some(ParamSubst::SharedObjParam(resolved.clone(), wrapped));
										}
									}
								}
							}
						},
						syn::GenericArgument::Constraint(constraint) if format!("{}", constraint.ident) == "Target" => {
							// P: Deref<Target: Trait>
							for cbound in constraint.bounds.iter() {
								if let syn::TypeParamBound::Trait(tr) = cbound {
									if let Some(resolved) = resolver.maybe_resolve_path(&tr.path, None) {
										if let Some(s) = trait_bound_subst(&resolved, crate_types, uniffi, pending_traits, pending_structs) {
											subst = Some(s);
										}
									}
								}
							}
						},
						_ => {},
					}
				}
			}
			if subst.is_none() {
				if let Some(trait_path) = where_target_traits.get(&param_name) {
					subst = trait_bound_subst(trait_path, crate_types, uniffi, pending_traits, pending_structs);
				}
			}
		}
		match subst {
			Some(subst) => substs.push((param_name, subst)),
			None => return None,
		}
	}
	if substs.is_empty() { return None; }
	Some(substs)
}

/// Clones the given type, substituting `Self::X` associated-type projections per the given
/// (associated type name -> concrete native path) map.
fn subst_assoc(ty: &syn::Type, assoc_substs: &[(String, String)]) -> syn::Type {
	let mut ty = ty.clone();
	subst_assoc_in_place(&mut ty, assoc_substs);
	ty
}
fn subst_assoc_in_place(ty: &mut syn::Type, assoc_substs: &[(String, String)]) {
	match ty {
		syn::Type::Path(p) => {
			if p.qself.is_none() && p.path.segments.len() == 2 &&
					format!("{}", p.path.segments[0].ident) == "Self" {
				let assoc_name = format!("{}", p.path.segments[1].ident);
				if let Some((_, concrete)) = assoc_substs.iter().find(|(name, _)| *name == assoc_name) {
					*ty = syn::parse_str(concrete).expect("native paths are valid types");
					return;
				}
			}
			for seg in p.path.segments.iter_mut() {
				if let syn::PathArguments::AngleBracketed(args) = &mut seg.arguments {
					for arg in args.args.iter_mut() {
						if let syn::GenericArgument::Type(t) = arg {
							subst_assoc_in_place(t, assoc_substs);
						}
					}
				}
			}
		},
		syn::Type::Reference(r) => subst_assoc_in_place(&mut r.elem, assoc_substs),
		syn::Type::Slice(s) => subst_assoc_in_place(&mut s.elem, assoc_substs),
		syn::Type::Array(a) => subst_assoc_in_place(&mut a.elem, assoc_substs),
		syn::Type::Tuple(t) => {
			for elem in t.elems.iter_mut() {
				subst_assoc_in_place(elem, assoc_substs);
			}
		},
		_ => {},
	}
}

/// Returns true if all variants of the given enum are exported (and it thus may be mirrorable).
fn all_variants_exported(e: &syn::ItemEnum) -> bool {
	for var in e.variants.iter() {
		match export_status(&var.attrs) {
			ExportStatus::Export => {},
			_ => return false,
		}
	}
	true
}

/// Returns true if the given type (or a generic argument of it) resolves to one of the given
/// candidate paths. Used to defer mirrored-enum decisions until the candidates they reference
/// are themselves decided.
fn ty_references_candidate(ty: &syn::Type, resolver: &ImportResolver, candidates: &HashSet<String>) -> bool {
	match ty {
		syn::Type::Path(p) => {
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path, None) {
				if candidates.contains(&resolved) { return true; }
			}
			for seg in p.path.segments.iter() {
				if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
					for arg in args.args.iter() {
						if let syn::GenericArgument::Type(t) = arg {
							if ty_references_candidate(t, resolver, candidates) { return true; }
						}
					}
				}
			}
			false
		},
		syn::Type::Reference(r) => ty_references_candidate(&r.elem, resolver, candidates),
		syn::Type::Slice(s) => ty_references_candidate(&s.elem, resolver, candidates),
		syn::Type::Array(a) => ty_references_candidate(&a.elem, resolver, candidates),
		syn::Type::Tuple(t) => t.elems.iter().any(|e| ty_references_candidate(e, resolver, candidates)),
		_ => false,
	}
}

/// Walk the FullLibraryAST, deciding how types will be mapped in the uniffi crate.
pub fn walk_ast_uniffi<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) -> UniffiTypes<'a> {
	let mut objects = HashMap::new();
	let mut unit_enums = HashMap::new();
	let mut unit_structs = HashMap::new();
	let mut value_fields = HashMap::new();
	// Enums which we may be able to mirror as uniffi enums with fields, if all their fields turn
	// out to be mappable (decided in the second pass below, once all types are known).
	let mut mirror_candidates = Vec::new();
	// Traits which we may be able to map as uniffi callback interfaces, if all their methods
	// turn out to be mappable (decided in the second pass below, once all types are known).
	let mut trait_candidates = Vec::new();
	// Generic structs which we may be able to map as (shared) objects, if all their generic
	// parameters can be substituted (decided last, once traits are known).
	let mut generic_candidates = Vec::new();
	// Idents of all mapped types. uniffi exposes types in a single flat namespace, so mapped type
	// names must be unique crate-wide. This already (mostly) holds as the C bindings flatten
	// names into a single namespace as well, but we check and skip dupes defensively.
	let mut claimed_idents = HashSet::new();
	for name in well_known_custom_type_names() {
		claimed_idents.insert(name.to_string());
	}

	for (module, astmod) in ast_storage.modules.iter() {
		for item in astmod.items.iter() {
			match item {
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {} else { continue; }
					if export_status(&s.attrs) != ExportStatus::Export { continue; }
					// Types with lifetime or const generics cannot be mapped
					let mut only_type_params = true;
					for param in s.generics.params.iter() {
						if let syn::GenericParam::Type(_) = param {} else { only_type_params = false; }
					}
					if !only_type_params { continue; }
					if !claimed_idents.insert(format!("{}", s.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, s.ident);
						continue;
					}
					if s.generics.params.is_empty() {
						let path = format!("{}::{}", module, s.ident);
						match &s.fields {
							syn::Fields::Unit => { unit_structs.insert(path.clone(), ""); },
							syn::Fields::Unnamed(f) if f.unnamed.is_empty() => { unit_structs.insert(path.clone(), "()"); },
							syn::Fields::Named(f) if f.named.is_empty() => { unit_structs.insert(path.clone(), " {}"); },
							_ => {},
						}
						if let syn::Fields::Named(f) = &s.fields {
							if !f.named.is_empty() && f.named.iter().all(|field|
									matches!(field.vis, syn::Visibility::Public(_))) {
								value_fields.insert(path.clone(),
									f.named.iter().map(|field| format!("{}", field.ident.as_ref().unwrap())).collect());
							}
						}
						objects.insert(path, (None, &s.ident));
					} else {
						// Generic types may be mappable if all their parameters can be resolved
						// to concrete substitutions, decided below once all traits are known.
						generic_candidates.push((module.clone(), format!("{}::{}", module, s.ident), s));
					}
				},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {} else { continue; }
					if export_status(&e.attrs) != ExportStatus::Export { continue; }
					if !e.generics.params.is_empty() { continue; }
					if !claimed_idents.insert(format!("{}", e.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, e.ident);
						continue;
					}
					let path = format!("{}::{}", module, e.ident);
					if !is_enum_opaque(e) && is_unit_enum(e) {
						unit_enums.insert(path, e);
					} else {
						if !is_enum_opaque(e) && all_variants_exported(e) {
							mirror_candidates.push((module.clone(), path.clone(), e));
						}
						// Enums which cannot be mirrored (decided below) are mapped as objects,
						// so insert all of them here and remove the mirrorable ones later.
						objects.insert(path, (None, &e.ident));
					}
				},
				syn::Item::Type(t) => {
					if let syn::Visibility::Public(_) = t.vis {} else { continue; }
					if export_status(&t.attrs) != ExportStatus::Export { continue; }
					if !t.generics.params.is_empty() { continue; }
					// Type aliases binding the parameters of a local generic struct (eg
					// InitFeatures = Features<InitContext>) are mapped as value objects
					// wrapping the aliased type. Methods and serialization come from impl
					// blocks written directly against the alias (eg the per-alias Features
					// impls under cfg=c_bindings).
					match &*t.ty {
						syn::Type::Path(p) if p.qself.is_none() => {
							let items = &astmod.items;
							let orig_crate = module.splitn(2, "::").next().unwrap();
							let resolver = ImportResolver::new(orig_crate, ast_storage, module, items);
							match resolver.maybe_resolve_path(&p.path, None) {
								Some(resolved) if resolved.starts_with("lightning") => {},
								_ => continue,
							}
						},
						_ => continue,
					}
					if !claimed_idents.insert(format!("{}", t.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, t.ident);
						continue;
					}
					objects.insert(format!("{}::{}", module, t.ident), (None, &t.ident));
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {} else { continue; }
					// NotImplementable traits (eg EventsProvider) are exported without
					// with_foreign: foreign code can hold and call (native) implementations of
					// them, but cannot provide its own.
					let foreign_implementable = match export_status(&t.attrs) {
						ExportStatus::Export => true,
						ExportStatus::NotImplementable => false,
						_ => continue,
					};
					// Generic traits may be mappable if their parameters can be substituted
					// (like generic structs), decided below.
					let mut only_type_params = true;
					for param in t.generics.params.iter() {
						if let syn::GenericParam::Type(_) = param {} else { only_type_params = false; }
					}
					if !only_type_params { continue; }
					let path = format!("{}::{}", module, t.ident);
					let (chain, has_debug, has_eq, has_hash) =
						match resolve_trait_chain(&path, module, t, ast_storage, crate_types) {
							Some(chain_info) => chain_info,
							None => continue,
						};
					if !claimed_idents.insert(format!("{}", t.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, t.ident);
						continue;
					}
					trait_candidates.push((module.clone(), path, t, foreign_implementable, chain, has_debug, has_eq, has_hash));
				},
				_ => {},
			}
		}
	}

	let mut uniffi = UniffiTypes { objects, unit_enums, mirror_enums: HashMap::new(), traits: HashMap::new(), unit_structs, consumable: HashSet::new(), lock_shared: HashSet::new(), tuples: Default::default(), slot_traits: HashSet::new(), value_fields, fromstr_impls: HashSet::new(), display_impls: HashSet::new() };

	// Collect (possibly cross-module) FromStr/Display impls - eg Bolt11Invoice's live in
	// lightning_invoice::de/ser rather than the type's own module. Prelude paths are
	// unresolvable, so match the trait by name.
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			if let syn::Item::Impl(i) = item {
				let trait_p = match &i.trait_ { Some((_, trait_p, _)) => trait_p, None => continue };
				let trait_name = format!("{}", trait_p.segments.last().unwrap().ident);
				if trait_name != "FromStr" && trait_name != "Display" { continue; }
				if let syn::Type::Path(p) = &*i.self_ty {
					if let Some(resolved) = resolver.maybe_resolve_path(&p.path, None) {
						if uniffi.objects.contains_key(&resolved) {
							if trait_name == "FromStr" {
								uniffi.fromstr_impls.insert(resolved);
							} else {
								uniffi.display_impls.insert(resolved);
							}
						}
					}
				}
			}
		}
	}

	// Now that all types are known, decide which mirror candidates have fully-mappable fields.
	// Candidates may reference other candidates (eg PathFailure's NetworkUpdate), whose
	// decisions they depend on - a referenced candidate which mirrors appears as the mirrored
	// enum, while one which stays an object appears as the object (clonability permitting). So
	// iterate rounds, deferring candidates which reference still-undecided ones, until no
	// progress is made; any then-remaining candidates (mutual reference cycles) stay objects.
	let mut remaining_mirrors = mirror_candidates;
	loop {
		let pending: HashSet<String> = remaining_mirrors.iter().map(|(_, path, _)| path.clone()).collect();
		let mut progressed = false;
		let mut next_mirrors = Vec::new();
		let mut decisions = Vec::new();
		for (module, path, e) in remaining_mirrors.drain(..).collect::<Vec<_>>() {
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			let mut deferred = false;
			let mut mappable = true;
			let mut fallible = false;
			'variants: for var in e.variants.iter() {
				for field in var.fields.iter() {
					match export_status(&field.attrs) {
						ExportStatus::Export => {},
						_ => { mappable = false; break 'variants; },
					}
					// A field referencing a not-yet-decided candidate (including this enum
					// itself) defers the decision to a later round
					if ty_references_candidate(&field.ty, &resolver, &pending) {
						deferred = true;
						break 'variants;
					}
					match map_field_ty(&field.ty, &resolver, crate_types, &uniffi, true) {
						Some(conv) => fallible |= conv.from_conv_fallible(),
						None => { mappable = false; break 'variants; },
					}
				}
			}
			if deferred {
				next_mirrors.push((module, path, e));
			} else {
				// Decided either way - unmappable candidates simply stay objects
				progressed = true;
				if mappable {
					decisions.push((path, fallible));
				}
			}
		}
		for (path, fallible) in decisions {
			uniffi.objects.remove(&path);
			uniffi.mirror_enums.insert(path, fallible);
		}
		remaining_mirrors = next_mirrors;
		if !progressed || remaining_mirrors.is_empty() { break; }
	}

	// Finally, decide which trait candidates have fully-mappable methods and which generic
	// structs have fully-substitutable parameters. Traits, generic structs, and generic traits
	// may reference each other (eg ChainMonitor requires the Persist trait, which requires the
	// ChannelMonitor generic struct), so we iterate rounds of both until no progress is made.
	let mut remaining_traits = trait_candidates;
	let mut remaining_generics = generic_candidates;
	// In the first stage, parameters bounded by not-yet-decided trait candidates (and
	// implementor fallbacks involving not-yet-decided struct candidates) are deferred; once no
	// further progress is made, later stages allow falling back to implementor substitutions
	// for traits which will never be mapped (eg chain::Watch), and finally drop the
	// pending-struct deferral, so decisions and later re-derivations never disagree.
	let mut stage = 0;
	loop {
		let mut progressed = false;
		let pending_traits: HashSet<String> = if stage >= 1 {
			HashSet::new()
		} else {
			remaining_traits.iter().map(|(_, path, _, _, _, _, _, _)| path.clone()).collect()
		};
		let pending_structs: HashSet<String> = if stage >= 2 {
			HashSet::new()
		} else {
			remaining_generics.iter().map(|(_, path, _)| path.clone()).collect()
		};

		let mut next_traits = Vec::new();
		for (module, path, t, foreign_implementable, chain, has_debug, has_eq, has_hash) in remaining_traits {
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			let substs = if t.generics.params.is_empty() {
				Some(Vec::new())
			} else {
				resolve_generic_params(&t.generics, &resolver, crate_types, &uniffi, &pending_traits, &pending_structs)
			};
			let mut mappable = substs.is_some();
			let mut assoc_substs = Vec::new();
			if mappable {
				// Associated types bounded by a mapped (adapter-having) trait are projected to
				// that trait's adapter (eg SignerProvider's EcdsaSigner). Bounding traits which
				// are not (yet) mapped defer the decision to a later round.
				for item in t.items.iter() {
					if let syn::TraitItem::Type(at) = item {
						let mut substituted = false;
						for bound in at.bounds.iter() {
							if let syn::TypeParamBound::Trait(tr) = bound {
								if let Some(resolved) = resolver.maybe_resolve_path(&tr.path, None) {
									if let Some(bound_mt) = uniffi.traits.get(&resolved) {
										if bound_mt.has_adapter && bound_mt.foreign_implementable {
											assoc_substs.push((format!("{}", at.ident),
												format!("crate::{}", adapter_path(&resolved))));
											substituted = true;
										}
									}
								}
							}
						}
						if !substituted { mappable = false; break; }
					}
				}
			}
			let mut has_adapter = foreign_implementable;
			if mappable {
				// Check all methods across the flatten chain (supertraits' methods resolve in
				// their own defining module)
				'chain: for (_, chain_module, chain_t) in chain.iter() {
					let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
					let chain_crate = chain_module.splitn(2, "::").next().unwrap();
					let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
					let chain_path = format!("{}::{}", chain_module, chain_t.ident);
					for item in chain_t.items.iter() {
						match item {
							syn::TraitItem::Method(m) => {
								// Methods with default implementations are (mostly, see
								// defaulted_method_inclusion) not exposed to foreign
								// implementations - the native default is used instead.
								if m.default.is_some() {
									match defaulted_method_inclusion(m, &chain_path, &assoc_substs, &chain_resolver, ast_storage, crate_types, &uniffi, &pending_structs) {
										Ok(Some(_)) => {},
										Ok(None) => continue,
										Err(()) => { mappable = false; break 'chain; },
									}
								} else if export_status(&m.attrs) != ExportStatus::Export {
									mappable = false; break 'chain;
								}
								match map_trait_method(&m.sig, &assoc_substs, &chain_resolver, crate_types, &uniffi) {
									Some((_, _, _, uses_param, _)) => {
										if uses_param { has_adapter = false; }
									},
									None => {
										mappable = false;
										break 'chain;
									},
								}
							},
							syn::TraitItem::Type(_) => {},
							// Traits with associated consts cannot be mapped
							_ => { mappable = false; break 'chain; },
						}
					}
				}
			}
			if mappable {
				let subst_tys = substs.unwrap().iter().map(|(_, subst)| subst.native_ty()).collect();
				uniffi.traits.insert(path, MappedTrait {
					t, subst_tys, assoc_substs, has_adapter, foreign_implementable, chain,
					has_debug, has_eq, has_hash,
				});
				progressed = true;
			} else {
				// The method may only be unmappable until some other type is decided, so retry
				// as long as later rounds make progress.
				next_traits.push((module, path, t, foreign_implementable, chain, has_debug, has_eq, has_hash));
			}
		}
		remaining_traits = next_traits;

		let mut next_generics = Vec::new();
		for (module, path, s) in remaining_generics {
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			match resolve_generic_params(&s.generics, &resolver, crate_types, &uniffi, &pending_traits, &pending_structs) {
				Some(substs) => {
					let mut instantiation = format!("{}<", path);
					for (idx, (_, subst)) in substs.iter().enumerate() {
						if idx != 0 { instantiation.push_str(", "); }
						instantiation.push_str(&subst.native_ty());
					}
					instantiation.push_str(">");
					// Scorers are held behind the (lockable) MultiThreadedLockableScore
					if crate_types.trait_impls.get(&path).map(|traits|
							traits.iter().any(|t| t == "lightning::routing::scoring::Score")).unwrap_or(false) {
						uniffi.lock_shared.insert(path.clone());
					}
					// Structs which are pure aggregations of their parameters (eg
					// MessageHandler) are mapped as constructible one-shot objects, consumed
					// when passed to a native function.
					if let syn::Fields::Named(fields) = &s.fields {
						let param_names: HashSet<String> = substs.iter().map(|(name, _)| name.clone()).collect();
						let mut aggregate = !fields.named.is_empty();
						for field in fields.named.iter() {
							if let syn::Visibility::Public(_) = field.vis {} else { aggregate = false; break; }
							match &field.ty {
								syn::Type::Path(p) if p.qself.is_none() => {
									match p.path.get_ident() {
										Some(ident) if param_names.contains(&format!("{}", ident)) => {},
										_ => { aggregate = false; break; },
									}
								},
								_ => { aggregate = false; break; },
							}
						}
						if aggregate {
							uniffi.consumable.insert(path.clone());
						}
					}
					uniffi.objects.insert(path, (Some(instantiation), &s.ident));
					progressed = true;
				},
				None => next_generics.push((module, path, s)),
			}
		}
		remaining_generics = next_generics;

		if !progressed {
			if stage < 2 {
				stage += 1;
			} else {
				break;
			}
		}
	}

	// Record which mapped traits' adapters appear in some substitution: generic
	// instantiations (both Deref-bound Arc<Adapter>s and direct by-value adapters) or
	// associated-type projections. Objects filling these traits' slots must export the
	// trait's impl, so they win method-name conflicts (see write_object_trait_impls).
	let mut slot_traits = HashSet::new();
	let mut haystacks: Vec<String> = Vec::new();
	for (_, (instantiation, _)) in uniffi.objects.iter() {
		if let Some(instantiation) = instantiation { haystacks.push(instantiation.clone()); }
	}
	for (_, mt) in uniffi.traits.iter() {
		haystacks.extend(mt.subst_tys.iter().cloned());
		haystacks.extend(mt.assoc_substs.iter().map(|(_, concrete)| concrete.clone()));
	}
	for (trait_path, _) in uniffi.traits.iter() {
		let needle = format!("crate::{}", adapter_path(trait_path));
		if haystacks.iter().any(|hay| hay.contains(&needle)) {
			slot_traits.insert(trait_path.clone());
		}
	}
	uniffi.slot_traits = slot_traits;

	uniffi
}

/// Describes how a (field) type is converted from the native type to a uniffi-exportable one.
enum FieldConv {
	/// A primitive which can simply be copied (u8, u16, u32, u64, i8..i64, f32, f64, bool)
	Prim(String),
	/// A usize, which we map to u64 for FFI purposes
	UsizeAsU64,
	/// A String, cloned across the FFI boundary
	Str,
	/// A fixed-length byte array ([u8; N]), mapped as Vec<u8>
	ByteArr(String),
	/// A Vec<u8>
	Bytes,
	/// A well-known type which is registered with uniffi as a "custom type" (passed over the FFI
	/// as a byte Vec, see the generated bitcoin_types.rs), used in its native form here.
	CloneNative(String),
	/// Another mapped object type (which is clonable), passed as an Arc'd wrapper object
	Obj(String),
	/// A mirrored unit enum
	UnitEnum(String),
	/// A mirrored enum with fields. The bool indicates whether conversion into the native enum
	/// is fallible.
	MirrorEnum(String, bool),
	/// A mapped object wrapping a generic native type (held via Arc so it can be shared). The
	/// second string is the concrete instantiation of the native type; the bool indicates the
	/// object holds it behind a MultiThreadedLockableScore (see UniffiTypes::lock_shared).
	SharedObj(String, String, bool),
	/// An Option of a convertible type
	Opt(Box<FieldConv>),
	/// A Vec of a convertible type
	List(Box<FieldConv>),
	/// A native tuple of convertible types, mapped as a synthesized uniffi Record (see
	/// UniffiTypes::tuples) with the elements as fields lettered a, b, c... The string is the
	/// record's name.
	Tuple(Vec<FieldConv>, String),
}

/// The letter-name of the idx'th tuple record field (or enum tuple-variant field)
fn tuple_field_name(idx: usize) -> char {
	('a' as u8 + idx as u8) as char
}

impl FieldConv {
	/// The uniffi-exportable Rust type we map to
	fn uniffi_ty(&self) -> String {
		match self {
			FieldConv::Prim(p) => p.clone(),
			FieldConv::UsizeAsU64 => "u64".to_owned(),
			FieldConv::Str => "String".to_owned(),
			FieldConv::ByteArr(_)|FieldConv::Bytes => "Vec<u8>".to_owned(),
			FieldConv::CloneNative(path) => path.clone(),
			FieldConv::Obj(path) => format!("std::sync::Arc<crate::{}>", path),
			FieldConv::UnitEnum(path) => format!("crate::{}", path),
			FieldConv::MirrorEnum(path, _) => format!("crate::{}", path),
			FieldConv::SharedObj(path, _, _) => format!("std::sync::Arc<crate::{}>", path),
			FieldConv::Opt(inner) => format!("Option<{}>", inner.uniffi_ty()),
			FieldConv::List(inner) => format!("Vec<{}>", inner.uniffi_ty()),
			FieldConv::Tuple(_, name) => format!("crate::tuples::{}", name),
		}
	}
	/// An expression converting `expr` (which evaluates to a reference to the native type) into
	/// the mapped type returned by uniffi_ty.
	fn conv_expr(&self, expr: &str) -> String {
		match self {
			FieldConv::Prim(_) => format!("*{}", expr),
			FieldConv::UsizeAsU64 => format!("(*{}) as u64", expr),
			FieldConv::Str => format!("{}.clone()", expr),
			FieldConv::ByteArr(_) => format!("{}.to_vec()", expr),
			FieldConv::Bytes => format!("{}.clone()", expr),
			FieldConv::CloneNative(_) => format!("Clone::clone({})", expr),
			FieldConv::Obj(path) => format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new(Clone::clone({})) }})", path, expr),
			FieldConv::UnitEnum(path) => format!("crate::{}::from_native({})", path, expr),
			FieldConv::MirrorEnum(path, _) => format!("crate::{}::from_native({})", path, expr),
			FieldConv::SharedObj(path, _, locked) => {
				if *locked {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new(Clone::clone({}))) }})", path, expr)
				} else {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new(Clone::clone({})) }})", path, expr)
				}
			},
			FieldConv::Opt(inner) => format!("{}.as_ref().map(|inner_val| {})", expr, inner.conv_expr("inner_val")),
			FieldConv::List(inner) => format!("{}.iter().map(|inner_val| {}).collect()", expr, inner.conv_expr("inner_val")),
			FieldConv::Tuple(elems, name) => {
				let mut fields = String::new();
				for (idx, elem) in elems.iter().enumerate() {
					fields.push_str(&format!("{}: {}, ", tuple_field_name(idx),
						elem.conv_expr(&format!("(&({}).{})", expr, idx))));
				}
				format!("crate::tuples::{} {{ {}}}", name, fields)
			},
		}
	}
	/// The native Rust type being mapped, printed with full paths (valid in any module of the
	/// generated crate).
	fn native_ty(&self) -> String {
		match self {
			FieldConv::Prim(p) => p.clone(),
			FieldConv::UsizeAsU64 => "usize".to_owned(),
			FieldConv::Str => "String".to_owned(),
			FieldConv::ByteArr(len) => format!("[u8; {}]", len),
			FieldConv::Bytes => "Vec<u8>".to_owned(),
			FieldConv::CloneNative(path) => path.clone(),
			FieldConv::Obj(path) => path.clone(),
			FieldConv::UnitEnum(path) => path.clone(),
			FieldConv::MirrorEnum(path, _) => path.clone(),
			FieldConv::SharedObj(_, instantiation, _) => instantiation.clone(),
			FieldConv::Opt(inner) => format!("Option<{}>", inner.native_ty()),
			FieldConv::List(inner) => format!("Vec<{}>", inner.native_ty()),
			FieldConv::Tuple(elems, _) =>
				format!("({})", elems.iter().map(|e| e.native_ty()).collect::<Vec<_>>().join(", ")),
		}
	}
	/// An expression converting `expr` (which evaluates to an owned instance of the native type)
	/// into the mapped type returned by uniffi_ty. Unlike conv_expr, never requires the native
	/// type be clonable.
	fn to_owned_expr(&self, expr: &str) -> String {
		match self {
			FieldConv::Prim(_) => expr.to_owned(),
			FieldConv::UsizeAsU64 => format!("{} as u64", expr),
			FieldConv::Str => expr.to_owned(),
			FieldConv::ByteArr(_) => format!("{}.to_vec()", expr),
			FieldConv::Bytes => expr.to_owned(),
			FieldConv::CloneNative(_) => expr.to_owned(),
			FieldConv::Obj(path) => format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new({}) }})", path, expr),
			FieldConv::UnitEnum(path) => format!("crate::{}::from_native(&{})", path, expr),
			FieldConv::MirrorEnum(path, _) => format!("crate::{}::from_native(&{})", path, expr),
			FieldConv::SharedObj(path, _, locked) => {
				if *locked {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new({})) }})", path, expr)
				} else {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new({}) }})", path, expr)
				}
			},
			FieldConv::Opt(inner) => format!("{}.map(|inner_ret| {})", expr, inner.to_owned_expr("inner_ret")),
			FieldConv::List(inner) => format!("{}.into_iter().map(|inner_ret| {}).collect()", expr, inner.to_owned_expr("inner_ret")),
			FieldConv::Tuple(elems, name) => {
				let mut pat = String::new();
				let mut fields = String::new();
				for (idx, elem) in elems.iter().enumerate() {
					if idx != 0 { pat.push_str(", "); }
					pat.push_str(&format!("orig_{}", tuple_field_name(idx)));
					fields.push_str(&format!("{}: {}, ", tuple_field_name(idx),
						elem.to_owned_expr(&format!("orig_{}", tuple_field_name(idx)))));
				}
				format!("{{ let ({}) = {}; crate::tuples::{} {{ {}}} }}", pat, expr, name, fields)
			},
		}
	}
	/// Returns true if from_conv_expr for this conversion (or a subconversion) requires a
	/// `Result<_, crate::LdkError>`-returning context (ie uses the `?` operator).
	fn from_conv_fallible(&self) -> bool {
		match self {
			FieldConv::ByteArr(_) => true,
			FieldConv::MirrorEnum(_, fallible) => *fallible,
			FieldConv::Opt(inner)|FieldConv::List(inner) => inner.from_conv_fallible(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.from_conv_fallible()),
			_ => false,
		}
	}
	/// Like from_conv_expr, but panics on invalid data (eg wrong-length byte arrays) rather than
	/// using the `?` operator, for contexts (like trait implementations called by native code)
	/// where no error can be returned. Invalid data from a (foreign) trait implementation is a
	/// bug in that implementation.
	fn from_conv_expr_or_panic(&self, expr: &str) -> String {
		match self {
			FieldConv::ByteArr(len) =>
				format!("TryInto::<[u8; {}]>::try_into({}).expect(\"trait implementations must return the correct number of bytes\")", len, expr),
			FieldConv::MirrorEnum(path, fallible) => {
				if *fallible {
					format!("{}.into_native().expect(\"trait implementations must return enums containing correctly-sized byte arrays\")", expr)
				} else {
					format!("{}.into_native()", expr)
				}
			},
			FieldConv::Opt(inner) => {
				if inner.from_conv_fallible() {
					format!("{}.map(|inner_arg| {})", expr, inner.from_conv_expr_or_panic("inner_arg"))
				} else {
					self.from_conv_expr(expr)
				}
			},
			FieldConv::List(inner) => {
				if inner.from_conv_fallible() {
					format!("{}.into_iter().map(|inner_arg| {}).collect()", expr, inner.from_conv_expr_or_panic("inner_arg"))
				} else {
					self.from_conv_expr(expr)
				}
			},
			FieldConv::Tuple(elems, _) => {
				if self.from_conv_fallible() {
					let mut tup = String::new();
					for (idx, elem) in elems.iter().enumerate() {
						if idx != 0 { tup.push_str(", "); }
						tup.push_str(&elem.from_conv_expr_or_panic(&format!("tuple_conv_val.{}", tuple_field_name(idx))));
					}
					format!("{{ let tuple_conv_val = {}; ({}) }}", expr, tup)
				} else {
					self.from_conv_expr(expr)
				}
			},
			_ => self.from_conv_expr(expr),
		}
	}
	/// An expression converting `expr` (which evaluates to an owned instance of the mapped type
	/// returned by uniffi_ty) back into the native type. If from_conv_fallible returns true the
	/// expression uses the `?` operator and must be written in a
	/// `Result<_, crate::LdkError>`-returning context.
	fn from_conv_expr(&self, expr: &str) -> String {
		match self {
			FieldConv::Prim(_) => expr.to_owned(),
			FieldConv::UsizeAsU64 => format!("{} as usize", expr),
			FieldConv::Str => expr.to_owned(),
			FieldConv::ByteArr(_) => format!("{}.try_into().map_err(|_| crate::LdkError::Decode {{ msg: \"byte array of invalid length\".to_owned() }})?", expr),
			FieldConv::Bytes => expr.to_owned(),
			FieldConv::CloneNative(_) => expr.to_owned(),
			FieldConv::Obj(_) => format!("{{ let inner_lock = {}.inner.read().unwrap(); Clone::clone(&*inner_lock) }}", expr),
			FieldConv::UnitEnum(_) => format!("{}.into_native()", expr),
			FieldConv::MirrorEnum(_, fallible) =>
				format!("{}.into_native(){}", expr, if *fallible { "?" } else { "" }),
			FieldConv::SharedObj(_, _, locked) => {
				if *locked {
					format!("Clone::clone(&*lightning::routing::scoring::LockableScore::read_lock(&*{}.inner))", expr)
				} else {
					format!("Clone::clone(&*{}.inner)", expr)
				}
			},
			FieldConv::Opt(inner) => {
				if inner.from_conv_fallible() {
					format!("{}.map(|inner_arg| -> Result<_, crate::LdkError> {{ Ok({}) }}).transpose()?", expr, inner.from_conv_expr("inner_arg"))
				} else {
					format!("{}.map(|inner_arg| {})", expr, inner.from_conv_expr("inner_arg"))
				}
			},
			FieldConv::List(inner) => {
				if inner.from_conv_fallible() {
					format!("{}.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> {{ Ok({}) }}).collect::<Result<Vec<_>, crate::LdkError>>()?", expr, inner.from_conv_expr("inner_arg"))
				} else {
					format!("{}.into_iter().map(|inner_arg| {}).collect()", expr, inner.from_conv_expr("inner_arg"))
				}
			},
			FieldConv::Tuple(elems, _) => {
				let mut tup = String::new();
				for (idx, elem) in elems.iter().enumerate() {
					if idx != 0 { tup.push_str(", "); }
					tup.push_str(&elem.from_conv_expr(&format!("tuple_conv_val.{}", tuple_field_name(idx))));
				}
				format!("{{ let tuple_conv_val = {}; ({}) }}", expr, tup)
			},
		}
	}
	/// A short type-derived token used to build synthesized tuple Record names
	fn name_token(&self) -> String {
		match self {
			FieldConv::Prim(p) => {
				let stripped = p.rsplitn(2, "::").next().unwrap();
				let mut c = stripped.chars();
				c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
			},
			FieldConv::UsizeAsU64 => "U64".to_owned(),
			FieldConv::Str => "String".to_owned(),
			FieldConv::ByteArr(_)|FieldConv::Bytes => "Bytes".to_owned(),
			// The uniffi-visible names of custom types differ from their native path (eg
			// ECDSASignature vs Signature), so look the alias up to keep names unambiguous
			FieldConv::CloneNative(path) => well_known_custom_type(path)
				.expect("CloneNative paths are canonical").1.to_owned(),
			FieldConv::Obj(path)|FieldConv::SharedObj(path, _, _)|FieldConv::UnitEnum(path)|
			FieldConv::MirrorEnum(path, _) => path.rsplitn(2, "::").next().unwrap().to_owned(),
			FieldConv::Opt(inner) => format!("Option{}", inner.name_token()),
			FieldConv::List(inner) => format!("Vec{}", inner.name_token()),
			FieldConv::Tuple(_, name) => name.clone(),
		}
	}
}

/// Extracts the first generic type argument of the last path segment, if any (eg the T in
/// Option<T>).
fn first_type_arg(path: &syn::Path) -> Option<&syn::Type> {
	if let syn::PathArguments::AngleBracketed(args) = &path.segments.last().unwrap().arguments {
		for arg in args.args.iter() {
			if let syn::GenericArgument::Type(t) = arg {
				return Some(t);
			}
		}
	}
	None
}

/// Maps a native field type into a FieldConv describing how we map it into the uniffi crate, or
/// None if we cannot (yet) map fields of this type.
///
/// If require_clonable_objs is set, mapped object types are only returned if the native type is
/// clonable (required anywhere the conversion may need to clone the native object, ie anywhere
/// other than owned-return-value conversions).
fn map_field_ty(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, require_clonable_objs: bool) -> Option<FieldConv> {
	match ty {
		syn::Type::Path(p) => {
			if p.qself.is_some() { return None; }
			let resolved = resolver.maybe_resolve_path(&p.path, None)?;
			match &resolved as &str {
				// Note that u128 is passed over the FFI as 16 LE bytes (see custom_types.rs)
				"u8"|"u16"|"u32"|"u64"|"u128"|"i8"|"i16"|"i32"|"i64"|"f32"|"f64"|"bool" =>
					Some(FieldConv::Prim(resolved)),
				// uniffi natively supports Duration and SystemTime (both of which are Copy), so
				// simply pass them through.
				"core::time::Duration"|"std::time::Duration" =>
					Some(FieldConv::Prim("std::time::Duration".to_owned())),
				"std::time::SystemTime" =>
					Some(FieldConv::Prim("std::time::SystemTime".to_owned())),
				"usize" => Some(FieldConv::UsizeAsU64),
				"String" => Some(FieldConv::Str),
				"Vec" => {
					let inner = first_type_arg(&p.path)?;
					if let syn::Type::Path(inner_p) = inner {
						if inner_p.qself.is_none() {
							if let Some(inner_resolved) = resolver.maybe_resolve_path(&inner_p.path, None) {
								if inner_resolved == "u8" { return Some(FieldConv::Bytes); }
							}
						}
					}
					map_field_ty(inner, resolver, crate_types, uniffi, require_clonable_objs).map(|c| FieldConv::List(Box::new(c)))
				},
				"Option" => {
					let inner = first_type_arg(&p.path)?;
					map_field_ty(inner, resolver, crate_types, uniffi, require_clonable_objs).map(|c| FieldConv::Opt(Box::new(c)))
				},
				_ => {
					if let Some((canonical_path, _)) = well_known_custom_type(&resolved) {
						Some(FieldConv::CloneNative(canonical_path.to_owned()))
					} else if uniffi.unit_enums.contains_key(&resolved) {
						Some(FieldConv::UnitEnum(resolved))
					} else if let Some(fallible) = uniffi.mirror_enums.get(&resolved) {
						Some(FieldConv::MirrorEnum(resolved, *fallible))
					} else if let Some((shared_instantiation, _)) = uniffi.objects.get(&resolved) {
						if uniffi.consumable.contains(&resolved) { return None; }
						if require_clonable_objs && !crate_types.is_clonable(&format!("crate::{}", resolved)) {
							return None;
						}
						if let Some(instantiation) = shared_instantiation {
							let locked = uniffi.lock_shared.contains(&resolved);
							Some(FieldConv::SharedObj(resolved, instantiation.clone(), locked))
						} else {
							Some(FieldConv::Obj(resolved))
						}
					} else { None }
				},
			}
		},
		syn::Type::Array(arr) => {
			if let syn::Type::Path(elem_p) = &*arr.elem {
				if elem_p.qself.is_none() {
					if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path, None) {
						if elem_resolved == "u8" {
							// Only literal lengths are supported, as we sometimes need to print
							// the array type outside the context where the length was defined.
							if let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(len), .. }) = &arr.len {
								return Some(FieldConv::ByteArr(len.base10_digits().to_owned()));
							}
						}
					}
				}
			}
			None
		},
		// (Non-empty) tuples are mapped as synthesized uniffi Records with lettered fields,
		// named after their element types (the C bindings similarly generate C2Tuple_* structs)
		syn::Type::Tuple(tup) if !tup.elems.is_empty() => {
			let mut elems = Vec::with_capacity(tup.elems.len());
			for elem in tup.elems.iter() {
				elems.push(map_field_ty(elem, resolver, crate_types, uniffi, require_clonable_objs)?);
			}
			let mut name = "Tuple".to_owned();
			for elem in elems.iter() {
				name.push_str(&elem.name_token());
			}
			uniffi.tuples.borrow_mut().entry(name.clone())
				.or_insert_with(|| elems.iter().map(|e| e.uniffi_ty()).collect());
			Some(FieldConv::Tuple(elems, name))
		},
		_ => None,
	}
}

/// A substitution for a generic type parameter of a mapped generic type.
#[derive(Clone)]
pub enum ParamSubst {
	/// The parameter is a Deref to a mapped trait, substituted with an Arc of the trait's
	/// adapter struct. Contains the (resolved) path of the mapped trait.
	TraitAdapter(String),
	/// The parameter is a Deref to (a concrete instantiation of) another mapped generic type,
	/// substituted with an Arc of what the object's wrapper holds (the native instantiation,
	/// or a MultiThreadedLockableScore of it for lock-shared scorers). Contains the (resolved)
	/// path of the mapped object and the Arc'd type.
	SharedObjParam(String, String),
	/// The parameter is bounded directly by a mapped trait (eg Descriptor: SocketDescriptor,
	/// Signer: EcdsaChannelSigner), substituted with the trait's adapter struct itself (by
	/// value, like the C bindings use their jump-table struct). Contains the (resolved) path
	/// of the mapped trait.
	DirectAdapter(String),
	/// The parameter is a Deref to a trait whose only mapped implementor is an empty struct
	/// (eg IgnoringMessageHandler), substituted with an Arc of a freshly-constructed one.
	/// Contains the implementor's path and its construction suffix.
	EmptyArc(String, String),
}

impl ParamSubst {
	/// The concrete native type substituted for the generic parameter
	fn native_ty(&self) -> String {
		match self {
			ParamSubst::TraitAdapter(trait_path) =>
				format!("std::sync::Arc<crate::{}>", adapter_path(trait_path)),
			ParamSubst::SharedObjParam(_, instantiation) =>
				format!("std::sync::Arc<{}>", instantiation),
			ParamSubst::DirectAdapter(trait_path) => format!("crate::{}", adapter_path(trait_path)),
			ParamSubst::EmptyArc(path, _) => format!("std::sync::Arc<{}>", path),
		}
	}
}

/// The path (within the generated crate, without the leading crate::) of the adapter struct
/// which implements the native trait at the given path for uniffi trait implementations.
fn adapter_path(trait_path: &str) -> String {
	let mut it = trait_path.rsplitn(2, "::");
	let name = it.next().unwrap();
	let module = it.next().unwrap();
	format!("{}::{}Adapter", module, name)
}

/// Describes how a native function argument is mapped from a uniffi-exportable type.
enum ArgConv {
	/// The native function takes the type by value
	Owned(FieldConv),
	/// The native function takes a reference to the type
	Ref(FieldConv),
	/// The native function takes a slice of the (infallibly-convertible) type
	RefSlice(FieldConv),
	/// The native function takes a generic parameter directly, converted per its substitution
	Param(ParamSubst),
	/// The native function takes an Option of a generic parameter
	OptParam(ParamSubst),
	/// The native function takes a secp256k1 context, which is not exposed over the FFI at all
	/// (the global context is passed instead)
	SkipSecp,
	/// The native function takes a (possibly mutable) reference to a generic parameter,
	/// converted per its substitution and passed via a call-scoped temporary. The bool
	/// indicates a mutable reference.
	RefParam(ParamSubst, bool),
	/// The native function takes a consumable aggregate (eg MessageHandler) by value, moving
	/// the native object out of the wrapper (which panics if used again). Contains the type's
	/// path, ident, and native instantiation.
	Consume(String, String, String),
	/// The native function takes the (generic) GossipSync enum, special-cased (like the C
	/// bindings hand-map it) as an optional P2PGossipSync. Contains the turbofished native
	/// enum type.
	GossipSync(String),
	/// The native function takes a non-Clone value object by value, which is rebuilt
	/// field-by-field from the wrapper (eg OptionalOfferPaymentParams). Contains the type's
	/// path and its field names (which are all public, see UniffiTypes::value_fields).
	OwnedRebuild(String, Vec<String>),
	/// The native function takes a reference to an Option of a generic parameter (eg
	/// NetworkGraph::update_channel_from_announcement's utxo lookup), converted per the
	/// parameter's substitution and passed via a call-scoped temporary.
	RefOptParam(ParamSubst),
}

impl ParamSubst {
	/// The uniffi-exportable Rust type an argument of this parameter type is taken as
	fn arg_uniffi_ty(&self) -> String {
		match self {
			ParamSubst::TraitAdapter(trait_path)|ParamSubst::DirectAdapter(trait_path) =>
				format!("std::sync::Arc<dyn crate::{}>", trait_path),
			ParamSubst::SharedObjParam(path, _)|ParamSubst::EmptyArc(path, _) =>
				format!("std::sync::Arc<crate::{}>", path),
		}
	}
	/// An expression converting the owned uniffi argument `arg` into the native parameter type
	fn arg_conv_expr(&self, arg: &str) -> String {
		match self {
			ParamSubst::TraitAdapter(trait_path) =>
				format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", adapter_path(trait_path), arg),
			ParamSubst::SharedObjParam(_, _) => format!("std::sync::Arc::clone(&{}.inner)", arg),
			ParamSubst::DirectAdapter(trait_path) =>
				format!("crate::{} {{ inner: {} }}", adapter_path(trait_path), arg),
			// The passed object is only witness to the (stateless) implementor's use - a fresh
			// instance is constructed for the native side
			ParamSubst::EmptyArc(path, suffix) =>
				format!("{{ let _ = {}; std::sync::Arc::new({}{}) }}", arg, path, suffix),
		}
	}
}

impl ArgConv {
	/// The uniffi-exportable Rust type of the argument
	fn uniffi_ty(&self) -> String {
		match self {
			ArgConv::Owned(conv)|ArgConv::Ref(conv) => conv.uniffi_ty(),
			ArgConv::RefSlice(conv) => format!("Vec<{}>", conv.uniffi_ty()),
			ArgConv::Param(subst) => subst.arg_uniffi_ty(),
			ArgConv::OptParam(subst) => format!("Option<{}>", subst.arg_uniffi_ty()),
			ArgConv::RefParam(subst, _) => subst.arg_uniffi_ty(),
			ArgConv::Consume(path, _, _) => format!("std::sync::Arc<crate::{}>", path),
			ArgConv::GossipSync(_) =>
				"Option<std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>>".to_owned(),
			ArgConv::OwnedRebuild(path, _) => format!("std::sync::Arc<crate::{}>", path),
			ArgConv::RefOptParam(subst) => format!("Option<{}>", subst.arg_uniffi_ty()),
			ArgConv::SkipSecp => unreachable!("skipped arguments have no uniffi type"),
		}
	}
	/// The native Rust type of the argument, for arguments the native function takes by value
	/// (None for reference arguments, which never appear in owned-value positions).
	fn owned_native_ty(&self) -> Option<String> {
		match self {
			ArgConv::Owned(conv) => Some(conv.native_ty()),
			ArgConv::Ref(_)|ArgConv::RefSlice(_) => None,
			ArgConv::Param(subst) => Some(subst.native_ty()),
			ArgConv::OptParam(subst) => Some(format!("Option<{}>", subst.native_ty())),
			ArgConv::RefParam(_, _)|ArgConv::RefOptParam(_)|ArgConv::SkipSecp|ArgConv::GossipSync(_) => None,
			ArgConv::Consume(_, _, instantiation) => Some(instantiation.clone()),
			ArgConv::OwnedRebuild(path, _) => Some(path.clone()),
		}
	}
	/// Returns true if conv_expr uses the `?` operator
	fn fallible(&self) -> bool {
		match self {
			ArgConv::Owned(conv)|ArgConv::Ref(conv) => conv.from_conv_fallible(),
			ArgConv::RefSlice(_) => false,
			ArgConv::Param(_)|ArgConv::OptParam(_)|ArgConv::RefParam(_, _)|ArgConv::RefOptParam(_)|ArgConv::SkipSecp => false,
			ArgConv::Consume(_, _, _)|ArgConv::GossipSync(_)|ArgConv::OwnedRebuild(_, _) => false,
		}
	}
	/// An expression converting the owned uniffi argument `arg` into what the native fn expects
	fn conv_expr(&self, arg: &str) -> String {
		match self {
			ArgConv::Owned(conv) => conv.from_conv_expr(arg),
			ArgConv::Ref(conv) => match conv {
				// Borrow the native object via a (call-scoped) read guard, no clone required
				FieldConv::Obj(_) => format!("&*{}.inner.read().unwrap()", arg),
				FieldConv::SharedObj(_, _, locked) => {
					if *locked {
						format!("&*lightning::routing::scoring::LockableScore::read_lock(&*{}.inner)", arg)
					} else {
						format!("&*{}.inner", arg)
					}
				},
				// No conversion needed, just borrow (&String coerces to &str, &Vec<u8> to &[u8])
				FieldConv::Prim(_)|FieldConv::Str|FieldConv::Bytes|FieldConv::CloneNative(_) =>
					format!("&{}", arg),
				_ => format!("&({})", conv.from_conv_expr(arg)),
			},
			ArgConv::RefSlice(conv) =>
				format!("&{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>()[..]", arg, conv.from_conv_expr("inner_arg")),
			ArgConv::Param(subst) => subst.arg_conv_expr(arg),
			ArgConv::OptParam(subst) =>
				format!("{}.map(|inner_arg| {})", arg, subst.arg_conv_expr("inner_arg")),
			ArgConv::RefParam(subst, mutable) =>
				format!("&{}({})", if *mutable { "mut " } else { "" }, subst.arg_conv_expr(arg)),
			ArgConv::RefOptParam(subst) =>
				format!("&{}.map(|inner_arg| {})", arg, subst.arg_conv_expr("inner_arg")),
			ArgConv::Consume(_, ident, _) =>
				format!("{}.inner.lock().unwrap().take().expect(\"{} was already moved into a consumer\")", arg, ident),
			ArgConv::GossipSync(enum_ty) =>
				format!("match {} {{ Some(gs) => {}::P2P(std::sync::Arc::clone(&gs.inner)), None => {}::None }}", arg, enum_ty, enum_ty),
			ArgConv::OwnedRebuild(path, fields) => {
				let mut init = String::new();
				for field in fields.iter() {
					init.push_str(&format!("{}: Clone::clone(&obj_lock.{}), ", field, field));
				}
				format!("{{ let obj_lock = {}.inner.read().unwrap(); {} {{ {}}} }}", arg, path, init)
			},
			// The global context stands in for skipped secp context arguments
			ArgConv::SkipSecp => "&bitcoin::secp256k1::global::SECP256K1".to_owned(),
		}
	}
}

/// Maps a native function argument type into an ArgConv, or None if we cannot (yet) map
/// arguments of this type. param_substs contains the substitutions for any in-scope generic
/// parameters (which may appear directly as argument types).
fn map_arg_ty(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, param_substs: &HashMap<String, ParamSubst>) -> Option<ArgConv> {
	match ty {
		syn::Type::Reference(r) => {
			if let syn::Type::Path(p) = &*r.elem {
				if let Some(ident) = p.path.get_ident() {
					if let Some(subst) = param_substs.get(&format!("{}", ident)) {
						return Some(ArgConv::RefParam(subst.clone(), r.mutability.is_some()));
					}
				}
				// &Option<P> where P is an in-scope generic parameter
				if p.qself.is_none() && r.mutability.is_none() &&
						resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("Option") {
					if let Some(syn::Type::Path(inner_p)) = first_type_arg(&p.path) {
						if let Some(inner_ident) = inner_p.path.get_ident() {
							if let Some(subst) = param_substs.get(&format!("{}", inner_ident)) {
								return Some(ArgConv::RefOptParam(subst.clone()));
							}
						}
					}
				}
			}
			if r.mutability.is_some() { return None; }
			match &*r.elem {
				syn::Type::Slice(s) => {
					if let syn::Type::Path(elem_p) = &*s.elem {
						if elem_p.qself.is_none() {
							if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path, None) {
								if elem_resolved == "u8" { return Some(ArgConv::Ref(FieldConv::Bytes)); }
							}
						}
					}
					let inner = map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?;
					if inner.from_conv_fallible() { return None; }
					Some(ArgConv::RefSlice(inner))
				},
				syn::Type::Path(p) if p.qself.is_none() => {
					let resolved = resolver.maybe_resolve_path(&p.path, None)?;
					if is_secp_ctx_path(&resolved) {
						return Some(ArgConv::SkipSecp);
					}
					if resolved == "str" {
						return Some(ArgConv::Ref(FieldConv::Str));
					}
					// &Script arguments are taken as (owned) ScriptBufs, which deref-coerce
					match &resolved as &str {
						"bitcoin::Script"|"bitcoin::script::Script"|"bitcoin::blockdata::script::Script" =>
							return Some(ArgConv::Ref(FieldConv::CloneNative("bitcoin::script::ScriptBuf".to_owned()))),
						_ => {},
					}
					// References to mapped objects can be passed by borrowing the wrapped native
					// object directly, without requiring the native type be clonable.
					if let Some((shared_instantiation, _)) = uniffi.objects.get(&resolved) {
						if well_known_custom_type(&resolved).is_none() {
							if let Some(instantiation) = shared_instantiation {
								let locked = uniffi.lock_shared.contains(&resolved);
								return Some(ArgConv::Ref(FieldConv::SharedObj(resolved, instantiation.clone(), locked)));
							} else {
								return Some(ArgConv::Ref(FieldConv::Obj(resolved)));
							}
						}
					}
					Some(ArgConv::Ref(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?))
				},
				_ => Some(ArgConv::Ref(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?)),
			}
		},
		syn::Type::Path(p) if p.qself.is_none() => {
			// Arguments typed as an in-scope generic parameter are passed as the parameter's
			// substituted type.
			if let Some(ident) = p.path.get_ident() {
				if let Some(subst) = param_substs.get(&format!("{}", ident)) {
					return Some(ArgConv::Param(subst.clone()));
				}
			}
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path, None) {
				// The GossipSync enum (generic over both sync types) is special-cased as an
				// optional P2PGossipSync, like the C bindings hand-map it
				if resolved == "lightning_background_processor::GossipSync" {
					let p2p = match uniffi.objects.get("lightning::routing::gossip::P2PGossipSync") {
						Some((Some(inst), _)) => format!("std::sync::Arc<{}>", inst),
						_ => return None,
					};
					let rgs = match uniffi.objects.get("lightning_rapid_gossip_sync::RapidGossipSync") {
						Some((Some(inst), _)) => format!("std::sync::Arc<{}>", inst),
						_ => return None,
					};
					let graph = match uniffi.objects.get("lightning::routing::gossip::NetworkGraph") {
						Some((Some(inst), _)) => format!("std::sync::Arc<{}>", inst),
						_ => return None,
					};
					let enum_ty = format!("lightning_background_processor::GossipSync::<{}, {}, {}, std::sync::Arc<crate::lightning::routing::utxo::UtxoLookupAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>", p2p, rgs, graph);
					return Some(ArgConv::GossipSync(enum_ty));
				}
				if uniffi.consumable.contains(&resolved) {
					let (instantiation, ident) = match uniffi.objects.get(&resolved) {
						Some((Some(instantiation), ident)) => (instantiation.clone(), format!("{}", ident)),
						_ => unreachable!("consumable types are mapped generic objects"),
					};
					return Some(ArgConv::Consume(resolved, ident, instantiation));
				}
			}
			// Option<P> where P is an in-scope generic parameter
			if resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("Option") {
				if let Some(syn::Type::Path(inner_p)) = first_type_arg(&p.path) {
					if let Some(inner_ident) = inner_p.path.get_ident() {
						if let Some(subst) = param_substs.get(&format!("{}", inner_ident)) {
							return Some(ArgConv::OptParam(subst.clone()));
						}
					}
				}
			}
			if let Some(conv) = map_field_ty(ty, resolver, crate_types, uniffi, true) {
				return Some(ArgConv::Owned(conv));
			}
			// By-value arguments of non-Clone value objects (eg pay_for_offer's
			// OptionalOfferPaymentParams) are rebuilt field-by-field from the wrapper, which
			// works whenever all the struct's fields are public
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path, None) {
				if let Some((None, _)) = uniffi.objects.get(&resolved) {
					if let Some(fields) = uniffi.value_fields.get(&resolved) {
						return Some(ArgConv::OwnedRebuild(resolved, fields.clone()));
					}
				}
			}
			None
		},
		_ => Some(ArgConv::Owned(map_field_ty(ty, resolver, crate_types, uniffi, true)?)),
	}
}

/// Describes how a native trait-method argument is mapped into a uniffi-exportable type. Note
/// that this is the opposite direction from ArgConv: the native side calls into a
/// (possibly-foreign) trait implementation, so arguments are converted native-to-uniffi.
enum TraitArgConv {
	/// The native trait method receives the type by value
	Owned(FieldConv),
	/// The native trait method receives a reference to the type
	Ref(FieldConv),
	/// The native trait method receives a slice of the type
	RefSlice(FieldConv),
	/// The native trait method receives a slice of references to the type
	RefSliceOfRefs(FieldConv),
	/// The native trait method receives a &str
	RefStr,
	/// The native trait method receives a &Script (passed to the implementation as an owned
	/// ScriptBuf)
	RefScript,
	/// The native trait method receives an Option of a reference to the type
	OptRef(FieldConv),
	/// The native trait method receives an Option of a slice of the type (of references to the
	/// type, if the bool is set)
	OptRefSlice(FieldConv, bool),
	/// The native trait method receives a secp256k1 context, which is not passed to the
	/// (possibly-foreign) implementation at all. Contains the native type to print in
	/// signatures.
	SkipSecp(String),
	/// The native trait method receives a &TransactionData (a slice of
	/// (index-in-block, &Transaction) tuples, eg Confirm::transactions_confirmed), passed to
	/// the implementation as a Vec of the corresponding owned tuple Record.
	TxData,
	/// The native trait method is generic over this argument's type, converted per the
	/// parameter's substitution. Note that methods with such arguments prevent generating an
	/// adapter for the trait (the native-to-uniffi direction would require wrapping a native
	/// implementation in a uniffi one), leaving the trait usable only via objects' native
	/// implementations.
	Param(ParamSubst),
}

impl TraitArgConv {
	/// The uniffi-exportable Rust type of the argument
	fn uniffi_ty(&self) -> String {
		match self {
			TraitArgConv::Owned(conv)|TraitArgConv::Ref(conv) => conv.uniffi_ty(),
			TraitArgConv::RefSlice(conv)|TraitArgConv::RefSliceOfRefs(conv) =>
				format!("Vec<{}>", conv.uniffi_ty()),
			TraitArgConv::RefStr => "String".to_owned(),
			TraitArgConv::RefScript => "bitcoin::script::ScriptBuf".to_owned(),
			TraitArgConv::OptRef(conv) => format!("Option<{}>", conv.uniffi_ty()),
			TraitArgConv::OptRefSlice(conv, _) => format!("Option<Vec<{}>>", conv.uniffi_ty()),
			TraitArgConv::TxData => "Vec<crate::tuples::TupleU64Transaction>".to_owned(),
			TraitArgConv::SkipSecp(_) => unreachable!("skipped arguments have no uniffi type"),
			TraitArgConv::Param(subst) => subst.arg_uniffi_ty(),
		}
	}
	/// The native Rust type of the argument, printed with full paths
	fn native_ty(&self) -> String {
		match self {
			TraitArgConv::Owned(conv) => conv.native_ty(),
			TraitArgConv::Ref(conv) => format!("&{}", conv.native_ty()),
			TraitArgConv::RefSlice(conv) => format!("&[{}]", conv.native_ty()),
			TraitArgConv::RefSliceOfRefs(conv) => format!("&[&{}]", conv.native_ty()),
			TraitArgConv::RefStr => "&str".to_owned(),
			TraitArgConv::RefScript => "&bitcoin::script::Script".to_owned(),
			TraitArgConv::OptRef(conv) => format!("Option<&{}>", conv.native_ty()),
			TraitArgConv::OptRefSlice(conv, elem_refs) => {
				if *elem_refs {
					format!("Option<&[&{}]>", conv.native_ty())
				} else {
					format!("Option<&[{}]>", conv.native_ty())
				}
			},
			TraitArgConv::TxData => "&lightning::chain::transaction::TransactionData".to_owned(),
			TraitArgConv::SkipSecp(ty) => ty.clone(),
			TraitArgConv::Param(_) => unreachable!("adapters are not generated for param-generic methods"),
		}
	}
	/// An expression converting the native argument `expr` into the uniffi-exportable type
	fn conv_expr(&self, expr: &str) -> String {
		match self {
			TraitArgConv::Owned(conv) => conv.to_owned_expr(expr),
			TraitArgConv::Ref(conv) => conv.conv_expr(expr),
			TraitArgConv::RefSlice(conv) =>
				format!("{}.iter().map(|inner_val| {}).collect()", expr, conv.conv_expr("inner_val")),
			TraitArgConv::RefSliceOfRefs(conv) =>
				format!("{}.iter().map(|inner_val| {}).collect()", expr, conv.conv_expr("(*inner_val)")),
			TraitArgConv::RefStr => format!("{}.to_owned()", expr),
			TraitArgConv::RefScript => format!("{}.to_owned()", expr),
			TraitArgConv::OptRef(conv) =>
				format!("{}.map(|inner_val| {})", expr, conv.conv_expr("inner_val")),
			TraitArgConv::OptRefSlice(conv, elem_refs) => {
				let inner = if *elem_refs { conv.conv_expr("(*inner_val)") } else { conv.conv_expr("inner_val") };
				format!("{}.map(|slice_val| slice_val.iter().map(|inner_val| {}).collect())", expr, inner)
			},
			TraitArgConv::TxData =>
				format!("{}.iter().map(|(tx_idx, tx)| crate::tuples::TupleU64Transaction {{ a: *tx_idx as u64, b: (*tx).clone() }}).collect()", expr),
			TraitArgConv::SkipSecp(_) => unreachable!("skipped arguments are not passed through"),
			TraitArgConv::Param(_) => unreachable!("adapters are not generated for param-generic methods"),
		}
	}
}

/// Maps a native trait-method argument type into a TraitArgConv, or None if we cannot (yet) map
/// trait arguments of this type.
fn map_trait_arg_ty(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<TraitArgConv> {
	match ty {
		syn::Type::Reference(r) => {
			if r.mutability.is_some() { return None; }
			match &*r.elem {
				syn::Type::Slice(s) => {
					match &*s.elem {
						syn::Type::Reference(elem_r) => {
							if elem_r.mutability.is_some() { return None; }
							Some(TraitArgConv::RefSliceOfRefs(map_field_ty(&elem_r.elem, resolver, crate_types, uniffi, true)?))
						},
						_ => Some(TraitArgConv::RefSlice(map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?)),
					}
				},
				syn::Type::Path(p) if p.qself.is_none() => {
					let resolved = resolver.maybe_resolve_path(&p.path, None)?;
					if is_secp_ctx_path(&resolved) {
						let ctx_ty = if let Some(syn::Type::Path(arg_p)) = first_type_arg(&p.path) {
							// Concrete context markers (eg All) must be printed fully-qualified,
							// while method generic parameters are printed as-is.
							match resolver.maybe_resolve_path(&arg_p.path, None) {
								Some(arg_resolved) => {
									let marker = arg_resolved.rsplitn(2, "::").next().unwrap().to_owned();
									format!("bitcoin::secp256k1::{}", marker)
								},
								None => format!("{}", arg_p.path.segments.last().unwrap().ident),
							}
						} else { "bitcoin::secp256k1::All".to_owned() };
						return Some(TraitArgConv::SkipSecp(format!("&bitcoin::secp256k1::Secp256k1<{}>", ctx_ty)));
					}
					if resolved == "lightning::chain::transaction::TransactionData" {
						// TransactionData = [(usize, &Transaction)], mapped as a Vec of the
						// corresponding owned tuple Record (registered here as the alias hides
						// the tuple from map_field_ty)
						let elems = vec![FieldConv::UsizeAsU64,
							FieldConv::CloneNative("bitcoin::transaction::Transaction".to_owned())];
						let mut tuple_name = "Tuple".to_owned();
						for elem in elems.iter() { tuple_name.push_str(&elem.name_token()); }
						uniffi.tuples.borrow_mut().entry(tuple_name)
							.or_insert_with(|| elems.iter().map(|e| e.uniffi_ty()).collect());
						return Some(TraitArgConv::TxData);
					}
					match resolved.as_str() {
						"str" => Some(TraitArgConv::RefStr),
						"bitcoin::Script"|"bitcoin::script::Script"|"bitcoin::blockdata::script::Script" =>
							Some(TraitArgConv::RefScript),
						_ => Some(TraitArgConv::Ref(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?)),
					}
				},
				_ => Some(TraitArgConv::Ref(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?)),
			}
		},
		syn::Type::Path(p) if p.qself.is_none() &&
				resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("Option") => {
			if let Some(syn::Type::Reference(r)) = first_type_arg(&p.path) {
				if r.mutability.is_some() { return None; }
				if let syn::Type::Slice(s) = &*r.elem {
					return match &*s.elem {
						syn::Type::Reference(elem_r) => {
							if elem_r.mutability.is_some() { return None; }
							Some(TraitArgConv::OptRefSlice(map_field_ty(&elem_r.elem, resolver, crate_types, uniffi, true)?, true))
						},
						_ => Some(TraitArgConv::OptRefSlice(map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?, false)),
					};
				}
				return Some(TraitArgConv::OptRef(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?));
			}
			// Owned arguments never require cloning the native object to wrap it
			Some(TraitArgConv::Owned(map_field_ty(ty, resolver, crate_types, uniffi, false)?))
		},
		// Owned arguments never require cloning the native object to wrap it
		_ => Some(TraitArgConv::Owned(map_field_ty(ty, resolver, crate_types, uniffi, false)?)),
	}
}

/// Describes how a native trait-method return value is produced from the uniffi-exportable type
/// returned by the (possibly-foreign) implementation.
enum TraitRet {
	/// The native trait method returns nothing (or the unit type)
	Unit,
	/// The native trait method returns the type by value
	Plain(FieldConv),
	/// The native trait method returns a Result. The uniffi side returns
	/// Result<_, crate::LdkError>, with errors from the foreign implementation converted into
	/// the native error type as described by the TraitErrConv.
	ResultRet(Option<FieldConv>, TraitErrConv),
	/// The native trait method returns an associated type which is projected to a trait
	/// adapter (eg SignerProvider::derive_channel_signer). The uniffi side returns the (dyn)
	/// uniffi trait itself, which the adapter wraps; objects' native implementations wrap
	/// their own concrete associated type into its mapped object. Contains the mapped trait's
	/// path and the associated type's name.
	TraitObj(String, String),
}

/// Describes how an LdkError returned by a (possibly-foreign) trait implementation is converted
/// into the native error type a trait method requires.
enum TraitErrConv {
	/// The native error is an empty struct, constructed out of thin air (the error contents,
	/// beyond the fact that an error occurred, are dropped). The second string is the suffix
	/// required to construct the struct.
	UnitStruct(String, String),
	/// The native error is the unit type
	UnitTuple,
	/// The native error is a &'static str, built by leaking the (rare, small) error message
	StaticStr,
	/// The native error is an io::Error, constructed with ErrorKind::Other and the LdkError as
	/// its source.
	IoError,
	/// The native error is a LightningError, built from the error message with the offending
	/// peer ignored (the least-drastic ErrorAction).
	LightningError,
}

impl TraitRet {
	/// The uniffi-exportable Rust return type (None for no return value)
	fn uniffi_ty(&self) -> Option<String> {
		match self {
			TraitRet::Unit => None,
			TraitRet::Plain(conv) => Some(conv.uniffi_ty()),
			TraitRet::ResultRet(ok, _) =>
				Some(format!("Result<{}, crate::LdkError>", ok.as_ref().map(|c| c.uniffi_ty()).unwrap_or_else(|| "()".to_owned()))),
			TraitRet::TraitObj(trait_path, _) =>
				Some(format!("std::sync::Arc<dyn crate::{}>", trait_path)),
		}
	}
	/// The native Rust return type (None for no return value)
	fn native_ty(&self) -> Option<String> {
		match self {
			TraitRet::Unit => None,
			TraitRet::Plain(conv) => Some(conv.native_ty()),
			TraitRet::ResultRet(ok, err) => {
				let err_ty = match err {
					TraitErrConv::UnitStruct(path, _) => path.clone(),
					TraitErrConv::UnitTuple => "()".to_owned(),
					TraitErrConv::StaticStr => "&'static str".to_owned(),
					TraitErrConv::IoError => "lightning::io::Error".to_owned(),
					TraitErrConv::LightningError => "lightning::ln::msgs::LightningError".to_owned(),
				};
				Some(format!("Result<{}, {}>", ok.as_ref().map(|c| c.native_ty()).unwrap_or_else(|| "()".to_owned()), err_ty))
			},
			TraitRet::TraitObj(trait_path, _) =>
				Some(format!("crate::{}", adapter_path(trait_path))),
		}
	}
}

/// Decides whether a default-implemented trait method is exposed in the mapped uniffi trait
/// anyway, returning its uniffi-side method name if so (or Err(()) if the decision must wait
/// for a pending generic-struct candidate).
///
/// Default bodies which use self (eg MessageRouter's create_compact_blinded_paths, which
/// delegates to another trait method) compose correctly through the trait's adapter and stay
/// hidden - foreign implementations get the native default's behavior. But default bodies
/// which ignore self entirely (eg OffersMessageHandler's release_pending_messages, returning
/// an empty Vec) are stateless constants which implementations override statefully: hiding
/// those loses the override whenever a native implementation is passed through the adapter
/// (eg a ChannelManager serving as an OnionMessenger's offers handler would never release its
/// queued invoice requests). So such methods are exposed - but only when some mapped object
/// actually implements the trait natively (ie an override exists to preserve; foreign-only
/// traits like Persist keep their defaults hidden so foreign implementations need not
/// implement them). The uniffi-side name is prefixed with the trait's name
/// (eg offers_message_handler_release_pending_messages), as objects implementing several such
/// traits (ChannelManager again) would otherwise export colliding method names.
fn defaulted_method_inclusion(m: &syn::TraitItemMethod, trait_path: &str, assoc_substs: &[(String, String)], resolver: &ImportResolver, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_structs: &HashSet<String>) -> Result<Option<String>, ()> {
	use quote::ToTokens;
	let block = match &m.default {
		Some(block) => block,
		None => return Ok(None),
	};
	if block.to_token_stream().to_string().contains("self") { return Ok(None); }
	if export_status(&m.attrs) != ExportStatus::Export { return Ok(None); }
	let implementors = match crate_types.traits_impld.get(trait_path) {
		Some(implementors) => implementors,
		None => return Ok(None),
	};
	// Returns true if the given implementor's own trait impl block overrides this method
	// (blanket impls, whose self type is a type parameter, never match)
	let overrides = |imp: &String| -> bool {
		let mut imp_it = imp.rsplitn(2, "::");
		let imp_ident = imp_it.next().unwrap();
		let imp_module = match imp_it.next() { Some(imp_module) => imp_module, None => return false };
		let imp_items = match libast.modules.get(imp_module) { Some(astmod) => &astmod.items, None => return false };
		let imp_crate = imp_module.splitn(2, "::").next().unwrap();
		let imp_resolver = ImportResolver::new(imp_crate, libast, imp_module, imp_items);
		for item in imp_items.iter() {
			if let syn::Item::Impl(i) = item {
				let trait_p = match &i.trait_ { Some((_, trait_p, _)) => trait_p, None => continue };
				if imp_resolver.maybe_resolve_path(trait_p, None).as_deref() != Some(trait_path) { continue; }
				match &*i.self_ty {
					syn::Type::Path(self_p)
						if self_p.path.segments.last().map(|seg| format!("{}", seg.ident) == imp_ident).unwrap_or(false) => {},
					_ => continue,
				}
				if i.items.iter().any(|impl_item| match impl_item {
					syn::ImplItem::Method(im) => im.sig.ident == m.sig.ident,
					_ => false,
				}) { return true; }
			}
		}
		false
	};
	let mut any_pending = false;
	let mut any_mapped_override = false;
	for imp in implementors.iter() {
		if uniffi.objects.contains_key(imp) {
			if overrides(imp) { any_mapped_override = true; break; }
		} else if pending_structs.contains(imp) && overrides(imp) {
			any_pending = true;
		}
	}
	if !any_mapped_override {
		if any_pending {
			// An overriding implementor may still be mapped in a later round - wait for it,
			// so decisions and emission-time re-derivations never disagree
			return Err(());
		}
		return Ok(None);
	}
	match map_trait_method(&m.sig, assoc_substs, resolver, crate_types, uniffi) {
		// Param-generic methods would prevent generating the adapter, and unmappable ones
		// simply fall back to the native default
		Some((_, _, _, false, _)) => {
			let trait_name = trait_path.rsplitn(2, "::").next().unwrap();
			Ok(Some(format!("{}_{}", snake_case(trait_name), m.sig.ident)))
		},
		_ => Ok(None),
	}
}

/// Maps a native trait method into per-argument conversions and a return conversion, or None if
/// the method (and thus its trait) cannot be mapped. Note that trait method returns are
/// converted uniffi-to-native (the implementation may be foreign).
fn map_trait_method(sig: &syn::Signature, assoc_substs: &[(String, String)], resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<(Vec<(String, TraitArgConv)>, TraitRet, String, bool, bool)> {
	if sig.asyncness.is_some() || sig.unsafety.is_some() || sig.abi.is_some() || sig.variadic.is_some() {
		return None;
	}
	// Methods may be generic over secp contexts (whose arguments are skipped entirely) or over
	// Deref parameters which can be substituted like a generic type's (eg the EventHandler in
	// EventsProvider::process_pending_events). The latter prevents generating an adapter.
	let mut method_substs: HashMap<String, ParamSubst> = HashMap::new();
	let generics_str = match secp_only_generics(&sig.generics, resolver) {
		Some(generics_str) if sig.generics.where_clause.is_none() => generics_str,
		_ => {
			match resolve_generic_params(&sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new()) {
				Some(substs) => {
					method_substs = substs.into_iter().collect();
					String::new()
				},
				None => return None,
			}
		},
	};

	let mut have_receiver = false;
	let mut mut_self = false;
	let mut args = Vec::new();
	for inp in sig.inputs.iter() {
		match inp {
			syn::FnArg::Receiver(recv) => {
				// &mut self methods are mapped as &self on the uniffi side (foreign objects
				// handle their own synchronization), with the adapter keeping the native
				// signature - mirroring the C bindings' *mut c_void this_arg.
				if recv.reference.is_none() { return None; }
				mut_self = recv.mutability.is_some();
				have_receiver = true;
			},
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return None; };
				let arg_ty = subst_assoc(&arg.ty, assoc_substs);
				if let syn::Type::Path(p) = &arg_ty {
					if let Some(ident) = p.path.get_ident() {
						if let Some(subst) = method_substs.get(&format!("{}", ident)) {
							args.push((arg_name, TraitArgConv::Param(subst.clone())));
							continue;
						}
					}
				}
				args.push((arg_name, map_trait_arg_ty(&arg_ty, resolver, crate_types, uniffi)?));
			},
		}
	}
	if !have_receiver { return None; }
	let uses_param = !method_substs.is_empty();

	let ret = match &sig.output {
		syn::ReturnType::Default => TraitRet::Unit,
		syn::ReturnType::Type(_, ty) => {
			// Methods returning an associated type projected to a trait adapter (eg
			// SignerProvider::derive_channel_signer) return the uniffi trait object itself
			if let syn::Type::Path(p) = &**ty {
				if p.qself.is_none() && p.path.segments.len() == 2 &&
						format!("{}", p.path.segments[0].ident) == "Self" {
					let assoc_name = format!("{}", p.path.segments[1].ident);
					if let Some((_, concrete)) = assoc_substs.iter().find(|(name, _)| *name == assoc_name) {
						if concrete.starts_with("crate::") && concrete.ends_with("Adapter") {
							let trait_path = concrete["crate::".len()..concrete.len() - "Adapter".len()].to_owned();
							return Some((args, TraitRet::TraitObj(trait_path, assoc_name), generics_str, uses_param, mut_self));
						}
					}
				}
			}
			let ty = subst_assoc(ty, assoc_substs);
			match &ty {
				syn::Type::Tuple(tup) if tup.elems.is_empty() => TraitRet::Unit,
				// Returning references from a (possibly-foreign) implementation would require
				// stashing the returned object somewhere, which we don't (yet) support.
				syn::Type::Reference(_) => return None,
				ty => {
					let mut result_args = None;
					if let syn::Type::Path(p) = ty {
						if p.qself.is_none() {
							if resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("Result") {
								if let syn::PathArguments::AngleBracketed(args) = &p.path.segments.last().unwrap().arguments {
									let tys: Vec<&syn::Type> = args.args.iter().filter_map(|arg|
										if let syn::GenericArgument::Type(t) = arg { Some(t) } else { None }).collect();
									if tys.len() != 2 { return None; }
									result_args = Some((tys[0], tys[1]));
								} else { return None; }
							}
						}
					}
					if let Some((ok_ty, err_ty)) = result_args {
						let ok = match ok_ty {
							syn::Type::Tuple(tup) if tup.elems.is_empty() => None,
							syn::Type::Reference(_) => return None,
							ty => Some(map_field_ty(ty, resolver, crate_types, uniffi, true)?),
						};
						// Errors from (foreign) implementations can only be mapped into native
						// error types we can construct from an error message (or nothing).
						if let syn::Type::Tuple(tup) = err_ty {
							if tup.elems.is_empty() {
								return Some((args, TraitRet::ResultRet(ok, TraitErrConv::UnitTuple), generics_str, uses_param, mut_self));
							}
						}
						// &'static str errors (used by Router under cfg=c_bindings) leak the
						// (rare, small) error message
						if let syn::Type::Reference(err_r) = err_ty {
							if let syn::Type::Path(err_p) = &*err_r.elem {
								if err_p.qself.is_none() &&
										resolver.maybe_resolve_path(&err_p.path, None).as_deref() == Some("str") {
									return Some((args, TraitRet::ResultRet(ok, TraitErrConv::StaticStr), generics_str, uses_param, mut_self));
								}
							}
						}
						let err_resolved = if let syn::Type::Path(p) = err_ty {
							if p.qself.is_some() { return None; }
							resolver.maybe_resolve_path(&p.path, None)?
						} else { return None; };
						let err = match &err_resolved as &str {
							"lightning::io::Error"|"bitcoin::io::Error"|"std::io::Error" => TraitErrConv::IoError,
							"lightning::ln::msgs::LightningError" => TraitErrConv::LightningError,
							_ => {
								if let Some(suffix) = uniffi.unit_structs.get(&err_resolved) {
									TraitErrConv::UnitStruct(err_resolved.clone(), suffix.to_string())
								} else { return None; }
							},
						};
						TraitRet::ResultRet(ok, err)
					} else {
						TraitRet::Plain(map_field_ty(ty, resolver, crate_types, uniffi, true)?)
					}
				},
			}
		},
	};
	Some((args, ret, generics_str, uses_param, mut_self))
}

/// Resolves the exported-trait supertrait chain of a trait (see MappedTrait::chain),
/// classifying builtin supertraits along the way: Send/Sync/Sized are required by uniffi
/// anyway, Clone/Debug can be implemented on the adapter struct itself, and Eq/Hash are
/// satisfied by injecting eq/hash methods into the uniffi trait (mirroring the C bindings'
/// eq/hash jump table fields). Any other supertrait must be an exported, non-generic,
/// method-only trait, whose methods are flattened into the mapped trait (uniffi has no trait
/// inheritance; the C bindings similarly embed supertrait jump tables in the subtrait's
/// struct).
///
/// Returns the chain in supertraits-first order (the trait itself last, so single-element for
/// plain traits) along with the merged Debug/Eq/Hash flags, or None if a supertrait prevents
/// mapping the trait.
fn resolve_trait_chain<'a>(path: &str, module: &str, t: &'a syn::ItemTrait, ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) -> Option<(Vec<(String, String, &'a syn::ItemTrait)>, bool, bool, bool)> {
	fn walk_chain<'a>(path: &str, module: &str, t: &'a syn::ItemTrait, ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, chain: &mut Vec<(String, String, &'a syn::ItemTrait)>, flags: &mut (bool, bool, bool), visiting: &mut HashSet<String>, is_root: bool) -> bool {
		// Diamond supertrait graphs flatten each trait once
		if chain.iter().any(|(chain_path, _, _)| chain_path == path) { return true; }
		// ... while cyclic ones cannot be mapped at all
		if !visiting.insert(path.to_owned()) { return false; }
		if !is_root {
			// Chain members' methods are flattened into the mapped trait, which we only
			// support for simple supertraits: exported, non-generic, and consisting only of
			// methods (the root trait's associated types are handled by the normal mapping).
			if export_status(&t.attrs) != ExportStatus::Export { return false; }
			if !t.generics.params.is_empty() { return false; }
			if t.items.iter().any(|item| if let syn::TraitItem::Method(_) = item { false } else { true }) {
				return false;
			}
		}
		let items = &ast_storage.modules.get(module).unwrap().items;
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, items);
		if t.colon_token.is_some() {
			for st in t.supertraits.iter() {
				match st {
					syn::TypeParamBound::Trait(supertrait) => {
						match &format!("{}", supertrait.path.segments.last().unwrap().ident) as &str {
							"Send"|"Sync"|"Sized"|"Clone" => {},
							"Debug" => flags.0 = true,
							"Eq"|"PartialEq" => flags.1 = true,
							"Hash" => flags.2 = true,
							_ => {
								let resolved = match resolver.maybe_resolve_path(&supertrait.path, None) {
									Some(resolved) => resolved,
									None => return false,
								};
								let supertrait_t = match crate_types.traits.get(&resolved) {
									Some(supertrait_t) => *supertrait_t,
									None => return false,
								};
								let supertrait_module = match resolved.rsplitn(2, "::").skip(1).next() {
									Some(supertrait_module) => supertrait_module.to_owned(),
									None => return false,
								};
								if !walk_chain(&resolved, &supertrait_module, supertrait_t, ast_storage, crate_types, chain, flags, visiting, false) {
									return false;
								}
							},
						}
					},
					syn::TypeParamBound::Lifetime(_) => return false,
				}
			}
		}
		chain.push((path.to_owned(), module.to_owned(), t));
		true
	}
	let mut chain = Vec::new();
	let mut flags = (false, false, false);
	let mut visiting = HashSet::new();
	if !walk_chain(path, module, t, ast_storage, crate_types, &mut chain, &mut flags, &mut visiting, true) {
		return None;
	}
	Some((chain, flags.0, flags.1, flags.2))
}

/// Describes how a native function return value is mapped into a uniffi-exportable type.
enum RetKind {
	/// The native function returns nothing (or the unit type)
	Unit,
	/// The native function returns the type by value
	Owned(FieldConv),
	/// The native function returns a reference, which we clone out of
	RefClone(FieldConv),
	/// The native function returns a &str, cloned into an owned String
	RefStr,
	/// The native function returns a slice, whose elements are cloned out
	RefSlice(FieldConv),
	/// The native function returns an Option of a reference, cloned out when present
	OptRef(FieldConv),
	/// The native function returns a Result with the given mapped ok type (never itself a
	/// ResultOk). The error type is mapped by Debug-formatting it into an LdkError.
	ResultOk(Box<RetKind>),
}

impl RetKind {
	/// The uniffi-exportable Rust type of the return value, not accounting for Result-wrapping
	/// (None for Unit).
	fn uniffi_ok_ty(&self) -> Option<String> {
		match self {
			RetKind::Unit => None,
			RetKind::Owned(conv)|RetKind::RefClone(conv) => Some(conv.uniffi_ty()),
			RetKind::RefStr => Some("String".to_owned()),
			RetKind::RefSlice(conv) => Some(format!("Vec<{}>", conv.uniffi_ty())),
			RetKind::OptRef(conv) => Some(format!("Option<{}>", conv.uniffi_ty())),
			RetKind::ResultOk(inner) => inner.uniffi_ok_ty(),
		}
	}
	fn is_result(&self) -> bool {
		if let RetKind::ResultOk(_) = self { true } else { false }
	}
	/// An expression converting `expr` (the ok-path native return value, or a reference thereto
	/// for RefClone) into the mapped type. Not used for Unit.
	fn ok_conv_expr(&self, expr: &str) -> String {
		match self {
			RetKind::Unit => "()".to_owned(),
			RetKind::Owned(conv) => conv.to_owned_expr(expr),
			RetKind::RefClone(conv) => conv.conv_expr(expr),
			RetKind::RefStr => format!("{}.to_owned()", expr),
			RetKind::RefSlice(conv) =>
				format!("{}.iter().map(|inner_val| {}).collect()", expr, conv.conv_expr("inner_val")),
			RetKind::OptRef(conv) =>
				format!("{}.map(|inner_val| {})", expr, conv.conv_expr("inner_val")),
			RetKind::ResultOk(inner) => inner.ok_conv_expr(expr),
		}
	}
}

/// Maps a native function return type into a RetKind, or None if we cannot (yet) map return
/// values of this type.
fn map_ret_ty(ret: &syn::ReturnType, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<RetKind> {
	let ty = match ret {
		syn::ReturnType::Default => return Some(RetKind::Unit),
		syn::ReturnType::Type(_, ty) => &**ty,
	};
	map_ret_ty_intern(ty, resolver, crate_types, uniffi, true)
}
fn map_ret_ty_intern(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, allow_result: bool) -> Option<RetKind> {
	match ty {
		syn::Type::Tuple(tup) if tup.elems.is_empty() => Some(RetKind::Unit),
		syn::Type::Reference(r) => {
			if r.mutability.is_some() { return None; }
			if let syn::Type::Slice(s) = &*r.elem {
				return Some(RetKind::RefSlice(map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?));
			}
			if let syn::Type::Path(p) = &*r.elem {
				if p.qself.is_none() &&
						resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("str") {
					return Some(RetKind::RefStr);
				}
			}
			Some(RetKind::RefClone(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?))
		},
		syn::Type::Path(p) => {
			if p.qself.is_some() { return None; }
			let resolved = resolver.maybe_resolve_path(&p.path, None)?;
			if resolved == "Result" {
				if !allow_result { return None; }
				let ok_ty = first_type_arg(&p.path)?;
				let inner = map_ret_ty_intern(ok_ty, resolver, crate_types, uniffi, false)?;
				return Some(RetKind::ResultOk(Box::new(inner)));
			}
			if resolved == "Option" {
				// Option-al references (eg Bolt11Invoice::payee_pub_key) are cloned out
				if let Some(syn::Type::Reference(r)) = first_type_arg(&p.path) {
					if r.mutability.is_some() { return None; }
					return Some(RetKind::OptRef(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?));
				}
			}
			Some(RetKind::Owned(map_field_ty(ty, resolver, crate_types, uniffi, false)?))
		},
		_ => Some(RetKind::Owned(map_field_ty(ty, resolver, crate_types, uniffi, false)?)),
	}
}

/// Clones the given type, substituting (top-level or generic-argument) `Self` paths with the
/// given native type path.
fn subst_self(ty: &syn::Type, self_path: &str) -> syn::Type {
	let mut ty = ty.clone();
	subst_self_in_place(&mut ty, self_path);
	ty
}
fn subst_self_in_place(ty: &mut syn::Type, self_path: &str) {
	match ty {
		syn::Type::Path(p) => {
			if p.qself.is_none() && p.path.segments.len() == 1 &&
					format!("{}", p.path.segments[0].ident) == "Self" &&
					p.path.segments[0].arguments == syn::PathArguments::None {
				*ty = syn::parse_str(self_path).expect("native paths are valid types");
				return;
			}
			for seg in p.path.segments.iter_mut() {
				if let syn::PathArguments::AngleBracketed(args) = &mut seg.arguments {
					for arg in args.args.iter_mut() {
						if let syn::GenericArgument::Type(t) = arg {
							subst_self_in_place(t, self_path);
						}
					}
				}
			}
		},
		syn::Type::Reference(r) => subst_self_in_place(&mut r.elem, self_path),
		syn::Type::Slice(s) => subst_self_in_place(&mut s.elem, self_path),
		syn::Type::Array(a) => subst_self_in_place(&mut a.elem, self_path),
		syn::Type::Tuple(t) => {
			for elem in t.elems.iter_mut() {
				subst_self_in_place(elem, self_path);
			}
		},
		_ => {},
	}
}

/// Returns true if the given attribute list includes the given (single-ident) attribute, eg
/// #[non_exhaustive].
fn has_attr(attrs: &[syn::Attribute], attr_name: &str) -> bool {
	attrs.iter().any(|attr| {
		if let Some(seg) = attr.path.segments.last() {
			format!("{}", seg.ident) == attr_name && attr.path.segments.len() == 1
		} else { false }
	})
}

/// Writes out a `new` constructor (into the given method block buffer) which takes each field of
/// the struct, if all fields are public, exported, and mappable (and the struct is not marked
/// non_exhaustive, which prevents literal construction from another crate).
fn write_constructor(methods: &mut Vec<u8>, ident: &syn::Ident, attrs: &[syn::Attribute], fields: &syn::Fields, native_path: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	if has_attr(attrs, "non_exhaustive") { return; }

	// (arg_name, field_initializer_prefix, conv)
	let mut field_convs = Vec::new();
	let named;
	match fields {
		syn::Fields::Named(f) => {
			named = true;
			for field in f.named.iter() {
				if let syn::Visibility::Public(_) = field.vis {} else { return; }
				if export_status(&field.attrs) != ExportStatus::Export { return; }
				let field_name = format!("{}", field.ident.as_ref().unwrap());
				match map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
					Some(conv) => field_convs.push((format!("{}_arg", field_name), format!("{}: ", field_name), conv)),
					None => return,
				}
			}
		},
		syn::Fields::Unnamed(f) => {
			named = false;
			for (idx, field) in f.unnamed.iter().enumerate() {
				if let syn::Visibility::Public(_) = field.vis {} else { return; }
				if export_status(&field.attrs) != ExportStatus::Export { return; }
				let field_name = format!("{}", ('a' as u8 + idx as u8) as char);
				match map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
					Some(conv) => field_convs.push((format!("{}_arg", field_name), "".to_owned(), conv)),
					None => return,
				}
			}
		},
		syn::Fields::Unit => return,
	}
	let fallible = field_convs.iter().any(|(_, _, conv)| conv.from_conv_fallible());

	writeln!(methods, "\t/// Constructs a new {} given each field", ident).unwrap();
	writeln!(methods, "\t#[uniffi::constructor]").unwrap();
	write!(methods, "\tpub fn new(").unwrap();
	for (idx, (arg_name, _, conv)) in field_convs.iter().enumerate() {
		if idx != 0 { write!(methods, ", ").unwrap(); }
		write!(methods, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	if fallible {
		writeln!(methods, ") -> Result<Self, crate::LdkError> {{").unwrap();
	} else {
		writeln!(methods, ") -> Self {{").unwrap();
	}
	let (self_pfx, self_sfx) = if fallible { ("Ok(", ")") } else { ("", "") };
	if named {
		writeln!(methods, "\t\t{}Self {{ inner: std::sync::RwLock::new({} {{", self_pfx, native_path).unwrap();
		for (arg_name, field_pfx, conv) in field_convs.iter() {
			writeln!(methods, "\t\t\t{}{},", field_pfx, conv.from_conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, "\t\t}}) }}{}", self_sfx).unwrap();
	} else {
		writeln!(methods, "\t\t{}Self {{ inner: std::sync::RwLock::new({}(", self_pfx, native_path).unwrap();
		for (arg_name, _, conv) in field_convs.iter() {
			writeln!(methods, "\t\t\t{},", conv.from_conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, "\t\t)) }}{}", self_sfx).unwrap();
	}
	writeln!(methods, "\t}}").unwrap();
}

/// Writes out a `read` constructor (into the given method block buffer) deserializing the
/// native type via its ReadableArgs implementation, taking each of the (tuple) args as a
/// constructor argument, if all args are mappable.
fn write_readable_args_ctor(methods: &mut Vec<u8>, ident: &syn::Ident, self_native_ty: &str, shared: bool, locked: bool, args_ty: &syn::Type, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let arg_tys: Vec<&syn::Type> = if let syn::Type::Tuple(tup) = args_ty {
		tup.elems.iter().collect()
	} else {
		vec![args_ty]
	};
	let mut args = Vec::new();
	for (idx, ty) in arg_tys.iter().enumerate() {
		let conv = match map_arg_ty(ty, resolver, crate_types, uniffi, param_substs) {
			Some(conv) => conv,
			None => return,
		};
		// The args are passed by value, so reference conversions cannot appear
		if conv.owned_native_ty().is_none() { return; }
		args.push((format!("arg_{}", ('a' as u8 + idx as u8) as char), conv));
	}

	writeln!(methods, "\t/// Read a {} from a byte array, created by {}::write, given the", ident, ident).unwrap();
	writeln!(methods, "\t/// additional arguments its deserialization requires.").unwrap();
	writeln!(methods, "\t#[uniffi::constructor]").unwrap();
	write!(methods, "\tpub fn read(ser: Vec<u8>").unwrap();
	for (arg_name, conv) in args.iter() {
		write!(methods, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	writeln!(methods, ") -> Result<Self, crate::LdkError> {{").unwrap();
	if let syn::Type::Tuple(_) = args_ty {
		write!(methods, "\t\tlet args = (").unwrap();
		for (idx, (arg_name, conv)) in args.iter().enumerate() {
			if idx != 0 { write!(methods, ", ").unwrap(); }
			write!(methods, "{}", conv.conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, ");").unwrap();
	} else {
		writeln!(methods, "\t\tlet args = {};", args[0].1.conv_expr(&args[0].0)).unwrap();
	}
	let args_native_ty = if let syn::Type::Tuple(_) = args_ty {
		let mut ty = "(".to_owned();
		for (idx, (_, conv)) in args.iter().enumerate() {
			if idx != 0 { ty.push_str(", "); }
			ty.push_str(&conv.owned_native_ty().unwrap());
		}
		ty.push_str(")");
		ty
	} else {
		args[0].1.owned_native_ty().unwrap()
	};
	writeln!(methods, "\t\tmatch <{} as lightning::util::ser::ReadableArgs<{}>>::read(&mut &ser[..], args) {{", self_native_ty, args_native_ty).unwrap();
	if locked {
		writeln!(methods, "\t\t\tOk(res) => Ok(Self {{ inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new(res)) }}),").unwrap();
	} else if shared {
		writeln!(methods, "\t\t\tOk(res) => Ok(Self {{ inner: std::sync::Arc::new(res) }}),").unwrap();
	} else {
		writeln!(methods, "\t\t\tOk(res) => Ok(Self {{ inner: std::sync::RwLock::new(res) }}),").unwrap();
	}
	writeln!(methods, "\t\t\tErr(e) => Err(crate::LdkError::Decode {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
	writeln!(methods, "\t\t}}").unwrap();
	writeln!(methods, "\t}}").unwrap();
}

/// Converts a CamelCase ident into snake_case for accessor naming
fn snake_case(ident: &str) -> String {
	let mut res = String::new();
	for (idx, c) in ident.chars().enumerate() {
		if c.is_uppercase() {
			if idx != 0 { res.push('_'); }
			res.push(c.to_ascii_lowercase());
		} else {
			res.push(c);
		}
	}
	res
}

/// Writes out accessors (into the given method block buffer) for enums mapped as objects: a
/// variant_name method returning the current variant's name, plus per-variant field accessors
/// (returning None for other variants) for each mappable field, allowing foreign code to
/// pattern-match objects like Event which cannot be mirrored as plain uniffi enums.
fn write_enum_accessors(methods: &mut Vec<u8>, native_path: &str, variants: &syn::punctuated::Punctuated<syn::Variant, syn::token::Comma>, used_names: &HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	if !used_names.contains("variant_name") {
		writeln!(methods, "\t/// Returns the name of this value's current enum variant").unwrap();
		writeln!(methods, "\tpub fn variant_name(&self) -> String {{").unwrap();
		writeln!(methods, "\t\tmatch &*self.inner.read().unwrap() {{").unwrap();
		for var in variants.iter() {
			match &var.fields {
				syn::Fields::Unit =>
					writeln!(methods, "\t\t\t{}::{} => \"{}\".to_owned(),", native_path, var.ident, var.ident).unwrap(),
				syn::Fields::Named(_) =>
					writeln!(methods, "\t\t\t{}::{} {{ .. }} => \"{}\".to_owned(),", native_path, var.ident, var.ident).unwrap(),
				syn::Fields::Unnamed(_) =>
					writeln!(methods, "\t\t\t{}::{}(..) => \"{}\".to_owned(),", native_path, var.ident, var.ident).unwrap(),
			}
		}
		writeln!(methods, "\t\t\t#[allow(unreachable_patterns)]").unwrap();
		writeln!(methods, "\t\t\t_ => \"Unknown\".to_owned(),").unwrap();
		writeln!(methods, "\t\t}}").unwrap();
		writeln!(methods, "\t}}").unwrap();
	}
	for var in variants.iter() {
		let var_snake = snake_case(&format!("{}", var.ident));
		let mut write_accessor = |name: &str, pattern: &str, binding: &str, field: &syn::Field| {
			if export_status(&field.attrs) != ExportStatus::Export { return; }
			if used_names.contains(name) { return; }
			if let Some(conv) = map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
				writeln!(methods, "\t/// Returns the {} of a {}, or None for other variants", binding, var.ident).unwrap();
				writeln!(methods, "\tpub fn {}(&self) -> Option<{}> {{", name, conv.uniffi_ty()).unwrap();
				writeln!(methods, "\t\tif let {}::{}{} = &*self.inner.read().unwrap() {{", native_path, var.ident, pattern).unwrap();
				writeln!(methods, "\t\t\tSome({})", conv.conv_expr(binding)).unwrap();
				writeln!(methods, "\t\t}} else {{ None }}").unwrap();
				writeln!(methods, "\t}}").unwrap();
			}
		};
		match &var.fields {
			syn::Fields::Named(fields) => {
				for field in fields.named.iter() {
					let fname = format!("{}", field.ident.as_ref().unwrap());
					let name = format!("{}_{}", var_snake, fname);
					write_accessor(&name, &format!(" {{ {}, .. }}", fname), &fname, field);
				}
			},
			syn::Fields::Unnamed(fields) => {
				for (idx, field) in fields.unnamed.iter().enumerate() {
					let fname = format!("{}", ('a' as u8 + idx as u8) as char);
					let name = format!("{}_{}", var_snake, fname);
					let mut pattern = "(".to_owned();
					for _ in 0..idx { pattern.push_str("_, "); }
					pattern.push_str(&fname);
					pattern.push_str(", ..)");
					write_accessor(&name, &pattern, &fname, field);
				}
			},
			syn::Fields::Unit => {},
		}
	}
}

/// Writes out getter methods (into the given method block buffer) for any fields of the given
/// struct which we know how to map.
fn write_getters(methods: &mut Vec<u8>, fields: &syn::Fields, shared: bool, used_names: &HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let mut write_getter = |getter_name: &str, accessor: &str, field: &syn::Field| {
		if let syn::Visibility::Public(_) = field.vis {} else { return; }
		if export_status(&field.attrs) != ExportStatus::Export { return; }
		if let Some(conv) = map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
			if !used_names.contains(&format!("get_{}", getter_name)) {
				writeln_docs_capped(methods, &field.attrs, "\t", 1000);
				writeln!(methods, "\tpub fn get_{}(&self) -> {} {{", getter_name, conv.uniffi_ty()).unwrap();
				if shared {
					writeln!(methods, "\t\tlet inner_val = &self.inner.{};", accessor).unwrap();
				} else {
					writeln!(methods, "\t\tlet inner_lock = self.inner.read().unwrap();").unwrap();
					writeln!(methods, "\t\tlet inner_val = &inner_lock.{};", accessor).unwrap();
				}
				writeln!(methods, "\t\t{}", conv.conv_expr("inner_val")).unwrap();
				writeln!(methods, "\t}}").unwrap();
			}
			// Value objects (held behind a lock) also get setters
			if !shared && !used_names.contains(&format!("set_{}", getter_name)) {
				writeln_docs_capped(methods, &field.attrs, "\t", 1000);
				if conv.from_conv_fallible() {
					writeln!(methods, "\tpub fn set_{}(&self, val: {}) -> Result<(), crate::LdkError> {{", getter_name, conv.uniffi_ty()).unwrap();
					writeln!(methods, "\t\tself.inner.write().unwrap().{} = {};", accessor, conv.from_conv_expr("val")).unwrap();
					writeln!(methods, "\t\tOk(())").unwrap();
				} else {
					writeln!(methods, "\tpub fn set_{}(&self, val: {}) {{", getter_name, conv.uniffi_ty()).unwrap();
					writeln!(methods, "\t\tself.inner.write().unwrap().{} = {};", accessor, conv.from_conv_expr("val")).unwrap();
				}
				writeln!(methods, "\t}}").unwrap();
			}
		}
	};
	match fields {
		syn::Fields::Named(fields) => {
			for field in fields.named.iter() {
				if let Some(ident) = &field.ident {
					write_getter(&format!("{}", ident), &format!("{}", ident), field);
				}
			}
		},
		syn::Fields::Unnamed(fields) => {
			for (idx, field) in fields.unnamed.iter().enumerate() {
				let name = format!("{}", ('a' as u8 + idx as u8) as char);
				write_getter(&name, &format!("{}", idx), field);
			}
		},
		syn::Fields::Unit => {},
	}
}

/// Writes out a uniffi-exported wrapper (into the method block buffer) for the given native
/// inherent method, if its receiver, argument, and return types are all mappable. No-receiver
/// associated functions returning Self are mapped as named constructors; other associated
/// functions and methods taking `self`/`&mut self` are not (yet) mappable. Returns the name of
/// the emitted method if one was written.
/// Attempts to map a method returning a lifetime-bound builder (eg
/// ChannelManager::create_offer_builder) as a one-shot method which constructs the builder,
/// applies any of its setters (each exposed as an Option-al argument), and builds the final
/// object - all within a single call, so the builder's borrows (of the object and the secp
/// context) never escape. Under cfg=c_bindings the builder setters take &mut self and return
/// (), which is the shape detected here. The synthesized method drops the native method's
/// `_builder` suffix (eg create_offer). Returns the synthesized name if the method was
/// written.
fn try_write_builder_method(methods: &mut Vec<u8>, m: &syn::ImplItemMethod, self_native_ty: &str, shared: bool, locked: bool, resolver: &ImportResolver, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, used_names: &HashSet<String>) -> Option<String> {
	if let syn::Visibility::Public(_) = m.vis {} else { return None; }
	if export_status(&m.attrs) != ExportStatus::Export { return None; }
	if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() ||
			m.sig.variadic.is_some() || m.sig.generics.where_clause.is_some() ||
			!m.sig.generics.params.is_empty() || locked {
		return None;
	}
	let name = format!("{}", m.sig.ident).strip_suffix("_builder")?.to_owned();
	if used_names.contains(&name) { return None; }

	// The builder-returning method itself must take &self plus mappable arguments
	let mut have_receiver = false;
	let mut args = Vec::new();
	for inp in m.sig.inputs.iter() {
		match inp {
			syn::FnArg::Receiver(recv) => {
				if recv.reference.is_none() || recv.mutability.is_some() { return None; }
				have_receiver = true;
			},
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return None; };
				args.push((arg_name, map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &HashMap::new())?));
			},
		}
	}
	if !have_receiver { return None; }

	// The return type must be a builder struct (or Result of one): an exported struct which
	// is not itself mapped (it has lifetime parameters)
	let ret_ty = match &m.sig.output {
		syn::ReturnType::Type(_, ty) => &**ty,
		syn::ReturnType::Default => return None,
	};
	let mut ctor_fallible = false;
	let mut builder_ty = ret_ty;
	if let syn::Type::Path(p) = ret_ty {
		if p.qself.is_none() && resolver.maybe_resolve_path(&p.path, None).as_deref() == Some("Result") {
			builder_ty = first_type_arg(&p.path)?;
			ctor_fallible = true;
		}
	}
	let builder_path = if let syn::Type::Path(p) = builder_ty {
		if p.qself.is_some() { return None; }
		resolver.maybe_resolve_path(&p.path, None)?
	} else { return None; };
	if uniffi.objects.contains_key(&builder_path) { return None; }
	let mut path_it = builder_path.rsplitn(2, "::");
	let builder_ident = path_it.next().unwrap();
	let builder_module = path_it.next().unwrap();
	let builder_items = &libast.modules.get(builder_module)?.items;
	let builder_crate = builder_module.splitn(2, "::").next().unwrap();
	let builder_resolver = ImportResolver::new(builder_crate, libast, builder_module, builder_items);
	// Require the builder be an exported struct whose only generics are lifetimes
	let mut found_struct = false;
	for item in builder_items.iter() {
		if let syn::Item::Struct(s) = item {
			if format!("{}", s.ident) != builder_ident { continue; }
			if export_status(&s.attrs) != ExportStatus::Export { return None; }
			if s.generics.params.iter().any(|param|
					if let syn::GenericParam::Lifetime(_) = param { false } else { true }) {
				return None;
			}
			found_struct = true;
		}
	}
	if !found_struct { return None; }

	// Collect the builder's setters ((&mut self, mappable arg) -> (), skipping unmappable
	// ones and any whose name collides with the method's own arguments) and its build method
	let mut setters = Vec::new();
	let mut build_ret = None;
	for item in builder_items.iter() {
		let i = if let syn::Item::Impl(i) = item { i } else { continue; };
		if i.trait_.is_some() { continue; }
		match &*i.self_ty {
			syn::Type::Path(self_p)
				if self_p.path.segments.last().map(|seg| format!("{}", seg.ident) == builder_ident).unwrap_or(false) => {},
			_ => continue,
		}
		for impl_item in i.items.iter() {
			let bm = if let syn::ImplItem::Method(bm) = impl_item { bm } else { continue; };
			if let syn::Visibility::Public(_) = bm.vis {} else { continue; }
			if export_status(&bm.attrs) != ExportStatus::Export { continue; }
			if !bm.sig.generics.params.is_empty() || bm.sig.generics.where_clause.is_some() { continue; }
			let mut recv = None;
			let mut setter_args = Vec::new();
			for inp in bm.sig.inputs.iter() {
				match inp {
					syn::FnArg::Receiver(r) => recv = Some((r.reference.is_some(), r.mutability.is_some())),
					syn::FnArg::Typed(arg) => {
						// Macro-generated builder methods spell the receiver in explicit typed
						// form (`self: &mut Self`), which syn does not parse as a Receiver
						if let syn::Pat::Ident(id) = &*arg.pat {
							if format!("{}", id.ident) == "self" {
								match &*arg.ty {
									syn::Type::Reference(r) => recv = Some((true, r.mutability.is_some())),
									_ => recv = Some((false, false)),
								}
								continue;
							}
						}
						setter_args.push(map_arg_ty(&arg.ty, &builder_resolver, crate_types, uniffi, &HashMap::new()));
					},
				}
			}
			if format!("{}", bm.sig.ident) == "build" {
				if !setter_args.is_empty() { continue; }
				build_ret = map_ret_ty(&bm.sig.output, &builder_resolver, crate_types, uniffi);
			} else {
				// Setters take (&mut self, one mappable argument) and return nothing
				match &bm.sig.output {
					syn::ReturnType::Default => {},
					syn::ReturnType::Type(_, ty) =>
						if !matches!(&**ty, syn::Type::Tuple(tup) if tup.elems.is_empty()) { continue; },
				}
				if recv != Some((true, true)) || setter_args.len() != 1 { continue; }
				let setter_name = format!("{}", bm.sig.ident);
				if args.iter().any(|(arg_name, _)| *arg_name == setter_name) { continue; }
				if let Some(Some(conv)) = setter_args.pop() {
					setters.push((setter_name, &bm.attrs, conv));
				}
			}
		}
	}
	let build_ret = build_ret?;

	writeln_docs_capped(methods, &m.attrs, "\t", 1200);
	writeln!(methods, "\t///").unwrap();
	writeln!(methods, "\t/// The builder this returns in native Rust is applied immediately: each Option-al").unwrap();
	writeln!(methods, "\t/// argument, when set, invokes the corresponding builder method before building.").unwrap();
	write!(methods, "\tpub fn {}(&self", name).unwrap();
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp = conv { continue; }
		write!(methods, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	for (setter_name, _, conv) in setters.iter() {
		write!(methods, ", {}: Option<{}>", setter_name, conv.uniffi_ty()).unwrap();
	}
	let ok_ty = build_ret.uniffi_ok_ty().unwrap_or_else(|| "()".to_owned());
	writeln!(methods, ") -> Result<{}, crate::LdkError> {{", ok_ty).unwrap();
	let receiver_expr = if shared {
		"&*self.inner".to_owned()
	} else {
		writeln!(methods, "\t\tlet this_guard = self.inner.read().unwrap();").unwrap();
		"&*this_guard".to_owned()
	};
	write!(methods, "\t\tlet mut builder = <{}>::{}({}", self_native_ty, m.sig.ident, receiver_expr).unwrap();
	for (arg_name, conv) in args.iter() {
		write!(methods, ", {}", conv.conv_expr(arg_name)).unwrap();
	}
	writeln!(methods, ");").unwrap();
	if ctor_fallible {
		writeln!(methods, "\t\tlet mut builder = match builder {{").unwrap();
		writeln!(methods, "\t\t\tOk(builder) => builder,").unwrap();
		writeln!(methods, "\t\t\tErr(e) => return Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
		writeln!(methods, "\t\t}};").unwrap();
	}
	for (setter_name, _, conv) in setters.iter() {
		writeln!(methods, "\t\tif let Some(setter_val) = {} {{ builder.{}({}); }}",
			setter_name, setter_name, conv.conv_expr("setter_val")).unwrap();
	}
	writeln!(methods, "\t\tlet mut ret = builder.build();").unwrap();
	match &build_ret {
		RetKind::ResultOk(inner) => {
			writeln!(methods, "\t\tmatch ret {{").unwrap();
			let ok_expr = if let RetKind::Unit = &**inner { "()".to_owned() } else { inner.ok_conv_expr("res") };
			writeln!(methods, "\t\t\tOk(res) => Ok({}),", ok_expr).unwrap();
			writeln!(methods, "\t\t\tErr(e) => Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
			writeln!(methods, "\t\t}}").unwrap();
		},
		RetKind::Unit => writeln!(methods, "\t\tOk(ret)").unwrap(),
		_ => writeln!(methods, "\t\tOk({})", build_ret.ok_conv_expr("ret")).unwrap(),
	}
	writeln!(methods, "\t}}").unwrap();
	Some(name)
}

fn write_native_method(methods: &mut Vec<u8>, m: &syn::ImplItemMethod, native_path: &str, self_native_ty: &str, shared: bool, locked: bool, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, used_names: &HashSet<String>) -> Option<String> {
	if let syn::Visibility::Public(_) = m.vis {} else { return None; }
	if export_status(&m.attrs) != ExportStatus::Export { return None; }
	if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() ||
			m.sig.variadic.is_some() {
		return None;
	}
	// Methods may be generic over secp contexts (whose arguments are skipped entirely) or
	// over Deref parameters which can be substituted like a generic type's (eg
	// BackgroundProcessor::start's many handler parameters)
	let mut merged_substs;
	let param_substs = match secp_only_generics(&m.sig.generics, resolver) {
		Some(_) if m.sig.generics.where_clause.is_none() => param_substs,
		_ => {
			match resolve_generic_params(&m.sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new()) {
				Some(substs) => {
					merged_substs = param_substs.clone();
					for (name, subst) in substs {
						merged_substs.insert(name, subst);
					}
					&merged_substs
				},
				None => return None,
			}
		},
	};

	let name = format!("{}", m.sig.ident);
	if used_names.contains(&name) {
		eprintln!("Skipping uniffi mapping of duplicate method {}::{}", native_path, name);
		return None;
	}

	// 0 = no receiver, 1 = &self, 2 = &mut self, 3 = consuming self
	let mut receiver = 0;
	let mut args = Vec::new();
	for inp in m.sig.inputs.iter() {
		match inp {
			syn::FnArg::Receiver(recv) => {
				if recv.reference.is_none() {
					// Consuming methods are mapped by consuming a clone of the native object
					// (the wrapper remains usable, unlike the native semantics)
					if shared || !crate_types.is_clonable(&format!("crate::{}", native_path)) {
						return None;
					}
					receiver = 3;
				} else if recv.mutability.is_some() {
					// Shared (generic machinery) objects cannot be mutated through their Arc,
					// but lock-shared scorers can take their write lock
					if shared && !locked { return None; }
					receiver = 2;
				} else {
					receiver = 1;
				}
			},
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return None; };
				let arg_ty = subst_self(&arg.ty, self_native_ty);
				args.push((arg_name, map_arg_ty(&arg_ty, resolver, crate_types, uniffi, param_substs)?));
			},
		}
	}

	let ret = match &m.sig.output {
		syn::ReturnType::Default => RetKind::Unit,
		syn::ReturnType::Type(_, ty) => {
			let ret_ty = subst_self(&ty, self_native_ty);
			map_ret_ty_intern(&ret_ty, resolver, crate_types, uniffi, true)?
		},
	};

	let is_ctor = receiver == 0;
	if is_ctor {
		// Associated functions can only be mapped if they return Self (as named constructors)
		let inner = if let RetKind::ResultOk(inner) = &ret { &**inner } else { &ret };
		match inner {
			RetKind::Owned(FieldConv::Obj(path)) if path == native_path => {},
			RetKind::Owned(FieldConv::SharedObj(path, _, _)) if path == native_path => {},
			_ => return None,
		}
	}
	let wrap_self = |expr: &str| if locked {
		format!("Self {{ inner: std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new({})) }}", expr)
	} else if shared {
		format!("Self {{ inner: std::sync::Arc::new({}) }}", expr)
	} else {
		format!("Self {{ inner: std::sync::RwLock::new({}) }}", expr)
	};

	let args_fallible = args.iter().any(|(_, conv)| conv.fallible());
	let fallible = args_fallible || ret.is_result();

	writeln_docs_capped(methods, &m.attrs, "\t", 1500);
	if is_ctor {
		writeln!(methods, "\t#[uniffi::constructor]").unwrap();
	}
	write!(methods, "\tpub fn {}(", name).unwrap();
	let mut first_arg = true;
	if receiver != 0 {
		write!(methods, "&self").unwrap();
		first_arg = false;
	}
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp = conv { continue; }
		if !first_arg { write!(methods, ", ").unwrap(); }
		first_arg = false;
		write!(methods, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	write!(methods, ")").unwrap();
	let ok_ty = if is_ctor { Some("Self".to_owned()) } else { ret.uniffi_ok_ty() };
	if fallible {
		write!(methods, " -> Result<{}, crate::LdkError>", ok_ty.unwrap_or_else(|| "()".to_owned())).unwrap();
	} else if let Some(ty) = &ok_ty {
		write!(methods, " -> {}", ty).unwrap();
	}
	writeln!(methods, " {{").unwrap();

	// Bind the receiver (or, for consuming methods, a clone of the native object) as a named
	// local so that returned references outlive the call statement
	match receiver {
		1 if locked => writeln!(methods, "\t\tlet mut this_lock = lightning::routing::scoring::LockableScore::read_lock(&*self.inner);").unwrap(),
		1 if !shared => writeln!(methods, "\t\tlet mut this_lock = self.inner.read().unwrap();").unwrap(),
		2 if locked => writeln!(methods, "\t\tlet mut this_lock = lightning::routing::scoring::LockableScore::write_lock(&*self.inner);").unwrap(),
		2 => writeln!(methods, "\t\tlet mut this_lock = self.inner.write().unwrap();").unwrap(),
		3 => writeln!(methods, "\t\tlet mut this = Clone::clone(&*self.inner.read().unwrap());").unwrap(),
		_ => {},
	}
	write!(methods, "\t\tlet mut ret = ").unwrap();
	match receiver {
		0 => {
			// Note the angle brackets, required for associated fns on instantiated generic types
			write!(methods, "<{}>::{}(", self_native_ty, m.sig.ident).unwrap();
		},
		1 if shared && !locked => write!(methods, "self.inner.{}(", m.sig.ident).unwrap(),
		1|2 => write!(methods, "this_lock.{}(", m.sig.ident).unwrap(),
		3 => write!(methods, "this.{}(", m.sig.ident).unwrap(),
		_ => unreachable!(),
	}
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(methods, ", ").unwrap(); }
		write!(methods, "{}", conv.conv_expr(arg_name)).unwrap();
	}
	writeln!(methods, ");").unwrap();

	match &ret {
		RetKind::ResultOk(inner) => {
			writeln!(methods, "\t\tmatch ret {{").unwrap();
			let ok_expr = if is_ctor {
				wrap_self("res")
			} else if let RetKind::Unit = &**inner {
				"()".to_owned()
			} else {
				inner.ok_conv_expr("res")
			};
			writeln!(methods, "\t\t\tOk(res) => Ok({}),", ok_expr).unwrap();
			writeln!(methods, "\t\t\tErr(e) => Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
			writeln!(methods, "\t\t}}").unwrap();
		},
		RetKind::Unit => {
			if fallible {
				writeln!(methods, "\t\tlet _ = ret;").unwrap();
				writeln!(methods, "\t\tOk(())").unwrap();
			} else {
				writeln!(methods, "\t\tret").unwrap();
			}
		},
		_ => {
			let ok_expr = if is_ctor {
				wrap_self("ret")
			} else {
				ret.ok_conv_expr("ret")
			};
			if fallible {
				writeln!(methods, "\t\tOk({})", ok_expr).unwrap();
			} else {
				writeln!(methods, "\t\t{}", ok_expr).unwrap();
			}
		},
	}
	writeln!(methods, "\t}}").unwrap();
	Some(name)
}

/// Writes out a uniffi-exported wrapper for the given native free-standing function, if its
/// argument and return types are all mappable.
fn write_free_fn<W: Write>(w: &mut W, f: &syn::ItemFn, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	if let syn::Visibility::Public(_) = f.vis {} else { return; }
	if export_status(&f.attrs) != ExportStatus::Export { return; }
	if f.sig.asyncness.is_some() || f.sig.unsafety.is_some() || f.sig.abi.is_some() ||
			f.sig.variadic.is_some() {
		return;
	}
	if secp_only_generics(&f.sig.generics, resolver).is_none() { return; }
	if f.sig.generics.where_clause.is_some() { return; }

	let name = format!("{}", f.sig.ident);

	let mut args = Vec::new();
	for inp in f.sig.inputs.iter() {
		match inp {
			syn::FnArg::Receiver(_) => return,
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return; };
				match map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &HashMap::new()) {
					Some(conv) => args.push((arg_name, conv)),
					None => return,
				}
			},
		}
	}
	let ret = match map_ret_ty(&f.sig.output, resolver, crate_types, uniffi) {
		Some(ret) => ret,
		None => return,
	};

	// uniffi exposes functions in a single flat namespace, so function names must be unique
	// crate-wide (which they generally are, as the C bindings also flatten them).
	if !claimed_fn_names.insert(name.clone()) {
		eprintln!("Skipping uniffi mapping of {}::{} as another function with the same name exists", module, name);
		return;
	}

	let args_fallible = args.iter().any(|(_, conv)| conv.fallible());
	let fallible = args_fallible || ret.is_result();

	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &f.attrs, "", 1500);
	writeln!(w, "#[uniffi::export]").unwrap();
	write!(w, "pub fn {}(", name).unwrap();
	let mut first_arg = true;
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp = conv { continue; }
		if !first_arg { write!(w, ", ").unwrap(); }
		first_arg = false;
		write!(w, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	write!(w, ")").unwrap();
	if fallible {
		write!(w, " -> Result<{}, crate::LdkError>", ret.uniffi_ok_ty().unwrap_or_else(|| "()".to_owned())).unwrap();
	} else if let Some(ty) = ret.uniffi_ok_ty() {
		write!(w, " -> {}", ty).unwrap();
	}
	writeln!(w, " {{").unwrap();

	write!(w, "\tlet mut ret = {}::{}(", module, f.sig.ident).unwrap();
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(w, ", ").unwrap(); }
		write!(w, "{}", conv.conv_expr(arg_name)).unwrap();
	}
	writeln!(w, ");").unwrap();

	match &ret {
		RetKind::ResultOk(inner) => {
			writeln!(w, "\tmatch ret {{").unwrap();
			let ok_expr = if let RetKind::Unit = &**inner { "()".to_owned() } else { inner.ok_conv_expr("res") };
			writeln!(w, "\t\tOk(res) => Ok({}),", ok_expr).unwrap();
			writeln!(w, "\t\tErr(e) => Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
			writeln!(w, "\t}}").unwrap();
		},
		RetKind::Unit => {
			if fallible {
				writeln!(w, "\tlet _ = ret;").unwrap();
				writeln!(w, "\tOk(())").unwrap();
			} else {
				writeln!(w, "\tret").unwrap();
			}
		},
		_ => {
			if fallible {
				writeln!(w, "\tOk({})", ret.ok_conv_expr("ret")).unwrap();
			} else {
				writeln!(w, "\t{}", ret.ok_conv_expr("ret")).unwrap();
			}
		},
	}
	writeln!(w, "}}").unwrap();
}

/// Writes out a consumable-aggregate object (eg MessageHandler): a one-shot holder of the
/// native type, constructed from its (substituted) fields and moved out of when passed to a
/// native consumer (mirroring the C bindings' take_inner move semantics).
fn writeln_uniffi_consumable<W: Write>(w: &mut W, s: &syn::ItemStruct, instantiation: &str, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, s.ident);
	let substs: HashMap<String, ParamSubst> =
		resolve_generic_params(&s.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new())
			.expect("consumable aggregates have resolvable parameters").into_iter().collect();
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &s.attrs, "", 4000);
	writeln!(w, "///").unwrap();
	writeln!(w, "/// Note that this object is consumed (and cannot be used again) when passed to a").unwrap();
	writeln!(w, "/// native function taking it.").unwrap();
	writeln!(w, "#[derive(uniffi::Object)]").unwrap();
	writeln!(w, "pub struct {} {{", s.ident).unwrap();
	writeln!(w, "\t/// The underlying native Rust object, taken when consumed").unwrap();
	writeln!(w, "\tpub(crate) inner: std::sync::Mutex<Option<{}>>,", instantiation).unwrap();
	writeln!(w, "}}").unwrap();
	writeln!(w, "#[uniffi::export]").unwrap();
	writeln!(w, "impl {} {{", s.ident).unwrap();
	writeln!(w, "\t/// Constructs a new {} given each field", s.ident).unwrap();
	writeln!(w, "\t#[uniffi::constructor]").unwrap();
	write!(w, "\tpub fn new(").unwrap();
	let fields = if let syn::Fields::Named(fields) = &s.fields { fields } else {
		unreachable!("consumable aggregates have named fields");
	};
	let field_subst = |field: &syn::Field| {
		let param = if let syn::Type::Path(p) = &field.ty {
			format!("{}", p.path.get_ident().expect("consumable aggregate fields are param-typed"))
		} else { unreachable!(); };
		substs.get(&param).expect("consumable aggregate fields are param-typed").clone()
	};
	for (idx, field) in fields.named.iter().enumerate() {
		if idx != 0 { write!(w, ", ").unwrap(); }
		write!(w, "{}: {}", field.ident.as_ref().unwrap(), field_subst(field).arg_uniffi_ty()).unwrap();
	}
	writeln!(w, ") -> Self {{").unwrap();
	writeln!(w, "\t\tSelf {{ inner: std::sync::Mutex::new(Some({} {{", native_path).unwrap();
	for field in fields.named.iter() {
		let name = format!("{}", field.ident.as_ref().unwrap());
		writeln!(w, "\t\t\t{}: {},", name, field_subst(field).arg_conv_expr(&name)).unwrap();
	}
	writeln!(w, "\t\t}})) }}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out a uniffi Object wrapping the native type at module::ident, with (de)serialization
/// methods (if the native type is serializable), getters for any mappable fields, and any
/// mappable inherent methods.
///
/// For generic native types, shared_instantiation is the concrete instantiation of the native
/// type, which the object holds via an Arc (so it can be shared with other machinery).
fn writeln_uniffi_object<W: Write>(w: &mut W, ident: &syn::Ident, attrs: &[syn::Attribute], fields: Option<&syn::Fields>, enum_variants: Option<&syn::punctuated::Punctuated<syn::Variant, syn::token::Comma>>, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], readable_args: Option<&(&syn::Type, HashMap<String, ParamSubst>)>, has_manual_default: bool, has_fromstr: bool, has_display: bool, shared_instantiation: Option<&str>, module: &str, trait_use_imports: &mut HashSet<String>, libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, ident);
	let self_native_ty = shared_instantiation.unwrap_or(&native_path).to_owned();
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, attrs, "", 4000);
	writeln!(w, "#[derive(uniffi::Object)]").unwrap();
	writeln!(w, "pub struct {} {{", ident).unwrap();
	writeln!(w, "\t/// The underlying native Rust object").unwrap();
	let locked = uniffi.lock_shared.contains(&native_path);
	if locked {
		// Scorers are held behind a MultiThreadedLockableScore so they can be shared with
		// routers requiring a LockableScore while remaining update-able
		writeln!(w, "\tpub(crate) inner: std::sync::Arc<lightning::routing::scoring::MultiThreadedLockableScore<{}>>,", self_native_ty).unwrap();
	} else if shared_instantiation.is_some() {
		writeln!(w, "\tpub(crate) inner: std::sync::Arc<{}>,", self_native_ty).unwrap();
	} else {
		// Value objects are held behind a lock so that native &mut self methods (and field
		// setters) can be mapped despite uniffi objects always being shared references.
		writeln!(w, "\tpub(crate) inner: std::sync::RwLock<{}>,", native_path).unwrap();
	}
	writeln!(w, "}}").unwrap();

	// Map the native inherent methods first - where a native method's name conflicts with the
	// methods we synthesize (the `new` constructor, `write`/`read`, or `get_*` getters), the
	// native method wins.
	let mut used_names = HashSet::new();
	let mut native_methods = Vec::new();
	for (m, param_substs) in impl_methods.iter() {
		if let Some(name) = write_native_method(&mut native_methods, m, &native_path, &self_native_ty, shared_instantiation.is_some(), locked, param_substs, resolver, crate_types, uniffi, &used_names) {
			used_names.insert(name);
		}
	}
	// Methods returning (unmappable, lifetime-bound) builders are mapped as one-shot
	// build-immediately methods instead
	for (m, _) in impl_methods.iter() {
		if let Some(name) = try_write_builder_method(&mut native_methods, m, &self_native_ty, shared_instantiation.is_some(), locked, resolver, libast, crate_types, uniffi, &used_names) {
			used_names.insert(name);
		}
	}

	let mut methods = Vec::new();

	if let Some(fields) = fields {
		if shared_instantiation.is_none() && !used_names.contains("new") {
			write_constructor(&mut methods, ident, attrs, fields, &native_path, resolver, crate_types, uniffi);
		}
	}

	let impl_list = crate_types.trait_impls.get(&native_path);
	// Types implementing Default get a default() constructor
	let impls_default = has_manual_default || impl_list.map(|traits|
		traits.iter().any(|t| t == "core::default::Default" || t == "std::default::Default")).unwrap_or(false);
	if impls_default && !used_names.contains("default") {
		let wrapped = if locked {
			"std::sync::Arc::new(lightning::routing::scoring::MultiThreadedLockableScore::new(Default::default()))"
		} else if shared_instantiation.is_some() {
			"std::sync::Arc::new(Default::default())"
		} else {
			"std::sync::RwLock::new(Default::default())"
		};
		writeln!(&mut methods, "\t/// Constructs a {} with sane defaults", ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn default() -> Self {{").unwrap();
		writeln!(&mut methods, "\t\tSelf {{ inner: {} }}", wrapped).unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	let impls_writeable = impl_list.map(|traits|
		traits.iter().any(|t| t == "lightning::util::ser::Writeable")).unwrap_or(false);
	// Note that LengthReadable has a blanket impl for all Readable types, so we can always
	// deserialize via LengthReadable::read_from_fixed_length_buffer.
	let impls_readable = impl_list.map(|traits|
		traits.iter().any(|t| t == "lightning::util::ser::Readable" || t == "lightning::util::ser::LengthReadable")).unwrap_or(false);

	if impls_writeable && !used_names.contains("write") {
		writeln!(&mut methods, "\t/// Serialize the {} object into a byte array which can be read by {}::read", ident, ident).unwrap();
		writeln!(&mut methods, "\tpub fn write(&self) -> Vec<u8> {{").unwrap();
		if locked {
			writeln!(&mut methods, "\t\tlightning::util::ser::Writeable::encode(&*lightning::routing::scoring::LockableScore::read_lock(&*self.inner))").unwrap();
		} else if shared_instantiation.is_some() {
			writeln!(&mut methods, "\t\tlightning::util::ser::Writeable::encode(&*self.inner)").unwrap();
		} else {
			writeln!(&mut methods, "\t\tlightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())").unwrap();
		}
		writeln!(&mut methods, "\t}}").unwrap();
	}
	let plain_read = impls_readable && shared_instantiation.is_none() && !used_names.contains("read");
	if plain_read {
		writeln!(&mut methods, "\t/// Read a {} from a byte array, created by {}::write", ident, ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {{").unwrap();
		writeln!(&mut methods, "\t\tmatch <{} as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {{", native_path).unwrap();
		writeln!(&mut methods, "\t\t\tOk(res) => Ok({} {{ inner: std::sync::RwLock::new(res) }}),", ident).unwrap();
		writeln!(&mut methods, "\t\t\tErr(e) => Err(crate::LdkError::Decode {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
		writeln!(&mut methods, "\t\t}}").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	} else if !used_names.contains("read") {
		if let Some((args_ty, param_substs)) = readable_args {
			write_readable_args_ctor(&mut methods, ident, &self_native_ty, shared_instantiation.is_some(), locked, args_ty, param_substs, resolver, crate_types, uniffi);
		}
	}
	if has_fromstr && shared_instantiation.is_none() && !used_names.contains("from_str") {
		writeln!(&mut methods, "\t/// Parse a {} from its string representation", ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn from_str(s: String) -> Result<Self, crate::LdkError> {{").unwrap();
		writeln!(&mut methods, "\t\tmatch <{} as core::str::FromStr>::from_str(&s) {{", native_path).unwrap();
		writeln!(&mut methods, "\t\t\tOk(res) => Ok(Self {{ inner: std::sync::RwLock::new(res) }}),").unwrap();
		writeln!(&mut methods, "\t\t\tErr(e) => Err(crate::LdkError::Decode {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
		writeln!(&mut methods, "\t\t}}").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	if has_display && !locked && !used_names.contains("to_str") {
		writeln!(&mut methods, "\t/// Get the string representation of a {}", ident).unwrap();
		writeln!(&mut methods, "\tpub fn to_str(&self) -> String {{").unwrap();
		if shared_instantiation.is_some() {
			writeln!(&mut methods, "\t\tformat!(\"{{}}\", &*self.inner)").unwrap();
		} else {
			writeln!(&mut methods, "\t\tformat!(\"{{}}\", &*self.inner.read().unwrap())").unwrap();
		}
		writeln!(&mut methods, "\t}}").unwrap();
	}
	if let Some(fields) = fields {
		write_getters(&mut methods, fields, shared_instantiation.is_some(), &used_names, resolver, crate_types, uniffi);
	}
	if let Some(variants) = enum_variants {
		write_enum_accessors(&mut methods, &native_path, variants, &used_names, resolver, crate_types, uniffi);
	}

	methods.extend_from_slice(&native_methods);

	if !methods.is_empty() {
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} {{", ident).unwrap();
		w.write_all(&methods).unwrap();
		writeln!(w, "}}").unwrap();
	}

	write_object_trait_impls(w, ident, &native_path, shared_instantiation.is_some(), module, &used_names, trait_use_imports, libast, crate_types, uniffi);
}

/// An expression converting the owned uniffi argument `arg` into what a native trait method
/// expects, used when delegating a uniffi trait implementation to an object's native one. Only
/// usable when the conversion is not TraitArgConv::RefSliceOfRefs.
fn delegate_arg_expr(conv: &TraitArgConv, arg: &str) -> String {
	match conv {
		TraitArgConv::Owned(conv) => conv.from_conv_expr_or_panic(arg),
		TraitArgConv::Ref(conv) => match conv {
			FieldConv::Obj(_) => format!("&*{}.inner.read().unwrap()", arg),
			FieldConv::SharedObj(_, _, locked) => {
				if *locked {
					format!("&*lightning::routing::scoring::LockableScore::read_lock(&*{}.inner)", arg)
				} else {
					format!("&*{}.inner", arg)
				}
			},
			FieldConv::Prim(_)|FieldConv::Str|FieldConv::Bytes|FieldConv::CloneNative(_) =>
				format!("&{}", arg),
			_ => format!("&({})", conv.from_conv_expr_or_panic(arg)),
		},
		TraitArgConv::RefSlice(conv) =>
			format!("&{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>()[..]", arg, conv.from_conv_expr_or_panic("inner_arg")),
		// The tuple Vec is a call-scoped temporary, so references into it live long enough
		TraitArgConv::TxData =>
			format!("&{}.iter().map(|tuple_val| (tuple_val.a as usize, &tuple_val.b)).collect::<Vec<_>>()[..]", arg),
		TraitArgConv::OptRef(conv) => match conv {
			FieldConv::Obj(_) => format!("{}.as_ref().map(|inner_arg| Clone::clone(&*inner_arg.inner.read().unwrap())).as_ref()", arg),
			FieldConv::SharedObj(_, _, false) => format!("{}.as_ref().map(|inner_arg| &*inner_arg.inner)", arg),
			FieldConv::SharedObj(_, _, false) => format!("{}.as_ref().map(|inner_arg| &*inner_arg.inner)", arg),
			FieldConv::Prim(_)|FieldConv::CloneNative(_) => format!("{}.as_ref()", arg),
			_ => unreachable!(),
		},
		TraitArgConv::RefSliceOfRefs(_) => unreachable!(),
		// Chained temporaries all live until the end of the call statement
		TraitArgConv::OptRefSlice(conv, elem_refs) => {
			if *elem_refs {
				format!("{}.as_ref().map(|v| v.iter().map(|inner_arg| {}).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..])", arg, conv.from_conv_expr_or_panic("inner_arg"))
			} else {
				format!("{}.as_ref().map(|v| v.iter().map(|inner_arg| {}).collect::<Vec<_>>()).as_ref().map(|v| &v[..])", arg, conv.from_conv_expr_or_panic("inner_arg"))
			}
		},
		// &String coerces to &str and &ScriptBuf to &Script
		TraitArgConv::RefStr|TraitArgConv::RefScript => format!("&{}", arg),
		// The global context stands in for skipped secp context arguments
		TraitArgConv::SkipSecp(_) => "&bitcoin::secp256k1::global::SECP256K1".to_owned(),
		TraitArgConv::Param(subst) => subst.arg_conv_expr(arg),
	}
}

/// Writes out uniffi-exported implementations of any mapped traits which the native type at
/// native_path implements, delegating to the native implementation. This allows the object to
/// be used directly anywhere an implementation of the trait is expected (eg a FilesystemStore
/// anywhere a KVStoreSync is required).
fn write_object_trait_impls<W: Write>(w: &mut W, ident: &syn::Ident, native_path: &str, shared: bool, module: &str, used_names: &HashSet<String>, trait_use_imports: &mut HashSet<String>, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let impl_list = match crate_types.trait_impls.get(native_path) {
		Some(list) => list,
		None => return,
	};
	// uniffi names exported methods by object + method name, so an object cannot export two
	// traits sharing a method name (eg InMemorySigner's ChannelSigner impl and its (flattened)
	// EcdsaChannelSigner impl, which contains every ChannelSigner method). Traits whose
	// adapters fill substitution slots are exported first (objects must be usable in those
	// slots); among the rest, first in source order wins, and later conflicting traits are
	// skipped below.
	let mut order: Vec<&String> = Vec::new();
	let mut seen_traits = HashSet::new();
	for trait_path in impl_list.iter() {
		if uniffi.traits.contains_key(trait_path) && seen_traits.insert(trait_path.clone()) {
			order.push(trait_path);
		}
	}
	order.sort_by_key(|trait_path| !uniffi.slot_traits.contains(*trait_path));
	let mut taken_names: HashSet<String> = used_names.clone();

	let obj_items = &libast.modules.get(module).unwrap().items;
	let obj_crate = module.splitn(2, "::").next().unwrap();
	let obj_resolver = ImportResolver::new(obj_crate, libast, module, obj_items);

	for trait_path in order {
		let mt = uniffi.traits.get(trait_path).expect("only mapped traits are ordered");

		// Traits with injected eq/hash methods cannot be delegated (the native impls cannot
		// compare against arbitrary foreign implementations)
		if mt.has_eq || mt.has_hash { continue; }

		let locked = uniffi.lock_shared.contains(native_path);
		let mut methods = Vec::new();
		let mut mappable = true;
		// The chain members' method signatures must be mapped with their own modules' imports
		'chain: for (chain_idx, (chain_path, chain_module, chain_t)) in mt.chain.iter().enumerate() {
			let chain_items = &libast.modules.get(chain_module).unwrap().items;
			let chain_crate = chain_module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
			let _ = chain_t;
			for item in chain_t.items.iter() {
				if let syn::TraitItem::Type(_) = item { continue; }
				if let syn::TraitItem::Method(m) = item {
					let uniffi_name = if m.default.is_some() {
						match defaulted_method_inclusion(m, &chain_path, &mt.assoc_substs, &resolver, libast, crate_types, uniffi, &HashSet::new()) {
							Ok(Some(uniffi_name)) => uniffi_name,
							_ => continue,
						}
					} else {
						format!("{}", m.sig.ident)
					};
					match map_trait_method(&m.sig, &mt.assoc_substs, &resolver, crate_types, uniffi) {
						Some((args, ret, _, _, mut_self)) => {
							// Mutating methods require a write lock, which plain-shared (generic
							// machinery) objects don't have
							if mut_self && shared && !locked { mappable = false; break 'chain; }
							if args.iter().any(|(_, conv)| match conv {
								TraitArgConv::RefSliceOfRefs(_) => true,
								TraitArgConv::OptRef(inner) => match inner {
									FieldConv::Obj(_)|FieldConv::SharedObj(_, _, false)|
									FieldConv::Prim(_)|FieldConv::CloneNative(_) => false,
									_ => true,
								},
								_ => false,
							}) {
								mappable = false;
								break 'chain;
							}
							// Methods returning a projected associated type return the object's
							// own concrete associated type natively, so find the impl block's
							// binding to wrap the returned value
							let ret_obj_conv = if let TraitRet::TraitObj(_, assoc_name) = &ret {
								match impl_assoc_conv(ident, trait_path, assoc_name, obj_items, &obj_resolver, crate_types, uniffi) {
									Some(conv) => Some(conv),
									None => { mappable = false; break 'chain; },
								}
							} else { None };
							methods.push((chain_idx, &m.sig.ident, uniffi_name, args, ret, mut_self, ret_obj_conv));
						},
						None => { mappable = false; break 'chain; },
					}
				} else { mappable = false; break 'chain; }
			}
		}
		if !mappable { continue; }
		if methods.iter().any(|(_, _, uniffi_name, _, _, _, _)| taken_names.contains(uniffi_name)) {
			eprintln!("Skipping uniffi export of {} on {}::{} as its methods conflict with already-exported ones", trait_path, module, ident);
			continue;
		}
		for (_, _, uniffi_name, _, _, _, _) in methods.iter() {
			taken_names.insert(uniffi_name.clone());
		}

		writeln!(w, "").unwrap();
		let mut path_it = trait_path.rsplitn(2, "::");
		let trait_name = path_it.next().unwrap();
		let trait_module = path_it.next().unwrap();
		// uniffi requires a bare trait name in exported trait impls, so import the (mapped)
		// trait if it lives in another module (in its own module it is already in scope).
		if trait_module != module && trait_use_imports.insert(trait_path.clone()) {
			writeln!(w, "use crate::{};", trait_path).unwrap();
		}
		writeln!(w, "/// {} can be used directly anywhere an implementation of {} is expected,", ident, trait_name).unwrap();
		writeln!(w, "/// using its native implementation of the trait.").unwrap();
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} for {} {{", trait_name, ident).unwrap();
		for (chain_idx, method_ident, uniffi_name, args, ret, mut_self, ret_obj_conv) in methods.iter() {
			write!(w, "\tfn {}(&self", uniffi_name).unwrap();
			for (arg_name, conv) in args.iter() {
				if let TraitArgConv::SkipSecp(_) = conv { continue; }
				write!(w, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
			}
			write!(w, ")").unwrap();
			if let Some(ty) = ret.uniffi_ty() {
				write!(w, " -> {}", ty).unwrap();
			}
			writeln!(w, " {{").unwrap();
			// Call the native trait's method fully-qualified - the native trait cannot be
			// imported by name as it would collide with the mapped uniffi trait. Flattened
			// methods are called via the chain member which defines them; generic native
			// traits must be called with their substituted parameters, which cannot be
			// inferred for methods whose signatures don't mention them.
			let (origin_path, _, _) = &mt.chain[*chain_idx];
			let native_call_path = if *chain_idx == mt.chain.len() - 1 && !mt.subst_tys.is_empty() {
				format!("{}::<{}>", origin_path, mt.subst_tys.join(", "))
			} else {
				origin_path.clone()
			};
			let receiver_expr = match (*mut_self, locked, shared) {
				(false, true, _) => "&*lightning::routing::scoring::LockableScore::read_lock(&*self.inner)",
				(false, false, true) => "&*self.inner",
				(false, false, false) => "&*self.inner.read().unwrap()",
				(true, true, _) => "&mut *lightning::routing::scoring::LockableScore::write_lock(&*self.inner)",
				(true, false, false) => "&mut *self.inner.write().unwrap()",
				(true, false, true) => unreachable!("mutating methods on plain-shared objects are unmappable"),
			};
			write!(w, "\t\tlet mut ret = {}::{}({}", native_call_path, method_ident, receiver_expr).unwrap();
			for (arg_name, conv) in args.iter() {
				write!(w, ", {}", delegate_arg_expr(conv, arg_name)).unwrap();
			}
			writeln!(w, ");").unwrap();
			match ret {
				TraitRet::Unit => writeln!(w, "\t\tret").unwrap(),
				TraitRet::Plain(conv) => writeln!(w, "\t\t{}", conv.to_owned_expr("ret")).unwrap(),
				TraitRet::TraitObj(obj_trait_path, _) => {
					writeln!(w, "\t\t{} as std::sync::Arc<dyn crate::{}>",
						ret_obj_conv.as_ref().expect("TraitObj methods have an assoc conv").to_owned_expr("ret"),
						obj_trait_path).unwrap();
				},
				TraitRet::ResultRet(ok, err) => {
					writeln!(w, "\t\tmatch ret {{").unwrap();
					match ok {
						Some(conv) => writeln!(w, "\t\t\tOk(res) => Ok({}),", conv.to_owned_expr("res")).unwrap(),
						None => writeln!(w, "\t\t\tOk(res) => Ok(res),").unwrap(),
					}
					match err {
						// Empty-struct errors may not implement Debug, so use a fixed message
						TraitErrConv::UnitStruct(_, _) => {
							writeln!(w, "\t\t\tErr(_) => Err(crate::LdkError::Other {{ msg: \"{} failed\".to_owned() }}),", method_ident).unwrap();
						},
						_ => {
							writeln!(w, "\t\t\tErr(e) => Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
						},
					}
					writeln!(w, "\t\t}}").unwrap();
				},
			}
			writeln!(w, "\t}}").unwrap();
		}
		writeln!(w, "}}").unwrap();
	}
}

/// Finds the concrete type an object's native trait impl binds the given associated type to
/// (eg KeysManager's SignerProvider::EcdsaSigner = InMemorySigner) and returns the conversion
/// which wraps values of it into their mapped uniffi type.
fn impl_assoc_conv(obj_ident: &syn::Ident, trait_path: &str, assoc_name: &str, obj_items: &[syn::Item], obj_resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<FieldConv> {
	for item in obj_items.iter() {
		if let syn::Item::Impl(i) = item {
			let trait_p = match &i.trait_ {
				Some((_, trait_p, _)) => trait_p,
				None => continue,
			};
			if obj_resolver.maybe_resolve_path(trait_p, None).as_deref() != Some(trait_path) { continue; }
			match &*i.self_ty {
				syn::Type::Path(self_p)
					if self_p.path.segments.last().map(|seg| seg.ident == *obj_ident).unwrap_or(false) => {},
				_ => continue,
			}
			for impl_item in i.items.iter() {
				if let syn::ImplItem::Type(at) = impl_item {
					if format!("{}", at.ident) == assoc_name {
						return map_field_ty(&at.ty, obj_resolver, crate_types, uniffi, false);
					}
				}
			}
		}
	}
	None
}

/// Writes out a uniffi callback interface trait mirroring the native trait at module::(t.ident)
/// (implementable in foreign languages), plus an adapter struct implementing the native trait
/// for (possibly-foreign) implementations of the uniffi trait.
fn writeln_uniffi_trait<W: Write>(w: &mut W, t: &syn::ItemTrait, module: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let trait_name = format!("{}", t.ident);
	let native_path = format!("{}::{}", module, trait_name);
	let mt = uniffi.traits.get(&native_path).expect("mapped traits are tracked");

	// Collect the methods of the whole flatten chain (see MappedTrait::chain), resolving each
	// chain member's signatures with its own defining module's imports
	let mut methods = Vec::new();
	for (chain_idx, (chain_path, chain_module, chain_t)) in mt.chain.iter().enumerate() {
		let chain_items = &libast.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let chain_resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
		for item in chain_t.items.iter() {
			match item {
				syn::TraitItem::Method(m) => {
					// Default-implemented methods are (mostly) not exposed - the native
					// default is used. See defaulted_method_inclusion for the exceptions,
					// which get a trait-prefixed uniffi-side name.
					let uniffi_name = if m.default.is_some() {
						match defaulted_method_inclusion(m, chain_path, &mt.assoc_substs, &chain_resolver, libast, crate_types, uniffi, &HashSet::new()) {
							Ok(Some(uniffi_name)) => uniffi_name,
							_ => continue,
						}
					} else {
						format!("{}", m.sig.ident)
					};
					let (args, ret, generics_str, _, mut_self) = map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, uniffi)
						.expect("mapped traits have mappable methods");
					methods.push((chain_idx, &m.sig.ident, uniffi_name, &m.attrs, args, ret, generics_str, mut_self));
				},
				syn::TraitItem::Type(_) => {},
				_ => unreachable!("mapped traits only contain methods and associated types"),
			}
		}
	}

	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &t.attrs, "", 3000);
	if mt.foreign_implementable {
		writeln!(w, "#[uniffi::export(with_foreign)]").unwrap();
	} else {
		writeln!(w, "#[uniffi::export]").unwrap();
	}
	writeln!(w, "pub trait {}: Send + Sync {{", trait_name).unwrap();
	for (_, _, uniffi_name, attrs, args, ret, _, _) in methods.iter() {
		writeln_docs_capped(w, attrs, "\t", 1000);
		write!(w, "\tfn {}(&self", uniffi_name).unwrap();
		for (arg_name, conv) in args.iter() {
			if let TraitArgConv::SkipSecp(_) = conv { continue; }
			write!(w, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if let Some(ty) = ret.uniffi_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
		writeln!(w, ";").unwrap();
	}
	// Eq/Hash supertraits are satisfied by injecting eq/hash methods, mirroring the C
	// bindings' eq/hash jump table fields
	if mt.foreign_implementable && mt.has_eq {
		writeln!(w, "\t/// Checks if two objects are equal given this object and another {}", trait_name).unwrap();
		writeln!(w, "\tfn eq(&self, other: std::sync::Arc<dyn {}>) -> bool;", trait_name).unwrap();
	}
	if mt.foreign_implementable && mt.has_hash {
		writeln!(w, "\t/// Calculate a succinct non-cryptographic hash for the object.").unwrap();
		writeln!(w, "\t/// This is used, for example, for inclusion of this object in a hash map.").unwrap();
		writeln!(w, "\tfn hash(&self) -> u64;").unwrap();
	}
	writeln!(w, "}}").unwrap();

	if !mt.has_adapter { return; }
	writeln!(w, "").unwrap();
	writeln!(w, "/// A holder for a (possibly foreign-language) implementation of {},", trait_name).unwrap();
	writeln!(w, "/// implementing the native rust-lightning trait for it.").unwrap();
	writeln!(w, "#[derive(Clone)]").unwrap();
	writeln!(w, "pub struct {}Adapter {{", trait_name).unwrap();
	writeln!(w, "\t/// The underlying implementation").unwrap();
	writeln!(w, "\tpub inner: std::sync::Arc<dyn {}>,", trait_name).unwrap();
	writeln!(w, "}}").unwrap();
	if mt.has_debug {
		writeln!(w, "impl core::fmt::Debug for {}Adapter {{", trait_name).unwrap();
		writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
		writeln!(w, "\t\tf.write_str(\"{}Adapter\")", trait_name).unwrap();
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
	}
	if mt.has_eq {
		writeln!(w, "impl core::cmp::PartialEq for {}Adapter {{", trait_name).unwrap();
		writeln!(w, "\tfn eq(&self, other: &Self) -> bool {{ self.inner.eq(std::sync::Arc::clone(&other.inner)) }}").unwrap();
		writeln!(w, "}}").unwrap();
		writeln!(w, "impl core::cmp::Eq for {}Adapter {{}}", trait_name).unwrap();
	}
	if mt.has_hash {
		writeln!(w, "impl core::hash::Hash for {}Adapter {{", trait_name).unwrap();
		writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{ hasher.write_u64(self.inner.hash()) }}").unwrap();
		writeln!(w, "}}").unwrap();
	}
	// The adapter implements each chain member's native trait separately (the flattened uniffi
	// trait has no inheritance structure to mirror)
	for (chain_idx, (chain_path, _, _)) in mt.chain.iter().enumerate() {
		let is_root = chain_idx == mt.chain.len() - 1;
		let native_impl_target = if is_root && !mt.subst_tys.is_empty() {
			format!("{}<{}>", chain_path, mt.subst_tys.join(", "))
		} else {
			chain_path.clone()
		};
		writeln!(w, "impl {} for {}Adapter {{", native_impl_target, trait_name).unwrap();
		if is_root {
			for (assoc_name, concrete) in mt.assoc_substs.iter() {
				writeln!(w, "\ttype {} = {};", assoc_name, concrete).unwrap();
			}
		}
		for (m_chain_idx, ident, uniffi_name, _, args, ret, generics_str, mut_self) in methods.iter() {
			if *m_chain_idx != chain_idx { continue; }
			write!(w, "\tfn {}{}(&{}self", ident, generics_str, if *mut_self { "mut " } else { "" }).unwrap();
			for (arg_name, conv) in args.iter() {
				write!(w, ", {}: {}", arg_name, conv.native_ty()).unwrap();
			}
			write!(w, ")").unwrap();
			if let Some(ty) = ret.native_ty() {
				write!(w, " -> {}", ty).unwrap();
			}
			writeln!(w, " {{").unwrap();
			write!(w, "\t\tlet mut ret = self.inner.{}(", uniffi_name).unwrap();
			let mut first_arg = true;
			for (arg_name, conv) in args.iter() {
				if let TraitArgConv::SkipSecp(_) = conv { continue; }
				if !first_arg { write!(w, ", ").unwrap(); }
				first_arg = false;
				write!(w, "{}", conv.conv_expr(arg_name)).unwrap();
			}
			writeln!(w, ");").unwrap();
			match ret {
				TraitRet::Unit => writeln!(w, "\t\tret").unwrap(),
				TraitRet::Plain(conv) => writeln!(w, "\t\t{}", conv.from_conv_expr_or_panic("ret")).unwrap(),
				TraitRet::TraitObj(trait_path, _) =>
					writeln!(w, "\t\tcrate::{} {{ inner: ret }}", adapter_path(trait_path)).unwrap(),
				TraitRet::ResultRet(ok, err) => {
					writeln!(w, "\t\tmatch ret {{").unwrap();
					match ok {
						Some(conv) => writeln!(w, "\t\t\tOk(res) => Ok({}),", conv.from_conv_expr_or_panic("res")).unwrap(),
						None => writeln!(w, "\t\t\tOk(res) => Ok(res),").unwrap(),
					}
					match err {
						TraitErrConv::UnitStruct(path, suffix) => {
							writeln!(w, "\t\t\tErr(_) => Err({}{}),", path, suffix).unwrap();
						},
						TraitErrConv::UnitTuple => {
							writeln!(w, "\t\t\tErr(_) => Err(()),").unwrap();
						},
						TraitErrConv::StaticStr => {
							writeln!(w, "\t\t\tErr(e) => Err(Box::leak(format!(\"{{}}\", e).into_boxed_str())),").unwrap();
						},
						TraitErrConv::IoError => {
							writeln!(w, "\t\t\tErr(e) => Err(lightning::io::Error::new(lightning::io::ErrorKind::Other, e)),").unwrap();
						},
						TraitErrConv::LightningError => {
							writeln!(w, "\t\t\tErr(e) => Err(lightning::ln::msgs::LightningError {{ err: format!(\"{{:?}}\", e), action: lightning::ln::msgs::ErrorAction::IgnoreError }}),").unwrap();
						},
					}
					writeln!(w, "\t\t}}").unwrap();
				},
			}
			writeln!(w, "\t}}").unwrap();
		}
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out a plain uniffi enum mirroring the native enum at module::(e.ident), with conversion
/// functions to and from the native type.
fn writeln_uniffi_unit_enum<W: Write>(w: &mut W, e: &syn::ItemEnum, module: &str) {
	let native_path = format!("{}::{}", module, e.ident);
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &e.attrs, "", 3000);
	writeln!(w, "#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]").unwrap();
	writeln!(w, "pub enum {} {{", e.ident).unwrap();
	for var in e.variants.iter() {
		writeln_docs_capped(w, &var.attrs, "\t", 600);
		writeln!(w, "\t{},", var.ident).unwrap();
	}
	writeln!(w, "}}").unwrap();
	writeln!(w, "impl {} {{", e.ident).unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_path).unwrap();
	writeln!(w, "\t\tmatch native {{").unwrap();
	for var in e.variants.iter() {
		writeln!(w, "\t\t\t{}::{} => {}::{},", native_path, var.ident, e.ident, var.ident).unwrap();
	}
	// The native enum may be marked non_exhaustive, in which case we are required to have a
	// wildcard match arm (which we never expect to hit as we mirror all variants).
	writeln!(w, "\t\t\t#[allow(unreachable_patterns)]").unwrap();
	writeln!(w, "\t\t\t_ => unreachable!(\"all variants of {} are mapped\"),", e.ident).unwrap();
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn into_native(&self) -> {} {{", native_path).unwrap();
	writeln!(w, "\t\tmatch self {{").unwrap();
	for var in e.variants.iter() {
		writeln!(w, "\t\t\t{}::{} => {}::{},", e.ident, var.ident, native_path, var.ident).unwrap();
	}
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out a uniffi enum with fields mirroring the native enum at module::(e.ident), with
/// conversion functions to and from the native type.
fn writeln_uniffi_mirror_enum<W: Write>(w: &mut W, e: &syn::ItemEnum, module: &str, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], claimed_fn_names: &mut HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, e.ident);
	let fallible = *uniffi.mirror_enums.get(&native_path).unwrap();

	let field_conv = |field: &syn::Field| {
		map_field_ty(&field.ty, resolver, crate_types, uniffi, true)
			.expect("mirror enum fields were checked to be mappable")
	};

	// uniffi metadata buffers are 16KB per item and include every variant/field name and
	// docstring of the whole enum, so scale the docstring caps down for huge enums (eg Event)
	let members: usize = e.variants.len() +
		e.variants.iter().map(|var| var.fields.len()).sum::<usize>();
	let (enum_cap, variant_cap, field_cap) = if members > 60 {
		(1000, 150, 0)
	} else if members > 25 {
		(2000, 400, 150)
	} else {
		(3000, 600, 400)
	};
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &e.attrs, "", enum_cap);
	// Note that we cannot derive Debug/PartialEq as mapped object fields do not implement them.
	writeln!(w, "#[derive(Clone, uniffi::Enum)]").unwrap();
	writeln!(w, "pub enum {} {{", e.ident).unwrap();
	for var in e.variants.iter() {
		writeln_docs_capped(w, &var.attrs, "\t", variant_cap);
		match &var.fields {
			syn::Fields::Unit => writeln!(w, "\t{},", var.ident).unwrap(),
			syn::Fields::Named(fields) => {
				writeln!(w, "\t{} {{", var.ident).unwrap();
				for field in fields.named.iter() {
					if field_cap > 0 {
						writeln_docs_capped(w, &field.attrs, "\t\t", field_cap);
					}
					writeln!(w, "\t\t{}: {},", field.ident.as_ref().unwrap(), field_conv(field).uniffi_ty()).unwrap();
				}
				writeln!(w, "\t}},").unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				write!(w, "\t{}(", var.ident).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "{}", field_conv(field).uniffi_ty()).unwrap();
				}
				writeln!(w, "),").unwrap();
			},
		}
	}
	writeln!(w, "}}").unwrap();

	writeln!(w, "impl {} {{", e.ident).unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_path).unwrap();
	writeln!(w, "\t\tmatch native {{").unwrap();
	for var in e.variants.iter() {
		match &var.fields {
			syn::Fields::Unit => {
				writeln!(w, "\t\t\t{}::{} => {}::{},", native_path, var.ident, e.ident, var.ident).unwrap();
			},
			syn::Fields::Named(fields) => {
				// The native enum (or variant) may be marked non_exhaustive, so include a `..`
				// in the (otherwise-complete) pattern.
				write!(w, "\t\t\t{}::{} {{ ", native_path, var.ident).unwrap();
				for field in fields.named.iter() {
					write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
				}
				writeln!(w, ".. }} => {}::{} {{", e.ident, var.ident).unwrap();
				for field in fields.named.iter() {
					let ident = field.ident.as_ref().unwrap();
					writeln!(w, "\t\t\t\t{}: {},", ident, field_conv(field).conv_expr(&format!("{}", ident))).unwrap();
				}
				writeln!(w, "\t\t\t}},").unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				write!(w, "\t\t\t{}::{}(", native_path, var.ident).unwrap();
				for (idx, _) in fields.unnamed.iter().enumerate() {
					write!(w, "orig_{}, ", ('a' as u8 + idx as u8) as char).unwrap();
				}
				write!(w, "..) => {}::{}(", e.ident, var.ident).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "{}", field_conv(field).conv_expr(&format!("orig_{}", ('a' as u8 + idx as u8) as char))).unwrap();
				}
				writeln!(w, "),").unwrap();
			},
		}
	}
	writeln!(w, "\t\t\t#[allow(unreachable_patterns)]").unwrap();
	writeln!(w, "\t\t\t_ => unreachable!(\"all variants of {} are mapped\"),", e.ident).unwrap();
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();

	writeln!(w, "\t#[allow(unused)]").unwrap();
	if fallible {
		writeln!(w, "\tpub(crate) fn into_native(self) -> Result<{}, crate::LdkError> {{", native_path).unwrap();
	} else {
		writeln!(w, "\tpub(crate) fn into_native(self) -> {} {{", native_path).unwrap();
	}
	writeln!(w, "\t\tmatch self {{").unwrap();
	let (ok_pfx, ok_sfx) = if fallible { ("Ok(", ")") } else { ("", "") };
	for var in e.variants.iter() {
		match &var.fields {
			syn::Fields::Unit => {
				writeln!(w, "\t\t\t{}::{} => {}{}::{}{},", e.ident, var.ident, ok_pfx, native_path, var.ident, ok_sfx).unwrap();
			},
			syn::Fields::Named(fields) => {
				write!(w, "\t\t\t{}::{} {{ ", e.ident, var.ident).unwrap();
				for field in fields.named.iter() {
					write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
				}
				writeln!(w, "}} => {}{}::{} {{", ok_pfx, native_path, var.ident).unwrap();
				for field in fields.named.iter() {
					let ident = field.ident.as_ref().unwrap();
					writeln!(w, "\t\t\t\t{}: {},", ident, field_conv(field).from_conv_expr(&format!("{}", ident))).unwrap();
				}
				writeln!(w, "\t\t\t}}{},", ok_sfx).unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				write!(w, "\t\t\t{}::{}(", e.ident, var.ident).unwrap();
				for (idx, _) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "orig_{}", ('a' as u8 + idx as u8) as char).unwrap();
				}
				write!(w, ") => {}{}::{}(", ok_pfx, native_path, var.ident).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "{}", field_conv(field).from_conv_expr(&format!("orig_{}", ('a' as u8 + idx as u8) as char))).unwrap();
				}
				writeln!(w, "){},", ok_sfx).unwrap();
			},
		}
	}
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();

	// Mirrored enums are plain uniffi Enums, which cannot have methods, so their native
	// serialization support and inherent methods are exposed as {snake_case_enum}_-prefixed
	// free functions instead.
	let name_snake = snake_case(&format!("{}", e.ident));
	let impl_list = crate_types.trait_impls.get(&native_path);
	let impls_writeable = impl_list.map(|traits|
		traits.iter().any(|t| t == "lightning::util::ser::Writeable")).unwrap_or(false);
	let impls_readable = impl_list.map(|traits|
		traits.iter().any(|t| t == "lightning::util::ser::Readable" || t == "lightning::util::ser::LengthReadable")).unwrap_or(false);
	if impls_writeable {
		let fn_name = format!("{}_write", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Serialize the {} into a byte array which can be read by {}_read", e.ident, name_snake).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			if fallible {
				writeln!(w, "pub fn {}(obj: crate::{}) -> Result<Vec<u8>, crate::LdkError> {{", fn_name, native_path).unwrap();
				writeln!(w, "\tOk(lightning::util::ser::Writeable::encode(&obj.into_native()?))").unwrap();
			} else {
				writeln!(w, "pub fn {}(obj: crate::{}) -> Vec<u8> {{", fn_name, native_path).unwrap();
				writeln!(w, "\tlightning::util::ser::Writeable::encode(&obj.into_native())").unwrap();
			}
			writeln!(w, "}}").unwrap();
		}
	}
	if impls_readable {
		let fn_name = format!("{}_read", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Read a {} from a byte array, created by {}_write", e.ident, name_snake).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(ser: Vec<u8>) -> Result<crate::{}, crate::LdkError> {{", fn_name, native_path).unwrap();
			writeln!(w, "\tmatch <{} as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {{", native_path).unwrap();
			writeln!(w, "\t\tOk(res) => Ok(crate::{}::from_native(&res)),", native_path).unwrap();
			writeln!(w, "\t\tErr(e) => Err(crate::LdkError::Decode {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	for (m, _substs) in impl_methods.iter() {
		if let syn::Visibility::Public(_) = m.vis {} else { continue; }
		if export_status(&m.attrs) != ExportStatus::Export { continue; }
		if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() ||
				m.sig.variadic.is_some() || m.sig.generics.where_clause.is_some() {
			continue;
		}
		let generics_str = match secp_only_generics(&m.sig.generics, resolver) {
			Some(generics_str) => generics_str,
			None => continue,
		};
		// Only &self and consuming-self methods map (an owned native value is recovered from
		// the mirrored enum, so &mut self mutations would be discarded)
		let mut recv_ref = None;
		let mut args = Vec::new();
		let mut mappable = true;
		for inp in m.sig.inputs.iter() {
			match inp {
				syn::FnArg::Receiver(recv) => {
					if recv.mutability.is_some() && recv.reference.is_some() { mappable = false; break; }
					recv_ref = Some(recv.reference.is_some());
				},
				syn::FnArg::Typed(arg) => {
					let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
						format!("{}", id.ident)
					} else { mappable = false; break; };
					match map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &HashMap::new()) {
						Some(conv) => args.push((arg_name, conv)),
						None => { mappable = false; break; },
					}
				},
			}
		}
		let recv_ref = match recv_ref {
			Some(recv_ref) if mappable => recv_ref,
			_ => continue,
		};
		let ret = match map_ret_ty(&m.sig.output, resolver, crate_types, uniffi) {
			Some(ret) => ret,
			None => continue,
		};
		let fn_name = format!("{}_{}", name_snake, m.sig.ident);
		if !claimed_fn_names.insert(fn_name.clone()) {
			eprintln!("Skipping uniffi mapping of {}::{} as another function with the same name exists", native_path, m.sig.ident);
			continue;
		}
		let method_fallible = fallible || args.iter().any(|(_, conv)| conv.fallible()) || ret.is_result();

		writeln!(w, "").unwrap();
		writeln_docs_capped(w, &m.attrs, "", 1500);
		writeln!(w, "#[uniffi::export]").unwrap();
		write!(w, "pub fn {}(this: crate::{}", fn_name, native_path).unwrap();
		for (arg_name, conv) in args.iter() {
			if let ArgConv::SkipSecp = conv { continue; }
			write!(w, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if method_fallible {
			write!(w, " -> Result<{}, crate::LdkError>", ret.uniffi_ok_ty().unwrap_or_else(|| "()".to_owned())).unwrap();
		} else if let Some(ty) = ret.uniffi_ok_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
		writeln!(w, " {{").unwrap();
		writeln!(w, "\tlet this_native = this.into_native(){};", if fallible { "?" } else { "" }).unwrap();
		write!(w, "\tlet mut ret = {}::{}{}({}this_native", native_path, m.sig.ident, generics_str,
			if recv_ref { "&" } else { "" }).unwrap();
		for (arg_name, conv) in args.iter() {
			write!(w, ", {}", conv.conv_expr(arg_name)).unwrap();
		}
		writeln!(w, ");").unwrap();
		match &ret {
			RetKind::ResultOk(inner) => {
				writeln!(w, "\tmatch ret {{").unwrap();
				let ok_expr = if let RetKind::Unit = &**inner { "()".to_owned() } else { inner.ok_conv_expr("res") };
				writeln!(w, "\t\tOk(res) => Ok({}),", ok_expr).unwrap();
				writeln!(w, "\t\tErr(e) => Err(crate::LdkError::Other {{ msg: format!(\"{{:?}}\", e) }}),").unwrap();
				writeln!(w, "\t}}").unwrap();
			},
			RetKind::Unit => {
				if method_fallible {
					writeln!(w, "\tlet _ = ret;").unwrap();
					writeln!(w, "\tOk(())").unwrap();
				} else {
					writeln!(w, "\tret").unwrap();
				}
			},
			_ => {
				if method_fallible {
					writeln!(w, "\tOk({})", ret.ok_conv_expr("ret")).unwrap();
				} else {
					writeln!(w, "\t{}", ret.ok_conv_expr("ret")).unwrap();
				}
			},
		}
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out the (static) custom_types module, which registers uniffi "custom type" mappings
/// for well-known types, passing each over the FFI as its canonical byte encoding (see
/// well_known_custom_type for the mapping of source types to these).
fn write_custom_types_mod(out_dir: &str) {
	let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
		.open(format!("{}/custom_types.rs", out_dir)).expect("Unable to open new src file");
	write!(out, r#"// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! uniffi "custom type" declarations for well-known rust-bitcoin and rust-lightning types,
//! passing each over the FFI as its canonical byte encoding.

use bitcoin::hashes::Hash;

/// A secp256k1 public key, passed across the FFI in its 33-byte compressed encoding.
pub use bitcoin::secp256k1::PublicKey;
uniffi::custom_type!(PublicKey, Vec<u8>, {{
	remote,
	lower: |key| key.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::PublicKey::from_slice(&v[..])?),
}});

/// A secp256k1 secret key, passed across the FFI as 32 bytes.
pub use bitcoin::secp256k1::SecretKey;
uniffi::custom_type!(SecretKey, Vec<u8>, {{
	remote,
	lower: |key| key.secret_bytes().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::SecretKey::from_slice(&v[..])?),
}});

/// A secp256k1 ECDSA signature, passed across the FFI in its 64-byte compact encoding.
pub use bitcoin::secp256k1::ecdsa::Signature as ECDSASignature;
uniffi::custom_type!(ECDSASignature, Vec<u8>, {{
	remote,
	lower: |sig| sig.serialize_compact().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::ecdsa::Signature::from_compact(&v[..])?),
}});

/// A secp256k1 schnorr signature, passed across the FFI as 64 bytes.
pub use bitcoin::secp256k1::schnorr::Signature as SchnorrSignature;
uniffi::custom_type!(SchnorrSignature, Vec<u8>, {{
	remote,
	lower: |sig| sig.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::schnorr::Signature::from_slice(&v[..])?),
}});

/// A bitcoin transaction ID, passed across the FFI as 32 bytes (in "rust-bitcoin order", ie
/// reversed from the usual block-explorer hex ordering).
pub use bitcoin::hash_types::Txid;
uniffi::custom_type!(Txid, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hash_types::Txid::from_byte_array(arr))
	}},
}});

/// A bitcoin block hash, passed across the FFI as 32 bytes (in "rust-bitcoin order", ie
/// reversed from the usual block-explorer hex ordering).
pub use bitcoin::hash_types::BlockHash;
uniffi::custom_type!(BlockHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hash_types::BlockHash::from_byte_array(arr))
	}},
}});

/// A SHA-256 hash, passed across the FFI as 32 bytes.
pub use bitcoin::hashes::sha256::Hash as Sha256Hash;
uniffi::custom_type!(Sha256Hash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::hashes::sha256::Hash::from_byte_array(arr))
	}},
}});

/// The hash of the genesis block of a chain, identifying the chain, passed across the FFI as
/// 32 bytes.
pub use bitcoin::constants::ChainHash;
uniffi::custom_type!(ChainHash, Vec<u8>, {{
	remote,
	lower: |hash| AsRef::<[u8; 32]>::as_ref(&hash).to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::constants::ChainHash::from(arr))
	}},
}});

/// A bitcoin script, passed across the FFI as its raw bytes.
pub use bitcoin::script::ScriptBuf;
uniffi::custom_type!(ScriptBuf, Vec<u8>, {{
	remote,
	lower: |script| script.into_bytes(),
	try_lift: |v| Ok(bitcoin::script::ScriptBuf::from_bytes(v)),
}});

/// A bitcoin transaction, passed across the FFI in its consensus encoding.
pub use bitcoin::transaction::Transaction;
uniffi::custom_type!(Transaction, Vec<u8>, {{
	remote,
	lower: |tx| bitcoin::consensus::encode::serialize(&tx),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
}});

/// A bitcoin block header, passed across the FFI in its 80-byte consensus encoding.
pub use bitcoin::block::Header;
uniffi::custom_type!(Header, Vec<u8>, {{
	remote,
	lower: |header| bitcoin::consensus::encode::serialize(&header),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
}});

/// A partially-signed bitcoin transaction, passed across the FFI in its PSBT (BIP 174) binary
/// encoding.
pub use bitcoin::psbt::Psbt;
uniffi::custom_type!(Psbt, Vec<u8>, {{
	remote,
	lower: |psbt| psbt.serialize(),
	try_lift: |v| Ok(bitcoin::psbt::Psbt::deserialize(&v[..])?),
}});

/// An input of a bitcoin transaction, passed across the FFI in its consensus encoding.
pub use bitcoin::transaction::TxIn;
uniffi::custom_type!(TxIn, Vec<u8>, {{
	remote,
	lower: |txin| bitcoin::consensus::encode::serialize(&txin),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
}});

/// An output of a bitcoin transaction, passed across the FFI in its consensus encoding
/// (an 8-byte little-endian value in satoshis, followed by the compact-size-prefixed
/// scriptPubKey).
pub use bitcoin::transaction::TxOut;
uniffi::custom_type!(TxOut, Vec<u8>, {{
	remote,
	lower: |txout| bitcoin::consensus::encode::serialize(&txout),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
}});

/// A reference to an output of a bitcoin transaction, passed across the FFI in its consensus
/// encoding (the 32-byte txid followed by the 4-byte little-endian output index). Note that
/// this is bitcoin's outpoint type - lightning channel funding outpoints use the OutPoint
/// object instead.
pub use bitcoin::transaction::OutPoint as BitcoinOutPoint;
uniffi::custom_type!(BitcoinOutPoint, Vec<u8>, {{
	remote,
	lower: |outp| bitcoin::consensus::encode::serialize(&outp),
	try_lift: |v| Ok(bitcoin::consensus::encode::deserialize(&v[..])?),
}});

/// The bitcoin network to operate on, passed across the FFI as a string (one of "bitcoin",
/// "testnet", "testnet4", "signet", or "regtest").
pub use bitcoin::network::Network;
uniffi::custom_type!(Network, String, {{
	remote,
	lower: |network| network.to_string(),
	try_lift: |v| {{
		use core::str::FromStr;
		Ok(bitcoin::network::Network::from_str(&v)?)
	}},
}});

/// A bitcoin amount, passed across the FFI as a count of satoshis. (Named SatAmount as
/// Amount refers to the BOLT12 offer amount.)
pub use bitcoin::amount::Amount as SatAmount;
uniffi::custom_type!(SatAmount, u64, {{
	remote,
	lower: |amount| amount.to_sat(),
	try_lift: |v| Ok(bitcoin::amount::Amount::from_sat(v)),
}});

/// A bitcoin transaction weight, passed across the FFI as a count of weight units.
pub use bitcoin::Weight;
uniffi::custom_type!(Weight, u64, {{
	remote,
	lower: |weight| weight.to_wu(),
	try_lift: |v| Ok(bitcoin::Weight::from_wu(v)),
}});

/// A bitcoin fee rate, passed across the FFI as satoshis per 1000 weight units.
pub use bitcoin::FeeRate;
uniffi::custom_type!(FeeRate, u64, {{
	remote,
	lower: |rate| rate.to_sat_per_kwu(),
	try_lift: |v| Ok(bitcoin::FeeRate::from_sat_per_kwu(v)),
}});

/// A bitcoin nLockTime, passed across the FFI in its consensus (u32) form.
pub use bitcoin::locktime::absolute::LockTime;
uniffi::custom_type!(LockTime, u32, {{
	remote,
	lower: |locktime| locktime.to_consensus_u32(),
	try_lift: |v| Ok(bitcoin::locktime::absolute::LockTime::from_consensus(v)),
}});

/// A filesystem path, passed across the FFI as a (UTF-8) string.
pub use std::path::PathBuf;
uniffi::custom_type!(PathBuf, String, {{
	remote,
	lower: |path| path.to_string_lossy().into_owned(),
	try_lift: |v| Ok(std::path::PathBuf::from(v)),
}});

// u128s are passed across the FFI as 16 little-endian bytes.
uniffi::custom_type!(u128, Vec<u8>, {{
	remote,
	lower: |v| v.to_le_bytes().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 16] = v[..].try_into()?;
		Ok(u128::from_le_bytes(arr))
	}},
}});

/// A secp256k1 scalar, passed across the FFI as 32 big-endian bytes.
pub use bitcoin::secp256k1::Scalar;
uniffi::custom_type!(Scalar, Vec<u8>, {{
	remote,
	lower: |scalar| scalar.to_be_bytes().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::Scalar::from_be_bytes(arr)?)
	}},
}});

/// The result of an ECDH key agreement, passed across the FFI as 32 bytes.
pub use bitcoin::secp256k1::ecdh::SharedSecret;
uniffi::custom_type!(SharedSecret, Vec<u8>, {{
	remote,
	lower: |secret| secret.secret_bytes().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::ecdh::SharedSecret::from_bytes(arr))
	}},
}});

/// A recoverable ECDSA signature, passed across the FFI as the 64-byte compact signature
/// followed by the recovery id byte (0-3).
pub use bitcoin::secp256k1::ecdsa::RecoverableSignature;
uniffi::custom_type!(RecoverableSignature, Vec<u8>, {{
	remote,
	lower: |sig| {{
		let (recid, compact) = sig.serialize_compact();
		let mut res = compact.to_vec();
		res.push(recid.to_i32() as u8);
		res
	}},
	try_lift: |v| {{
		if v.len() != 65 {{
			return Err(uniffi::deps::anyhow::anyhow!("RecoverableSignatures must be 65 bytes"));
		}}
		let recid = bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(v[64] as i32)?;
		Ok(bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(&v[..64], recid)?)
	}},
}});

/// The hash of a lightning payment, passed across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentHash;
uniffi::custom_type!(PaymentHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentHash(arr))
	}},
}});

/// The preimage to the hash of a lightning payment, ie the value which unlocks funds locked in
/// an HTLC, passed across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentPreimage;
uniffi::custom_type!(PaymentPreimage, Vec<u8>, {{
	remote,
	lower: |preimage| preimage.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentPreimage(arr))
	}},
}});

/// The secret included in a lightning payment's onion to authenticate the recipient, passed
/// across the FFI as 32 bytes.
pub use lightning_types::payment::PaymentSecret;
uniffi::custom_type!(PaymentSecret, Vec<u8>, {{
	remote,
	lower: |secret| secret.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning_types::payment::PaymentSecret(arr))
	}},
}});

/// A user-provided identifier of a lightning payment, passed across the FFI as 32 bytes.
pub use lightning::ln::channelmanager::PaymentId;
uniffi::custom_type!(PaymentId, Vec<u8>, {{
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::ln::channelmanager::PaymentId(arr))
	}},
}});

/// An identifier for an intercepted HTLC, passed across the FFI as 32 bytes.
pub use lightning::ln::channelmanager::InterceptId;
uniffi::custom_type!(InterceptId, Vec<u8>, {{
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::ln::channelmanager::InterceptId(arr))
	}},
}});

/// An identifier for a claim of funds on-chain, passed across the FFI as 32 bytes.
pub use lightning::chain::ClaimId;
uniffi::custom_type!(ClaimId, Vec<u8>, {{
	remote,
	lower: |id| id.0.to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(lightning::chain::ClaimId(arr))
	}},
}});
"#).unwrap();
	out.flush().unwrap();
}

/// Writes out the uniffi crate's source, mirroring the module structure of the original
/// crate(s).
pub fn write_uniffi_crate(libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, out_dir: &str) {
	fn create_dir_recursive(path: &std::path::Path) {
		match std::fs::create_dir(path) {
			Ok(_) => {},
			Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
			Err(_) => {
				create_dir_recursive(path.parent().unwrap());
				std::fs::create_dir(path).expect("Failed to create output dir");
			},
		}
	}

	// Free-standing functions live in a single flat namespace in uniffi, so track the names
	// used across all modules (seeding the names used in the script-generated version module).
	let mut claimed_fn_names_set = HashSet::new();
	claimed_fn_names_set.insert("ldk_version".to_owned());
	claimed_fn_names_set.insert("ldk_uniffi_bindings_version".to_owned());
	let claimed_fn_names = &mut claimed_fn_names_set;

	for (module, astmod) in libast.modules.iter() {
		let ASTModule { ref attrs, ref items, ref submods } = astmod;

		let new_file_path = if submods.is_empty() {
			format!("{}/{}.rs", out_dir, module.replace("::", "/"))
		} else if module != "" {
			format!("{}/{}/mod.rs", out_dir, module.replace("::", "/"))
		} else {
			format!("{}/lib.rs", out_dir)
		};
		create_dir_recursive((&new_file_path.as_ref() as &std::path::Path).parent().unwrap());

		let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
			.open(new_file_path).expect("Unable to open new src file");

		writeln!(out, "// This file is Copyright its original authors, visible in version control").unwrap();
		writeln!(out, "// history and in the source files from which this was generated.").unwrap();
		writeln!(out, "//").unwrap();
		writeln!(out, "// This file is licensed under the license available in the LICENSE or LICENSE.md").unwrap();
		writeln!(out, "// file in the root of this repository or, if no such file exists, the same").unwrap();
		writeln!(out, "// license as that which applies to the original source files from which this").unwrap();
		writeln!(out, "// source was automatically generated.").unwrap();
		writeln!(out, "").unwrap();

		writeln_mod_docs(&mut out, &attrs);

		if module == "" {
			writeln!(out, "//! Multi-language bindings to the LDK, exported via uniffi.").unwrap();
			writeln!(out, "#![allow(unknown_lints)]").unwrap();
			writeln!(out, "#![allow(non_camel_case_types)]").unwrap();
			writeln!(out, "#![allow(non_snake_case)]").unwrap();
			writeln!(out, "#![allow(unused_imports)]").unwrap();
			writeln!(out, "#![allow(unused_variables)]").unwrap();
			writeln!(out, "#![allow(unused_mut)]").unwrap();
			writeln!(out, "#![allow(unused_parens)]").unwrap();
			writeln!(out, "#![allow(unused_unsafe)]").unwrap();
			writeln!(out, "#![allow(unused_braces)]").unwrap();
			writeln!(out, "#![allow(dead_code)]").unwrap();
			writeln!(out, "").unwrap();
			writeln!(out, "uniffi::setup_scaffolding!(\"ldk\");").unwrap();
			writeln!(out, "").unwrap();
			writeln!(out, "/// A general error which occurred when interacting with the LDK API.").unwrap();
			writeln!(out, "#[derive(Clone, Debug, uniffi::Error)]").unwrap();
			writeln!(out, "pub enum LdkError {{").unwrap();
			writeln!(out, "\t/// A failure to deserialize an object from its byte-encoded form.").unwrap();
			writeln!(out, "\tDecode {{").unwrap();
			writeln!(out, "\t\t/// A human-readable description of the error.").unwrap();
			writeln!(out, "\t\tmsg: String,").unwrap();
			writeln!(out, "\t}},").unwrap();
			writeln!(out, "\t/// Some other error interacting with the LDK API. The Debug form of the underlying").unwrap();
			writeln!(out, "\t/// error is provided for programmatic handling, though matching on it is not").unwrap();
			writeln!(out, "\t/// generally recommended as its stability is not guaranteed.").unwrap();
			writeln!(out, "\tOther {{").unwrap();
			writeln!(out, "\t\t/// The Debug-formatted underlying error.").unwrap();
			writeln!(out, "\t\tmsg: String,").unwrap();
			writeln!(out, "\t}},").unwrap();
			writeln!(out, "}}").unwrap();
			writeln!(out, "impl core::fmt::Display for LdkError {{").unwrap();
			writeln!(out, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
			writeln!(out, "\t\tmatch self {{").unwrap();
			writeln!(out, "\t\t\tLdkError::Decode {{ msg }} => write!(f, \"failed to decode object: {{}}\", msg),").unwrap();
			writeln!(out, "\t\t\tLdkError::Other {{ msg }} => write!(f, \"{{}}\", msg),").unwrap();
			writeln!(out, "\t\t}}").unwrap();
			writeln!(out, "\t}}").unwrap();
			writeln!(out, "}}").unwrap();
			writeln!(out, "impl std::error::Error for LdkError {{}}").unwrap();
			writeln!(out, "").unwrap();
			writeln!(out, "pub mod version;").unwrap();
			writeln!(out, "pub mod custom_types;").unwrap();
			writeln!(out, "pub mod tuples;").unwrap();

			write_custom_types_mod(out_dir);
		}

		for m in submods {
			writeln!(out, "pub mod {};", m).unwrap();
		}

		if module != "" {
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, libast, module, items);

			// First collect the inherent methods of all mapped types in this module, so they can
			// be written into the type's export block when we get to it. For impl blocks on
			// generic types, the impl's generic parameters must resolve to the same
			// substitutions as the type itself did.
			let mut impl_methods: HashMap<String, Vec<(&syn::ImplItemMethod, HashMap<String, ParamSubst>)>> = HashMap::new();
			let mut readable_args_impls: HashMap<String, (&syn::Type, HashMap<String, ParamSubst>)> = HashMap::new();
			let mut manual_default_impls: HashSet<String> = HashSet::new();
			// Traits imported into this module file for object trait impls (deduplicated)
			let mut trait_use_imports: HashSet<String> = HashSet::new();
			for item in items.iter() {
				if let syn::Item::Impl(i) = item {
					if let syn::Type::Path(p) = &*i.self_ty {
						let resolved = match resolver.maybe_resolve_path(&p.path, None) {
							Some(resolved) if uniffi.objects.contains_key(&resolved) ||
							uniffi.mirror_enums.contains_key(&resolved) => resolved,
							_ => continue,
						};
						if let Some((_, trait_path, _)) = &i.trait_ {
							// Manually-written `impl Default`/`FromStr`/`Display` blocks use
							// (unresolvable) prelude/std paths, so match them by name here, for
							// default()/from_str() constructors and to_str() methods
							let trait_name = format!("{}", trait_path.segments.last().unwrap().ident);
							if trait_path.segments.len() == 1 && trait_name == "Default" {
								manual_default_impls.insert(resolved);
								continue;
							}
							if trait_name == "FromStr" || trait_name == "Display" {
								// Collected globally in walk_ast_uniffi (impls may be
								// cross-module)
								continue;
							}
							// Note the trait impls we can map read constructors from
							if resolver.maybe_resolve_path(trait_path, None).as_deref() != Some("lightning::util::ser::ReadableArgs") {
								continue;
							}
							let args_ty = if let syn::PathArguments::AngleBracketed(args) = &trait_path.segments.last().unwrap().arguments {
								match args.args.iter().find_map(|arg|
									if let syn::GenericArgument::Type(t) = arg { Some(t) } else { None }) {
									Some(ty) => ty,
									None => continue,
								}
							} else { continue };
							let param_substs = if i.generics.params.is_empty() {
								HashMap::new()
							} else {
								match resolve_generic_params(&i.generics, &resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new()) {
									Some(substs) => substs.into_iter().collect(),
									None => continue,
								}
							};
							readable_args_impls.insert(resolved, (args_ty, param_substs));
							continue;
						}
						if resolved != format!("{}::{}", module, p.path.segments.last().unwrap().ident) {
							eprintln!("Skipping uniffi mapping of methods on {} implemented outside its module", resolved);
							continue;
						}
						let param_substs = if i.generics.params.is_empty() {
							HashMap::new()
						} else {
							match resolve_generic_params(&i.generics, &resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new()) {
								Some(substs) => substs.into_iter().collect(),
								None => {
									eprintln!("Skipping uniffi mapping of methods in a generic impl block for {}", resolved);
									continue;
								},
							}
						};
						for impl_item in i.items.iter() {
							if let syn::ImplItem::Method(m) = impl_item {
								impl_methods.entry(resolved.clone()).or_insert_with(Vec::new).push((m, param_substs.clone()));
							}
						}
					}
				}
			}

			for item in items.iter() {
				match item {
					syn::Item::Struct(s) => {
						let path = format!("{}::{}", module, s.ident);
						if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							if uniffi.consumable.contains(&path) {
								writeln_uniffi_consumable(&mut out, &s, shared_instantiation.as_deref().unwrap(), module, &resolver, crate_types, uniffi);
							} else {
								let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
								writeln_uniffi_object(&mut out, &s.ident, &s.attrs, Some(&s.fields), None, methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), uniffi.fromstr_impls.contains(&path), uniffi.display_impls.contains(&path), shared_instantiation.as_deref(), module, &mut trait_use_imports, libast, &resolver, crate_types, uniffi);
							}
						}
					},
					syn::Item::Enum(e) => {
						let path = format!("{}::{}", module, e.ident);
						if uniffi.unit_enums.contains_key(&path) {
							writeln_uniffi_unit_enum(&mut out, &e, module);
						} else if uniffi.mirror_enums.contains_key(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_mirror_enum(&mut out, &e, module, methods, claimed_fn_names, &resolver, crate_types, uniffi);
						} else if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_object(&mut out, &e.ident, &e.attrs, None, Some(&e.variants), methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), uniffi.fromstr_impls.contains(&path), uniffi.display_impls.contains(&path), shared_instantiation.as_deref(), module, &mut trait_use_imports, libast, &resolver, crate_types, uniffi);
						}
					},
					syn::Item::Type(t) => {
						let path = format!("{}::{}", module, t.ident);
						if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_object(&mut out, &t.ident, &t.attrs, None, None, methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), uniffi.fromstr_impls.contains(&path), uniffi.display_impls.contains(&path), shared_instantiation.as_deref(), module, &mut trait_use_imports, libast, &resolver, crate_types, uniffi);
						}
					},
					syn::Item::Trait(t) => {
						let path = format!("{}::{}", module, t.ident);
						if uniffi.traits.contains_key(&path) {
							writeln_uniffi_trait(&mut out, &t, module, libast, crate_types, uniffi);
						}
					},
					syn::Item::Fn(f) => {
						write_free_fn(&mut out, &f, module, &resolver, crate_types, uniffi, claimed_fn_names);
					},
					_ => {},
				}
			}
		}

		out.flush().unwrap();
	}

	write_tuples_mod(uniffi, out_dir);
}

/// Writes the generated tuples module, containing a uniffi Record for each native tuple type
/// encountered while mapping (see UniffiTypes::tuples). Must run after all other modules have
/// been written, as the registry fills lazily.
fn write_tuples_mod(uniffi: &UniffiTypes, out_dir: &str) {
	let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
		.open(format!("{}/tuples.rs", out_dir)).expect("Unable to open new src file");
	writeln!(out, "// This file is Copyright its original authors, visible in version control").unwrap();
	writeln!(out, "// history and in the source files from which this was generated.").unwrap();
	writeln!(out, "//").unwrap();
	writeln!(out, "// This file is licensed under the license available in the LICENSE or LICENSE.md").unwrap();
	writeln!(out, "// file in the root of this repository or, if no such file exists, the same").unwrap();
	writeln!(out, "// license as that which applies to the original source files from which this").unwrap();
	writeln!(out, "// source was automatically generated.").unwrap();
	writeln!(out, "").unwrap();
	writeln!(out, "//! Records mapping the native tuple types which appear in mapped signatures,").unwrap();
	writeln!(out, "//! named after their element types with the elements as fields a, b, c...").unwrap();
	let ordinal = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh"];
	for (name, elem_tys) in uniffi.tuples.borrow().iter() {
		writeln!(out, "").unwrap();
		writeln!(out, "/// A mapping of a native {}-element tuple type (see the field types)", elem_tys.len()).unwrap();
		writeln!(out, "#[derive(Clone, uniffi::Record)]").unwrap();
		writeln!(out, "pub struct {} {{", name).unwrap();
		for (idx, ty) in elem_tys.iter().enumerate() {
			writeln!(out, "	/// The tuple's {} element", ordinal.get(idx).unwrap_or(&"next")).unwrap();
			writeln!(out, "	pub {}: {},", tuple_field_name(idx), ty).unwrap();
		}
		writeln!(out, "}}").unwrap();
	}
	out.flush().unwrap();
}
