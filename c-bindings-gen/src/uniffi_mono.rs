// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Rewrites the crate's AST, before anything is decided about it, such that each concrete
//! instantiation of a generic struct with lifetime parameters reads as a struct of its own.
//!
//! uniffi has no generics, and an object which borrows (a view, see `uniffi_gen.rs`) holds a
//! native value of one type. A struct like `OfferBuilder<'a, M: MetadataStrategy, T: Signing>`,
//! which exported functions return (and whose own associated functions construct) at several
//! concrete instantiations, is thus mapped as one type per instantiation - the same way a
//! crate would have to write it out by hand: a struct without type parameters for each
//! instantiation, with the methods of every impl block which applies to that instantiation.
//! That is exactly what this pass turns the AST into, so that everything downstream of it
//! sees (and maps) ordinary non-generic structs:
//!
//!  * the generic struct's item is replaced by one struct per instantiation in use, its type
//!    parameters substituted in its fields;
//!  * each of its impl blocks is replaced by one block per instantiation it applies to
//!    (`impl<'a, T: Signing> OfferBuilder<'a, DerivedMetadata, T>` applies to
//!    `OfferBuilder<'_, DerivedMetadata, secp256k1::All>`, `impl<'a, M, T> OfferBuilder<'a, M,
//!    T>` to every instantiation), the block's parameters substituted in its signatures;
//!  * every mention of an instantiation in a signature or field names its struct instead.
//!
//! The structs are named after the generic one - by its name alone if a single instantiation
//! is in use, and otherwise with the names of the type arguments appended (those of arguments
//! for secp256k1 context parameters only where the other arguments do not tell the
//! instantiations apart). What the native type behind each name is, is recorded in
//! [`FullLibraryAST::monomorphs`], for the generated code to spell.
//!
//! A struct is only treated this way if every mention of it in an exported signature is
//! concrete: one which is (also) handed out at the type parameters of the object handing it
//! out is left alone, and mapped at the one instantiation its producers agree on.
//!
//! Before that, a function's own secp256k1 context parameter is fixed to the type of the
//! process-global context where the function's return type names it (`Offer::request_invoice<T:
//! Signing>(.., &Secp256k1<T>) -> InvoiceRequestBuilder<'a, 'b, T>`): the global context is what
//! the generated code passes for context arguments, so that is the instantiation it gets back.
//! For the same reason, a function of an impl block written for every context type, which takes a
//! context of that type, is left out of an instantiation whose context is of another type than
//! the global one (`RefundBuilder<'a, SignOnly>` has no `deriving_signing_pubkey`, which is the
//! constructor of `RefundBuilder<'a, All>`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::types::*;
use crate::uniffi_gen::{is_secp_ctx_bound, GLOBAL_SECP_CTX_TY};

/// Calls `f` on every path type in `ty` (innermost first), which may replace it
fn visit_types_mut(ty: &mut syn::Type, f: &mut dyn FnMut(&mut syn::Type)) {
	match ty {
		syn::Type::Path(p) => {
			for seg in p.path.segments.iter_mut() {
				if let syn::PathArguments::AngleBracketed(args) = &mut seg.arguments {
					for arg in args.args.iter_mut() {
						match arg {
							syn::GenericArgument::Type(t) => visit_types_mut(t, f),
							syn::GenericArgument::Binding(b) => visit_types_mut(&mut b.ty, f),
							_ => {},
						}
					}
				}
			}
		},
		syn::Type::Reference(r) => visit_types_mut(&mut r.elem, f),
		syn::Type::Tuple(t) => for elem in t.elems.iter_mut() { visit_types_mut(elem, f); },
		syn::Type::Slice(s) => visit_types_mut(&mut s.elem, f),
		syn::Type::Array(a) => visit_types_mut(&mut a.elem, f),
		syn::Type::Paren(p) => visit_types_mut(&mut p.elem, f),
		syn::Type::Group(g) => visit_types_mut(&mut g.elem, f),
		syn::Type::Ptr(p) => visit_types_mut(&mut p.elem, f),
		_ => {},
	}
	if let syn::Type::Path(_) = ty { f(ty); }
}

/// Calls `f` on every path type in the signature's arguments and return type
fn visit_sig_types_mut(sig: &mut syn::Signature, f: &mut dyn FnMut(&mut syn::Type)) {
	for inp in sig.inputs.iter_mut() {
		if let syn::FnArg::Typed(arg) = inp { visit_types_mut(&mut arg.ty, f); }
	}
	if let syn::ReturnType::Type(_, ty) = &mut sig.output { visit_types_mut(ty, f); }
}

/// Calls `f` on every path type in the signatures and fields of the given item (the methods of
/// impl blocks and traits included)
fn visit_item_types_mut(item: &mut syn::Item, f: &mut dyn FnMut(&mut syn::Type)) {
	match item {
		syn::Item::Fn(func) => visit_sig_types_mut(&mut func.sig, f),
		syn::Item::Impl(i) => {
			for impl_item in i.items.iter_mut() {
				if let syn::ImplItem::Method(m) = impl_item { visit_sig_types_mut(&mut m.sig, f); }
			}
		},
		syn::Item::Trait(t) => {
			for trait_item in t.items.iter_mut() {
				if let syn::TraitItem::Method(m) = trait_item { visit_sig_types_mut(&mut m.sig, f); }
			}
		},
		syn::Item::Struct(s) => for field in s.fields.iter_mut() { visit_types_mut(&mut field.ty, f); },
		syn::Item::Enum(e) => {
			for variant in e.variants.iter_mut() {
				for field in variant.fields.iter_mut() { visit_types_mut(&mut field.ty, f); }
			}
		},
		_ => {},
	}
}

/// The names of the type parameters among the given generics
fn type_param_names(generics: &syn::Generics) -> HashSet<String> {
	generics.params.iter().filter_map(|param|
		if let syn::GenericParam::Type(tp) = param { Some(format!("{}", tp.ident)) } else { None }).collect()
}

/// The names of the type parameters among the given generics which are bounded (inline or in
/// the where clause) by secp256k1 context traits alone
fn secp_ctx_params(generics: &syn::Generics, resolver: &ImportResolver) -> HashSet<String> {
	let mut res = HashSet::new();
	for param in generics.params.iter() {
		let tp = if let syn::GenericParam::Type(tp) = param { tp } else { continue; };
		let mut bounds: Vec<&syn::TypeParamBound> = tp.bounds.iter().collect();
		if let Some(wc) = &generics.where_clause {
			for pred in wc.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if matches!(&t.bounded_ty, syn::Type::Path(p) if p.qself.is_none() && p.path.is_ident(&tp.ident)) {
						bounds.extend(t.bounds.iter());
					}
				}
			}
		}
		if !bounds.is_empty() && bounds.iter().all(|bound| match bound {
			syn::TypeParamBound::Trait(tr) => resolver.maybe_resolve_path(&tr.path).map(|resolved| is_secp_ctx_bound(&resolved)).unwrap_or(false),
			_ => false,
		}) {
			res.insert(format!("{}", tp.ident));
		}
	}
	res
}

/// Removes the named type parameters (and the where predicates bounding them) from the generics
fn remove_type_params(generics: &mut syn::Generics, names: &HashSet<String>) {
	let params = std::mem::take(&mut generics.params);
	generics.params = params.into_iter().filter(|param|
		if let syn::GenericParam::Type(tp) = param { !names.contains(&format!("{}", tp.ident)) } else { true }).collect();
	if generics.params.is_empty() {
		generics.lt_token = None;
		generics.gt_token = None;
	}
	if let Some(wc) = &mut generics.where_clause {
		let predicates = std::mem::take(&mut wc.predicates);
		wc.predicates = predicates.into_iter().filter(|pred| match pred {
			syn::WherePredicate::Type(t) => !matches!(&t.bounded_ty, syn::Type::Path(p) if p.qself.is_none() &&
				p.path.get_ident().map(|ident| names.contains(&format!("{}", ident))).unwrap_or(false)),
			_ => true,
		}).collect();
	}
	if generics.where_clause.as_ref().map(|wc| wc.predicates.is_empty()).unwrap_or(false) {
		generics.where_clause = None;
	}
}

/// Replaces each mention of one of the given type parameters by the type bound to it
fn substitute(ty: &mut syn::Type, bound: &HashMap<String, syn::Type>) {
	let replacement = if let syn::Type::Path(p) = ty {
		if p.qself.is_some() { return; }
		p.path.get_ident().and_then(|ident| bound.get(&format!("{}", ident))).cloned()
	} else { None };
	if let Some(replacement) = replacement { *ty = replacement; }
}

/// A type naming the item at the given resolved path, as it can be written in any module of
/// the given crate
fn type_at(resolved: &str, in_crate: &str) -> syn::Type {
	let (first, rest) = match resolved.find("::") {
		Some(pos) => (&resolved[..pos], &resolved[pos..]),
		None => (resolved, ""),
	};
	let spelled = if first == in_crate { format!("crate{}", rest) } else { resolved.to_owned() };
	syn::parse_str(&spelled).expect("resolved paths are valid types")
}

/// Fixes a function's own secp256k1 context parameters which its return type names to the type
/// of the process-global context (see the module documentation)
fn fix_returned_ctx_params(sig: &mut syn::Signature, resolver: &ImportResolver) {
	let mut returned = HashSet::new();
	let ctx_params = secp_ctx_params(&sig.generics, resolver);
	if ctx_params.is_empty() { return; }
	if let syn::ReturnType::Type(_, ty) = &sig.output {
		let mut ret_ty = (**ty).clone();
		visit_types_mut(&mut ret_ty, &mut |t| if let syn::Type::Path(p) = t {
			if let Some(ident) = p.path.get_ident().filter(|_| p.qself.is_none()) {
				if ctx_params.contains(&format!("{}", ident)) { returned.insert(format!("{}", ident)); }
			}
		});
	}
	if returned.is_empty() { return; }
	let global: syn::Type = syn::parse_str(GLOBAL_SECP_CTX_TY).unwrap();
	let bound: HashMap<String, syn::Type> = returned.iter().map(|name| (name.clone(), global.clone())).collect();
	visit_sig_types_mut(sig, &mut |t| substitute(t, &bound));
	remove_type_params(&mut sig.generics, &returned);
}

/// A generic struct with lifetime parameters, and what was found out about its use
struct Candidate {
	module: String,
	ident: syn::Ident,
	/// Its type parameters, in order, and whether each is bounded by secp256k1 context traits only
	type_params: Vec<(String, bool)>,
	/// The (resolved) type arguments of each concrete instantiation in use
	instantiations: BTreeSet<Vec<String>>,
	/// Whether some exported signature mentions it other than at a concrete instantiation
	generic_use: bool,
}

/// The type arguments of the path's last segment
fn type_args(path: &syn::Path) -> Vec<&syn::Type> {
	match &path.segments.last().unwrap().arguments {
		syn::PathArguments::AngleBracketed(args) => args.args.iter().filter_map(|arg|
			if let syn::GenericArgument::Type(ty) = arg { Some(ty) } else { None }).collect(),
		_ => Vec::new(),
	}
}

/// The resolved path of a type argument which is a concrete type (one naming none of the type
/// parameters in scope)
fn concrete_arg(arg: &syn::Type, scope: &HashSet<String>, resolver: &ImportResolver) -> Option<String> {
	let p = if let syn::Type::Path(p) = arg { p } else { return None; };
	if p.qself.is_some() { return None; }
	if p.path.get_ident().map(|ident| scope.contains(&format!("{}", ident))).unwrap_or(false) { return None; }
	if !matches!(p.path.segments.last().unwrap().arguments, syn::PathArguments::None) { return None; }
	resolver.maybe_resolve_path(&p.path)
}

/// Whether the function is an associated one (it takes no `self`) returning `Self`, plain or
/// in a `Result`
fn constructs_self(sig: &syn::Signature) -> bool {
	if sig.inputs.iter().any(|inp| matches!(inp, syn::FnArg::Receiver(_))) { return false; }
	let is_self = |ty: &syn::Type| matches!(ty, syn::Type::Path(p) if p.qself.is_none() && p.path.is_ident("Self"));
	match &sig.output {
		syn::ReturnType::Type(_, ty) => is_self(ty) || match &**ty {
			syn::Type::Path(p) if p.path.segments.last().unwrap().ident == "Result" =>
				type_args(&p.path).first().map(|ok| is_self(ok)).unwrap_or(false),
			_ => false,
		},
		syn::ReturnType::Default => false,
	}
}

/// Matches the type arguments an impl block names its (candidate) self type with against an
/// instantiation's: returns what the block's own parameters are bound to if it applies
fn unify(impl_args: &[&syn::Type], inst: &[String], impl_params: &HashSet<String>, resolver: &ImportResolver) -> Option<HashMap<String, String>> {
	if impl_args.len() != inst.len() { return None; }
	let mut bound: HashMap<String, String> = HashMap::new();
	for (arg, inst_arg) in impl_args.iter().zip(inst.iter()) {
		let param = if let syn::Type::Path(p) = arg {
			p.path.get_ident().map(|ident| format!("{}", ident)).filter(|name| p.qself.is_none() && impl_params.contains(name))
		} else { None };
		match param {
			Some(name) => {
				if bound.get(&name).map(|prev| prev != inst_arg).unwrap_or(false) { return None; }
				bound.insert(name, inst_arg.clone());
			},
			None => if concrete_arg(arg, impl_params, resolver).as_ref() != Some(inst_arg) { return None; },
		}
	}
	Some(bound)
}

/// Whether the type at the given resolved path can be assumed to be `Clone`: a local type must
/// have a `Clone` impl among its module's items, anything else (which the compiler checks when
/// the generated code clones it) is taken to be
fn resolved_is_clone(resolved: &str, lib: &FullLibraryAST) -> bool {
	let (module, ident) = match resolved.rfind("::") {
		Some(pos) => (&resolved[..pos], &resolved[pos + 2..]),
		None => return true,
	};
	let astmod = if let Some(astmod) = lib.modules.get(module) { astmod } else { return true; };
	astmod.items.iter().any(|item| if let syn::Item::Impl(i) = item {
		i.trait_.as_ref().map(|(_, trait_p, _)| trait_p.segments.last().unwrap().ident == "Clone").unwrap_or(false) &&
			matches!(&*i.self_ty, syn::Type::Path(p) if p.qself.is_none() && p.path.segments.last().unwrap().ident == ident)
	} else { false })
}

/// See the module documentation
pub fn monomorphize(lib: &mut FullLibraryAST) {
	// First, fix the secp256k1 context parameters which functions return
	let mut fixed: Vec<(String, Vec<syn::Item>)> = Vec::new();
	for (module, astmod) in lib.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, lib, module, &astmod.items);
		let mut items = astmod.items.clone();
		for item in items.iter_mut() {
			match item {
				syn::Item::Fn(f) => fix_returned_ctx_params(&mut f.sig, &resolver),
				syn::Item::Impl(i) if i.trait_.is_none() => {
					for impl_item in i.items.iter_mut() {
						if let syn::ImplItem::Method(m) = impl_item { fix_returned_ctx_params(&mut m.sig, &resolver); }
					}
				},
				_ => {},
			}
		}
		fixed.push((module.clone(), items));
	}
	for (module, items) in fixed { lib.modules.get_mut(&module).unwrap().items = items; }

	// The generic structs with lifetime parameters...
	let mut candidates: BTreeMap<String, Candidate> = BTreeMap::new();
	for (module, astmod) in lib.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, lib, module, &astmod.items);
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			if !matches!(s.vis, syn::Visibility::Public(_)) || export_status(&s.attrs) != ExportStatus::Export { continue; }
			if !s.generics.params.iter().any(|param| matches!(param, syn::GenericParam::Lifetime(_))) { continue; }
			if s.generics.params.iter().any(|param| matches!(param, syn::GenericParam::Const(_))) { continue; }
			let ctx_params = secp_ctx_params(&s.generics, &resolver);
			let type_params: Vec<(String, bool)> = s.generics.params.iter().filter_map(|param|
				if let syn::GenericParam::Type(tp) = param {
					let name = format!("{}", tp.ident);
					let is_ctx = ctx_params.contains(&name);
					Some((name, is_ctx))
				} else { None }).collect();
			if type_params.is_empty() { continue; }
			candidates.insert(format!("{}::{}", module, s.ident), Candidate {
				module: module.clone(), ident: s.ident.clone(), type_params,
				instantiations: BTreeSet::new(), generic_use: false,
			});
		}
	}
	if candidates.is_empty() { return; }

	// ...and how they are used: mentioned in exported signatures and fields, and constructed by
	// the associated functions of impl blocks written for one instantiation.
	let mut uses: Vec<(String, Option<Vec<String>>)> = Vec::new();
	for (module, astmod) in lib.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, lib, module, &astmod.items);
		// Notes every mention of a candidate in the type, with its arguments if they are concrete
		let mut note = |ty: &syn::Type, scope: &HashSet<String>, uses: &mut Vec<(String, Option<Vec<String>>)>| {
			let mut ty = ty.clone();
			visit_types_mut(&mut ty, &mut |t| {
				let p = if let syn::Type::Path(p) = t { p } else { return; };
				if p.qself.is_some() { return; }
				let resolved = match resolver.maybe_resolve_path(&p.path) { Some(r) => r, None => return };
				let candidate = if let Some(candidate) = candidates.get(&resolved) { candidate } else { return; };
				let args = type_args(&p.path);
				let concrete: Option<Vec<String>> = args.iter().map(|arg| concrete_arg(arg, scope, &resolver)).collect();
				uses.push((resolved, concrete.filter(|args| args.len() == candidate.type_params.len())));
			});
		};
		let exported = |vis: &syn::Visibility, attrs: &[syn::Attribute]|
			matches!(vis, syn::Visibility::Public(_)) && export_status(attrs) == ExportStatus::Export;
		let note_sig = |sig: &syn::Signature, outer: &HashSet<String>, uses: &mut Vec<(String, Option<Vec<String>>)>, note: &mut dyn FnMut(&syn::Type, &HashSet<String>, &mut Vec<(String, Option<Vec<String>>)>)| {
			let mut scope = outer.clone();
			scope.extend(type_param_names(&sig.generics));
			for inp in sig.inputs.iter() {
				if let syn::FnArg::Typed(arg) = inp { note(&arg.ty, &scope, uses); }
			}
			if let syn::ReturnType::Type(_, ty) = &sig.output { note(ty, &scope, uses); }
		};
		for item in astmod.items.iter() {
			match item {
				syn::Item::Fn(f) if exported(&f.vis, &f.attrs) => note_sig(&f.sig, &HashSet::new(), &mut uses, &mut note),
				syn::Item::Impl(i) => {
					if export_status(&i.attrs) != ExportStatus::Export { continue; }
					let impl_params = type_param_names(&i.generics);
					let self_candidate = match &*i.self_ty {
						syn::Type::Path(p) if p.qself.is_none() => resolver.maybe_resolve_path(&p.path).filter(|resolved| candidates.contains_key(resolved)).map(|resolved| (resolved, p)),
						_ => None,
					};
					// (What a candidate's own impl blocks say of it - `Self`, or the type as the
					// block names it - is no use of an instantiation: each block is carried over to
					// the instantiations it applies to)
					let mut impl_uses = Vec::new();
					for impl_item in i.items.iter() {
						let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
						if i.trait_.is_none() && !exported(&m.vis, &m.attrs) { continue; }
						note_sig(&m.sig, &impl_params, &mut impl_uses, &mut note);
					}
					uses.extend(impl_uses.into_iter().filter(|(used, _)| self_candidate.as_ref().map(|(own, _)| own != used).unwrap_or(true)));
					// An impl block for one instantiation of a candidate - each argument a concrete
					// type, or a secp256k1 context parameter of the block (which stands for the
					// global context's type, see above) - whose functions construct it
					if let Some((resolved, self_p)) = self_candidate.filter(|_| i.trait_.is_none()) {
						let ctx_params = secp_ctx_params(&i.generics, &resolver);
						let args: Option<Vec<String>> = type_args(&self_p.path).iter().map(|arg| match arg {
							syn::Type::Path(p) if p.qself.is_none() && p.path.get_ident().map(|ident| ctx_params.contains(&format!("{}", ident))).unwrap_or(false) =>
								Some(GLOBAL_SECP_CTX_TY.to_owned()),
							arg => concrete_arg(arg, &impl_params, &resolver),
						}).collect();
						let constructs = i.items.iter().any(|impl_item| if let syn::ImplItem::Method(m) = impl_item {
							exported(&m.vis, &m.attrs) && constructs_self(&m.sig)
						} else { false });
						if let Some(args) = args.filter(|args| constructs && args.len() == candidates[&resolved].type_params.len()) {
							uses.push((resolved, Some(args)));
						}
					}
				},
				syn::Item::Trait(t) if exported(&t.vis, &t.attrs) => {
					let trait_params = type_param_names(&t.generics);
					for trait_item in t.items.iter() {
						if let syn::TraitItem::Method(m) = trait_item { note_sig(&m.sig, &trait_params, &mut uses, &mut note); }
					}
				},
				syn::Item::Struct(s) if exported(&s.vis, &s.attrs) => {
					// (A candidate's own fields name its parameters, not instantiations of it)
					let scope = type_param_names(&s.generics);
					for field in s.fields.iter() { note(&field.ty, &scope, &mut uses); }
				},
				syn::Item::Enum(e) if exported(&e.vis, &e.attrs) => {
					let scope = type_param_names(&e.generics);
					for variant in e.variants.iter() {
						for field in variant.fields.iter() { note(&field.ty, &scope, &mut uses); }
					}
				},
				_ => {},
			}
		}
	}
	for (path, args) in uses {
		let candidate = candidates.get_mut(&path).unwrap();
		match args {
			Some(args) => { candidate.instantiations.insert(args); },
			None => candidate.generic_use = true,
		}
	}
	for (path, candidate) in candidates.iter() {
		if candidate.generic_use && !candidate.instantiations.is_empty() {
			eprintln!("Not mapping {} per instantiation: it is also used at the type parameters of what uses it", path);
		}
	}
	candidates.retain(|_, candidate| !candidate.generic_use && !candidate.instantiations.is_empty());
	if candidates.is_empty() { return; }

	// Name each instantiation's struct
	let mut names: HashMap<(String, Vec<String>), String> = HashMap::new();
	for (path, candidate) in candidates.iter() {
		let arg_ident = |arg: &String| arg.rsplit("::").next().unwrap().to_owned();
		let named = |with_ctx: bool| -> Vec<String> {
			candidate.instantiations.iter().map(|inst| {
				let mut name = format!("{}", candidate.ident);
				for (arg, (_, is_ctx)) in inst.iter().zip(candidate.type_params.iter()) {
					if with_ctx || !*is_ctx { name.push_str(&arg_ident(arg)); }
				}
				name
			}).collect()
		};
		let inst_names = if candidate.instantiations.len() == 1 {
			vec![format!("{}", candidate.ident)]
		} else {
			let short = named(false);
			if short.iter().collect::<HashSet<_>>().len() == short.len() { short } else { named(true) }
		};
		for (inst, name) in candidate.instantiations.iter().zip(inst_names.into_iter()) {
			lib.monomorphs.insert(format!("{}::{}", candidate.module, name), (path.clone(), inst.clone()));
			names.insert((path.clone(), inst.clone()), name);
		}
	}

	// Rewrite each module
	let mut rewritten: Vec<(String, Vec<syn::Item>)> = Vec::new();
	for (module, astmod) in lib.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, lib, module, &astmod.items);
		// Names an instantiation's struct where a type mentions the instantiation
		let rename = |t: &mut syn::Type| {
			let p = if let syn::Type::Path(p) = t { p } else { return; };
			if p.qself.is_some() { return; }
			let resolved = match resolver.maybe_resolve_path(&p.path) { Some(r) => r, None => return };
			let candidate = if let Some(candidate) = candidates.get(&resolved) { candidate } else { return; };
			let args: Option<Vec<String>> = type_args(&p.path).iter().map(|arg| concrete_arg(arg, &HashSet::new(), &resolver)).collect();
			let name = match args.and_then(|args| names.get(&(resolved.clone(), args))) { Some(name) => name, None => return };
			let lifetimes: Vec<syn::Lifetime> = match &p.path.segments.last().unwrap().arguments {
				syn::PathArguments::AngleBracketed(args) => args.args.iter().filter_map(|arg|
					if let syn::GenericArgument::Lifetime(lt) = arg { Some(lt.clone()) } else { None }).collect(),
				_ => Vec::new(),
			};
			let mut new_ty = type_at(&format!("{}::{}", candidate.module, name), orig_crate);
			if let syn::Type::Path(new_p) = &mut new_ty {
				if !lifetimes.is_empty() {
					new_p.path.segments.last_mut().unwrap().arguments = syn::PathArguments::AngleBracketed(syn::parse_quote!(<#(#lifetimes),*>));
				}
			}
			*t = new_ty;
		};
		let mut items: Vec<syn::Item> = Vec::new();
		for item in astmod.items.iter() {
			match item {
				syn::Item::Struct(s) if candidates.contains_key(&format!("{}::{}", module, s.ident)) => {
					let path = format!("{}::{}", module, s.ident);
					let candidate = &candidates[&path];
					for inst in candidate.instantiations.iter() {
						let bound: HashMap<String, syn::Type> = candidate.type_params.iter().zip(inst.iter())
							.map(|((param, _), arg)| (param.clone(), type_at(arg, orig_crate))).collect();
						let mut mono = s.clone();
						mono.ident = syn::Ident::new(&names[&(path.clone(), inst.clone())], s.ident.span());
						remove_type_params(&mut mono.generics, &bound.keys().cloned().collect());
						for field in mono.fields.iter_mut() { visit_types_mut(&mut field.ty, &mut |t| substitute(t, &bound)); }
						items.push(syn::Item::Struct(mono));
					}
				},
				syn::Item::Impl(i) => {
					let self_candidate = match &*i.self_ty {
						syn::Type::Path(p) if p.qself.is_none() => resolver.maybe_resolve_path(&p.path).filter(|resolved| candidates.contains_key(resolved)).map(|resolved| (resolved, p)),
						_ => None,
					};
					let (path, self_p) = match self_candidate {
						Some(found) => found,
						None => { items.push(item.clone()); continue; },
					};
					// Of a candidate's trait impls only `Clone` (which decides how its consuming
					// methods are mapped) is carried over
					let is_clone = i.trait_.as_ref().map(|(_, trait_p, _)| trait_p.segments.last().unwrap().ident == "Clone").unwrap_or(false);
					if i.trait_.is_some() && !is_clone { continue; }
					let impl_params = type_param_names(&i.generics);
					let candidate = &candidates[&path];
					for inst in candidate.instantiations.iter() {
						let bound = match unify(&type_args(&self_p.path), inst, &impl_params, &resolver) { Some(bound) => bound, None => continue };
						if is_clone {
							// (A derived `Clone` is bounded by its parameters being `Clone`)
							let needs_clone = |param: &syn::TypeParam| param.bounds.iter().any(|b|
								matches!(b, syn::TypeParamBound::Trait(tr) if tr.path.segments.last().unwrap().ident == "Clone"));
							if i.generics.params.iter().any(|param| if let syn::GenericParam::Type(tp) = param {
								needs_clone(tp) && bound.get(&format!("{}", tp.ident)).map(|arg| !resolved_is_clone(arg, lib)).unwrap_or(false)
							} else { false }) { continue; }
						}
						let bound_tys: HashMap<String, syn::Type> = bound.iter().map(|(param, arg)| (param.clone(), type_at(arg, orig_crate))).collect();
						let mut mono = i.clone();
						// A function which is passed a secp256k1 context of the block's context
						// parameter cannot be called at an instantiation whose context is not the
						// global one's type, which is the only context there is to pass (see the
						// module documentation): it is the function of the instantiation at that
						// type, and left out of this one.
						let foreign_ctx: HashSet<String> = secp_ctx_params(&i.generics, &resolver).into_iter()
							.filter(|param| bound.get(param).map(|arg| arg != GLOBAL_SECP_CTX_TY).unwrap_or(false)).collect();
						if !foreign_ctx.is_empty() {
							mono.items.retain(|impl_item| if let syn::ImplItem::Method(m) = impl_item {
								let mut sig = m.sig.clone();
								let mut takes_ctx = false;
								for inp in sig.inputs.iter_mut() {
									if let syn::FnArg::Typed(arg) = inp {
										visit_types_mut(&mut arg.ty, &mut |t| if let syn::Type::Path(p) = t {
											if p.qself.is_none() && p.path.get_ident().map(|ident| foreign_ctx.contains(&format!("{}", ident))).unwrap_or(false) { takes_ctx = true; }
										});
									}
								}
								if takes_ctx {
									eprintln!("note: `{}::{}` (in `{}`) is not exported: it takes a secp256k1 context of the type `{}` is instantiated at, while only the process-global context is ever passed [by rule: a function taking a secp256k1 context of the type its impl block is generic over exists on the instantiation at the global context's type only]",
										names[&(path.clone(), inst.clone())], m.sig.ident, path.rsplitn(2, "::").nth(1).unwrap_or(""), names[&(path.clone(), inst.clone())]);
								}
								!takes_ctx
							} else { true });
						}
						remove_type_params(&mut mono.generics, &bound.keys().cloned().collect());
						let mut self_ty = (*i.self_ty).clone();
						rename_self(&mut self_ty, &names[&(path.clone(), inst.clone())]);
						mono.self_ty = Box::new(self_ty);
						for impl_item in mono.items.iter_mut() {
							if let syn::ImplItem::Method(m) = impl_item {
								visit_sig_types_mut(&mut m.sig, &mut |t| substitute(t, &bound_tys));
							}
						}
						items.push(syn::Item::Impl(mono));
					}
				},
				_ => items.push(item.clone()),
			}
		}
		for item in items.iter_mut() { visit_item_types_mut(item, &mut |t| rename(t)); }
		rewritten.push((module.clone(), items));
	}
	for (module, items) in rewritten { lib.modules.get_mut(&module).unwrap().items = items; }
}

/// Turns an impl block's self type - a generic struct with its arguments - into the struct of
/// the given name with the lifetime arguments alone
fn rename_self(self_ty: &mut syn::Type, name: &str) {
	if let syn::Type::Path(p) = self_ty {
		let last = p.path.segments.last_mut().unwrap();
		last.ident = syn::Ident::new(name, last.ident.span());
		if let syn::PathArguments::AngleBracketed(args) = &mut last.arguments {
			let lifetimes: Vec<syn::GenericArgument> = args.args.iter().filter(|arg| matches!(arg, syn::GenericArgument::Lifetime(_))).cloned().collect();
			if lifetimes.is_empty() {
				last.arguments = syn::PathArguments::None;
			} else {
				args.args = lifetimes.into_iter().collect();
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sigs(lib: &FullLibraryAST, module: &str, self_ident: &str) -> Vec<String> {
		let mut res = Vec::new();
		for item in lib.modules.get(module).unwrap().items.iter() {
			if let syn::Item::Impl(i) = item {
				if !matches!(&*i.self_ty, syn::Type::Path(p) if p.path.segments.last().unwrap().ident == self_ident) { continue; }
				for impl_item in i.items.iter() {
					if let syn::ImplItem::Method(m) = impl_item {
						let sig = &m.sig;
						res.push(quote::quote!(#sig).to_string().replace(' ', ""));
					}
				}
			}
		}
		res.sort();
		res
	}

	#[test]
	fn generic_lifetime_structs_become_a_struct_per_instantiation() {
		let src = r#"
pub mod lightning {
	extern crate bitcoin;
	pub mod shapes {
		use bitcoin::secp256k1;
		use bitcoin::secp256k1::Secp256k1;
		pub struct KindA {}
		pub struct KindB {}
		pub struct Owner {}
		pub struct Builder<'a, K, T: secp256k1::Signing> { owner: &'a Owner, kind: core::marker::PhantomData<K>, ctx: Option<&'a Secp256k1<T>> }
		impl<'a, K, T: secp256k1::Signing> Builder<'a, K, T> {
			pub fn item(self, item: u32) -> Self { self }
			pub fn build(self) -> u32 { 0 }
		}
		impl<'a, T: secp256k1::Signing> Builder<'a, KindA, T> {
			pub fn only_a(self) -> Self { self }
		}
		impl<'a> Builder<'a, KindB, secp256k1::SignOnly> {
			pub fn new_b(owner: &'a Owner) -> Self { unimplemented!() }
		}
		impl<'a, K: Clone, T: Clone + secp256k1::Signing> Clone for Builder<'a, K, T> {
			fn clone(&self) -> Builder<'a, K, T> { unimplemented!() }
		}
		impl Clone for KindA { fn clone(&self) -> KindA { KindA {} } }
		pub struct Single<'a, T: secp256k1::Signing> { ctx: &'a Secp256k1<T> }
		pub struct Param<'a, P> { param: &'a P }
		pub struct Holder<P> { param: P }
		impl<P> Holder<P> {
			pub fn param(&self) -> Param<'_, P> { unimplemented!() }
		}
		impl Owner {
			pub fn builder<'a, T: secp256k1::Signing>(&'a self, ctx: &'a Secp256k1<T>) -> Builder<'a, KindA, T> { unimplemented!() }
			pub fn single<'a>(&self, ctx: &'a Secp256k1<secp256k1::All>) -> Option<Single<'a, secp256k1::All>> { None }
			pub fn uses_ctx<T: secp256k1::Signing>(&self, ctx: &Secp256k1<T>) -> u32 { 0 }
		}
	}
}"#;
		let mut lib = FullLibraryAST::load_lib(syn::parse_file(src).unwrap());
		monomorphize(&mut lib);
		let module = "lightning::shapes";
		let structs: Vec<String> = lib.modules.get(module).unwrap().items.iter().filter_map(|item|
			if let syn::Item::Struct(s) = item { Some(quote::quote!(#s).to_string().replace(' ', "")) } else { None }).collect();
		// Each instantiation in use is a struct of its own, named after the arguments which tell
		// them apart; a single one keeps the name; a struct used at a parameter is left alone
		assert!(structs.contains(&"pubstructBuilderKindA<'a>{owner:&'aOwner,kind:core::marker::PhantomData<crate::shapes::KindA>,ctx:Option<&'aSecp256k1<bitcoin::secp256k1::All>>}".to_owned()), "{:?}", structs);
		assert!(structs.contains(&"pubstructBuilderKindB<'a>{owner:&'aOwner,kind:core::marker::PhantomData<crate::shapes::KindB>,ctx:Option<&'aSecp256k1<bitcoin::secp256k1::SignOnly>>}".to_owned()), "{:?}", structs);
		assert!(structs.contains(&"pubstructSingle<'a>{ctx:&'aSecp256k1<bitcoin::secp256k1::All>}".to_owned()), "{:?}", structs);
		assert!(structs.contains(&"pubstructParam<'a,P>{param:&'aP}".to_owned()), "{:?}", structs);
		assert!(!structs.iter().any(|s| s.starts_with("pubstructBuilder<")), "{:?}", structs);
		assert_eq!(lib.monomorphs.get("lightning::shapes::BuilderKindA"),
			Some(&("lightning::shapes::Builder".to_owned(), vec!["lightning::shapes::KindA".to_owned(), "bitcoin::secp256k1::All".to_owned()])));
		assert_eq!(lib.monomorphs.get("lightning::shapes::Single").map(|(path, _)| &path[..]), Some("lightning::shapes::Single"));
		assert!(!lib.monomorphs.contains_key("lightning::shapes::Param"));
		// Each has the methods of the impl blocks which apply to it (`Clone` only where the
		// arguments are)
		assert_eq!(sigs(&lib, module, "BuilderKindA"), vec!["fnbuild(self)->u32", "fnclone(&self)->crate::shapes::BuilderKindA<'a>", "fnitem(self,item:u32)->Self", "fnonly_a(self)->Self"]);
		assert_eq!(sigs(&lib, module, "BuilderKindB"), vec!["fnbuild(self)->u32", "fnitem(self,item:u32)->Self", "fnnew_b(owner:&'aOwner)->Self"]);
		// Mentions name the instantiation's struct; a context parameter a function returns is the
		// global context's type, and one it does not return is left alone
		assert_eq!(sigs(&lib, module, "Owner"), vec![
			"fnbuilder<'a>(&'aself,ctx:&'aSecp256k1<bitcoin::secp256k1::All>)->crate::shapes::BuilderKindA<'a>",
			"fnsingle<'a>(&self,ctx:&'aSecp256k1<secp256k1::All>)->Option<crate::shapes::Single<'a>>",
			"fnuses_ctx<T:secp256k1::Signing>(&self,ctx:&Secp256k1<T>)->u32",
		]);
	}
}
