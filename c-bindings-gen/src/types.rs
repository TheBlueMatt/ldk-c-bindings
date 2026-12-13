// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash;

use proc_macro2::{TokenTree, Span};
use quote::format_ident;
use syn::parse_quote;

// The following utils are used purely to build our known types maps - they break down all the
// types we need to resolve to include the given object, and no more.

pub fn first_seg_self<'a>(t: &'a syn::Type) -> Option<impl Iterator<Item=&syn::PathSegment> + 'a> {
	match t {
		syn::Type::Path(p) => {
			if p.qself.is_some() || p.path.leading_colon.is_some() {
				return None;
			}
			let mut segs = p.path.segments.iter();
			let ty = segs.next().unwrap();
			if !ty.arguments.is_empty() { return None; }
			if format!("{}", ty.ident) == "Self" {
				Some(segs)
			} else { None }
		},
		_ => None,
	}
}

pub fn first_seg_is_stdlib(first_seg_str: &str) -> bool {
	first_seg_str == "std" || first_seg_str == "core" || first_seg_str == "alloc"
}

pub fn single_ident_generic_path_to_ident(p: &syn::Path) -> Option<&syn::Ident> {
	if p.segments.len() == 1 {
		Some(&p.segments.iter().next().unwrap().ident)
	} else { None }
}

pub fn path_matches_nongeneric(p: &syn::Path, exp: &[&str]) -> bool {
	if p.segments.len() != exp.len() { return false; }
	for (seg, e) in p.segments.iter().zip(exp.iter()) {
		if seg.arguments != syn::PathArguments::None { return false; }
		if &format!("{}", seg.ident) != *e { return false; }
	}
	true
}

pub fn string_path_to_syn_path(path: &str) -> syn::Path {
	let mut segments = syn::punctuated::Punctuated::new();
	for seg in path.split("::") {
		segments.push(syn::PathSegment {
			ident: syn::Ident::new(seg, Span::call_site()),
			arguments: syn::PathArguments::None,
		});
	}
	syn::Path { leading_colon: Some(syn::Token![::](Span::call_site())), segments }
}

#[derive(Debug, PartialEq)]
pub enum ExportStatus {
	Export,
	NoExport,
	TestOnly,
	/// This is used only for traits to indicate that users should not be able to implement their
	/// own version of a trait, but we should export Rust implementations of the trait (and the
	/// trait itself).
	/// Concretly, this means that we do not implement the Rust trait for the C trait struct.
	NotImplementable,
}
/// Gets the ExportStatus of an object (struct, fn, etc) given its attributes.
pub fn export_status(attrs: &[syn::Attribute]) -> ExportStatus {
	for attr in attrs.iter() {
		let tokens_clone = attr.tokens.clone();
		let mut token_iter = tokens_clone.into_iter();
		if let Some(token) = token_iter.next() {
			match token {
				TokenTree::Punct(c) if c.as_char() == '=' => {
					// Really not sure where syn gets '=' from here -
					// it somehow represents '///' or '//!'
				},
				TokenTree::Group(g) => {
					if format!("{}", single_ident_generic_path_to_ident(&attr.path).unwrap()) == "cfg" {
						let mut iter = g.stream().into_iter();
						if let TokenTree::Ident(i) = iter.next().unwrap() {
							if i == "any" {
								// #[cfg(any(test, feature = ""))]
								if let TokenTree::Group(g) = iter.next().unwrap() {
									let mut all_test = true;
									for token in g.stream().into_iter() {
										if let TokenTree::Ident(i) = token {
											match format!("{}", i).as_str() {
												"test" => {},
												"feature" => {},
												_ => all_test = false,
											}
										} else if let TokenTree::Literal(lit) = token {
											if format!("{}", lit) != "fuzztarget" {
												all_test = false;
											}
										}
									}
									if all_test { return ExportStatus::TestOnly; }
								}
							} else if i == "test" {
								return ExportStatus::TestOnly;
							}
						}
					}
					continue; // eg #[derive()]
				},
				_ => unimplemented!(),
			}
		} else { continue; }
		match token_iter.next().unwrap() {
			TokenTree::Literal(lit) => {
				let line = format!("{}", lit);
				if line.contains("(C-not exported)") || line.contains("This is not exported to bindings users") {
					return ExportStatus::NoExport;
				} else if line.contains("(C-not implementable)") {
					return ExportStatus::NotImplementable;
				}
			},
			_ => unimplemented!(),
		}
	}
	ExportStatus::Export
}

pub fn assert_simple_bound(bound: &syn::TraitBound) {
	if bound.paren_token.is_some() { unimplemented!(); }
	if let syn::TraitBoundModifier::Maybe(_) = bound.modifier { unimplemented!(); }
}

/// Returns true if the enum will be mapped as an opaue (ie struct with a pointer to the underlying
/// type), otherwise it is mapped into a transparent, C-compatible version of itself.
pub fn is_enum_opaque(e: &syn::ItemEnum) -> bool {
	for var in e.variants.iter() {
		if let syn::Fields::Named(fields) = &var.fields {
			for field in fields.named.iter() {
				match export_status(&field.attrs) {
					ExportStatus::Export|ExportStatus::TestOnly => {},
					ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
					ExportStatus::NoExport => return true,
				}
			}
		} else if let syn::Fields::Unnamed(fields) = &var.fields {
			for field in fields.unnamed.iter() {
				match export_status(&field.attrs) {
					ExportStatus::Export|ExportStatus::TestOnly => {},
					ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
					ExportStatus::NoExport => return true,
				}
			}
		}
	}
	false
}

/// A stack of sets of generic resolutions.
///
/// This tracks the template parameters for a function, struct, or trait, allowing resolution into
/// a concrete type. By pushing a new context onto the stack, this can track a function's template
/// parameters inside of a generic struct or trait.
///
/// It maps both direct types as well as Deref<Target = X>, mapping them via the provided
/// TypeResolver's resolve_path function (ie traits map to the concrete jump table, structs to the
/// concrete C container struct, etc).
#[must_use]
pub struct GenericTypes<'a, 'b> {
	self_ty: Option<String>,
	parent: Option<&'b GenericTypes<'b, 'b>>,
	typed_generics: HashMap<&'a syn::Ident, String>,
	default_generics: HashMap<&'a syn::Ident, (syn::Type, syn::Type, syn::Type)>,
	/// Associated types projected from trait-bounded parameters (eg `SP::EcdsaSigner` for
	/// `SP: SignerProvider`), keyed by (parameter, associated type) and resolved to the
	/// associated type's own trait bound.
	assoc_generics: HashMap<(String, String), String>,
}
impl<'a, 'p: 'a> GenericTypes<'a, 'p> {
	pub fn new(self_ty: Option<String>) -> Self {
		Self { self_ty, parent: None, typed_generics: HashMap::new(), default_generics: HashMap::new(), assoc_generics: HashMap::new(), }
	}

	/// Learns the associated types of the trait bounding the given parameter, so that
	/// projections like `SP::EcdsaSigner` resolve to the associated type's own bound.
	fn learn_projected_assoc_types<'b, 'c>(&mut self, param: &str, trait_path: &str, t: &syn::ItemTrait, types: &'b TypeResolver<'a, 'c>) {
		let trait_module = match trait_path.rsplitn(2, "::").nth(1) { Some(m) => m, None => return };
		let module_items = match types.crate_types.lib_ast.modules.get(trait_module) { Some(m) => &m.items, None => return };
		let imports = ImportResolver::new(trait_module.splitn(2, "::").next().unwrap(), &types.crate_types.lib_ast, trait_module, module_items);
		let trait_resolver = TypeResolver::new(trait_module, imports, types.crate_types);
		for item in t.items.iter() {
			if let syn::TraitItem::Type(at) = item {
				for bound in at.bounds.iter() {
					if let syn::TypeParamBound::Trait(tr) = bound {
						if let Some(resolved) = trait_resolver.maybe_resolve_path(&tr.path, None) {
							if trait_resolver.skip_path(&resolved) || resolved == "Sized" || resolved == "core::clone::Clone" { continue; }
							// (Deref-bound associated types are not projected, see learn_associated_types)
							if resolved.ends_with("::Deref") || resolved.ends_with("::DerefMut") { continue; }
							self.assoc_generics.insert((param.to_owned(), format!("{}", at.ident)), resolved);
							break;
						}
					}
				}
			}
		}
	}

	/// Learn the generics in generics in the current context, given a TypeResolver.
	pub fn learn_generics_with_impls<'b, 'c>(&mut self, generics: &'a syn::Generics, impld_generics: &'a syn::PathArguments, types: &'b TypeResolver<'a, 'c>) -> bool {
		let mut new_typed_generics = HashMap::new();
		// Bounds the struct leaves to its impl blocks (see CrateTypes::inferred_param_bounds)
		let inferred = types.crate_types.inferred_param_bounds.get(&(generics as *const syn::Generics as usize))
			.or_else(|| self.self_ty.as_ref().and_then(|self_ty| types.crate_types.inferred_param_bounds_by_path.get(self_ty)));
		let mut type_idx = 0;
		// First learn simple generics...
		for (idx, generic) in generics.params.iter().enumerate() {
			match generic {
				syn::GenericParam::Type(type_param) => {
					// (Inferred bounds add to any inline ones, eg an expanded derive's
					// `W: PartialEq` on `SyncFundingBuilder<W>`)
					let mut effective_bounds: Vec<&syn::TypeParamBound> = type_param.bounds.iter().collect();
					if let Some(extra) = inferred.and_then(|m| m.get(&type_idx)) {
						use quote::ToTokens;
						let inline: Vec<String> = effective_bounds.iter().map(|b| b.to_token_stream().to_string()).collect();
						for b in extra.iter() {
							if !inline.contains(&b.to_token_stream().to_string()) { effective_bounds.push(b); }
						}
					}
					type_idx += 1;
					let mut non_lifetimes_processed = false;
					// A parameter bounded only by traits we cannot even resolve (eg
					// `T: AsRef<PushBytes>`) cannot be mapped at all
					let mut understood = false;
					let mut unresolved = false;
					// Derivable comparison/hashing bounds (eg a derived PartialEq impl's
					// `W: PartialEq`) can only be satisfied by a trait struct if the trait
					// declares them, checked below
					let mut marker_bounds: Vec<String> = Vec::new();
					'bound_loop: for bound in effective_bounds.iter() {
						if let syn::TypeParamBound::Trait(trait_bound) = bound {
							if let Some(ident) = single_ident_generic_path_to_ident(&trait_bound.path) {
								// Marker/derivable prelude traits don't affect how a parameter maps
								match &format!("{}", ident) as &str {
									"PartialEq"|"Eq"|"PartialOrd"|"Ord"|"Hash" => { marker_bounds.push(format!("{}", ident)); continue; },
									// (MaybeSend/MaybeSync are the mapped code's std-conditional
									// synonyms for Send/Sync)
									"Send"|"Sync"|"Sized"|"Clone"|"Copy"|"Debug"|"Default"|"MaybeSend"|"MaybeSync" => continue,
									_ => {},
								}
							}
							if path_matches_nongeneric(&trait_bound.path, &["core", "clone", "Clone"]) { continue; }

							assert_simple_bound(&trait_bound);
							if let Some(path) = types.maybe_resolve_path(&trait_bound.path, None) {
								understood = true;
								if types.skip_path(&path) { continue; }
								if path == "Sized" { continue; }
								// (Derive-generated impls spell the prelude traits out in full)
								match &path as &str {
									"core::cmp::PartialEq"|"core::cmp::Eq"|"core::cmp::PartialOrd"|"core::cmp::Ord"|"core::hash::Hash" => {
										marker_bounds.push(path.rsplitn(2, "::").next().unwrap().to_owned());
										continue;
									},
									"core::default::Default"|"core::marker::Copy"|
									"core::marker::Send"|"core::marker::Sync"|"core::marker::Sized" => continue,
									_ => {},
								}
								if path.ends_with("::MaybeSend") || path.ends_with("::MaybeSync") { continue; }
								if path == "core::fmt::Debug" {
									// #[derive(Debug)] will add Debug bounds on each genericin the
									// auto-generated impl. In cases where the existing generic
									// bound already requires Debug this is redundant and should be
									// ignored (which we do here). However, in cases where this is
									// not redundant, this may cause spurious Debug impls which may
									// fail to compile.
									continue;
								}
								if non_lifetimes_processed { return false; }
								non_lifetimes_processed = true;
								if path != "std::ops::Deref" && path != "core::ops::Deref" &&
									path != "std::ops::DerefMut" && path != "core::ops::DerefMut"  {
									// Parameters bounded by traits which are not mapped (eg the
									// non-exported ForwardTlvsInfo bounding ForwardNode<F>) are only
									// understood where a concrete type is substituted for them (eg
									// via the PaymentForwardNode = ForwardNode<ForwardTlvs> alias)
									if !types.crate_types.traits.contains_key(&path) && types.c_type_from_path(&path, false, false).is_none() {
										if let syn::PathArguments::AngleBracketed(args) = impld_generics {
											if let Some(syn::GenericArgument::Type(ty)) = args.args.iter().nth(idx) {
												self.default_generics.insert(&type_param.ident, (ty.clone(), parse_quote!(&#ty), parse_quote!(&mut #ty)));
												continue;
											}
										}
										return false;
									}
									let p = string_path_to_syn_path(&path);
									let ref_ty = parse_quote!(&#p);
									let mut_ref_ty = parse_quote!(&mut #p);
									self.default_generics.insert(&type_param.ident, (syn::Type::Path(syn::TypePath { qself: None, path: p }), ref_ty, mut_ref_ty));
									if let Some(bound_trait) = types.crate_types.traits.get(&path) {
										self.learn_projected_assoc_types(&format!("{}", type_param.ident), &path, bound_trait, types);
									}
									new_typed_generics.insert(&type_param.ident, Some(path));
								} else {
									// If we're templated on Deref<Target = ConcreteThing>, store
									// the reference type in `default_generics` which handles full
									// types and not just paths.
									if let syn::PathArguments::AngleBracketed(ref args) =
											trait_bound.path.segments[0].arguments {
										assert_eq!(trait_bound.path.segments.len(), 1);
										for subargument in args.args.iter() {
											match subargument {
												syn::GenericArgument::Lifetime(_) => {},
												syn::GenericArgument::Binding(ref b) => {
													if &format!("{}", b.ident) != "Target" { return false; }
													let default = &b.ty;
													self.default_generics.insert(&type_param.ident, (parse_quote!(&#default), parse_quote!(&#default), parse_quote!(&mut #default)));
													break 'bound_loop;
												},
												_ => unimplemented!(),
											}
										}
									} else {
										new_typed_generics.insert(&type_param.ident, None);
									}
								}
							} else {
								unresolved = true;
							}
						}
					}
					if unresolved && !understood {
						return false;
					}
					if !marker_bounds.is_empty() {
						if let Some(Some(path)) = new_typed_generics.get(&type_param.ident) {
							if let Some(bound_trait) = types.crate_types.traits.get(path) {
								for marker in marker_bounds.iter() {
									let satisfied = bound_trait.supertraits.iter().any(|st| if let syn::TypeParamBound::Trait(tb) = st {
										let last = format!("{}", tb.path.segments.last().unwrap().ident);
										match marker as &str {
											"PartialEq" => last == "PartialEq" || last == "Eq",
											"PartialOrd" => last == "PartialOrd" || last == "Ord",
											m => last == m,
										}
									} else { false });
									if !satisfied { return false; }
								}
							}
						}
					}
					if let Some(default) = type_param.default.as_ref() {
						assert!(type_param.bounds.is_empty());
						self.default_generics.insert(&type_param.ident, (default.clone(), parse_quote!(&#default), parse_quote!(&mut #default)));
					} else if effective_bounds.is_empty() {
						if let syn::PathArguments::AngleBracketed(args) = impld_generics {
							match &args.args[idx] {
								syn::GenericArgument::Type(ty) => {
									self.default_generics.insert(&type_param.ident, (ty.clone(), parse_quote!(&#ty), parse_quote!(&mut #ty)));
								}
								_ => unimplemented!(),
							}
						}
					}
				},
				_ => {},
			}
		}
		// Then find generics where we are required to pass a Deref<Target=X> and pretend its just X.
		if let Some(wh) = &generics.where_clause {
			for pred in wh.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if let syn::Type::Path(p) = &t.bounded_ty {
						if first_seg_self(&t.bounded_ty).is_some() && p.path.segments.len() == 1 { continue; }
						if p.qself.is_some() { return false; }
						if p.path.leading_colon.is_some() { return false; }
						// Secp context bounds (`where T: Signing + Verification`) are skipped like
						// their inline form, as context arguments are never passed to C
						if p.path.segments.len() == 1 && !t.bounds.is_empty() && t.bounds.iter().all(|bound| match bound {
							syn::TypeParamBound::Trait(tb) => types.maybe_resolve_path(&tb.path, None)
								.map(|path| types.skip_path(&path)).unwrap_or(false),
							syn::TypeParamBound::Lifetime(_) => true,
						}) { continue; }
						// Marker-only predicates on a parameter (eg ChannelMonitor's Clone impl's
						// `where Signer: Clone`) don't affect how the parameter is mapped
						if p.path.segments.len() == 1 && t.bounds.iter().all(|bound| match bound {
							syn::TypeParamBound::Trait(tb) => tb.path.segments.last().map(|seg|
								match &format!("{}", seg.ident) as &str {
									"Clone"|"Send"|"Sync"|"Sized"|"Debug"|"Copy"|"MaybeSend"|"MaybeSync" => true,
									_ => false,
								}).unwrap_or(false),
							syn::TypeParamBound::Lifetime(_) => true,
						}) { continue; }
						let mut p_iter = p.path.segments.iter();
						let p_ident = &p_iter.next().unwrap().ident;
						if let Some(gen) = new_typed_generics.get_mut(p_ident) {
							if gen.is_some() { return false; }
							if &format!("{}", p_iter.next().unwrap().ident) != "Target" {return false; }

							let mut non_lifetimes_processed = false;
							for bound in t.bounds.iter() {
								if let syn::TypeParamBound::Trait(trait_bound) = bound {
									if let Some(id) = trait_bound.path.get_ident() {
										match &format!("{}", id) as &str {
											"Sized"|"Send"|"Sync"|"MaybeSend"|"MaybeSync"|"Clone"|"Debug" => continue,
											_ => {},
										}
									}
									if non_lifetimes_processed { return false; }
									non_lifetimes_processed = true;
									assert_simple_bound(&trait_bound);
									let resolved = types.resolve_path(&trait_bound.path, None);
									let ty = syn::Type::Path(syn::TypePath {
										qself: None, path: string_path_to_syn_path(&resolved)
									});
									let ref_ty = parse_quote!(&#ty);
									let mut_ref_ty = parse_quote!(&mut #ty);
									if types.crate_types.traits.get(&resolved).is_some() {
										self.default_generics.insert(p_ident, (ty, ref_ty, mut_ref_ty));
									} else {
										self.default_generics.insert(p_ident, (ref_ty.clone(), ref_ty, mut_ref_ty));
									}

									*gen = Some(resolved);
								}
							}
						} else { return false; }
					} else { return false; }
				}
			}
		}
		for (key, value) in new_typed_generics.drain() {
			if let Some(v) = value {
				assert!(self.typed_generics.insert(key, v).is_none());
			} else { return false; }
		}
		true
	}

	/// Learn the generics in generics in the current context, given a TypeResolver.
	pub fn learn_generics<'b, 'c>(&mut self, generics: &'a syn::Generics, types: &'b TypeResolver<'a, 'c>) -> bool {
		self.learn_generics_with_impls(generics, &syn::PathArguments::None, types)
	}

	/// Attempt to resolve a Path as a generic parameter and return the full path. as both a string
	/// and syn::Path.
	pub fn maybe_resolve_path<'b>(&'b self, path: &syn::Path) -> Option<&'b String> {
		if let Some(ident) = path.get_ident() {
			if let Some(ty) = &self.self_ty {
				if format!("{}", ident) == "Self" {
					return Some(&ty);
				}
			}
			if let Some(res) = self.typed_generics.get(ident) {
				return Some(res);
			}
		} else {
			// Associated types are usually specified as "Self::Generic", so we check for that
			// explicitly here, as well as for projections from trait-bounded parameters (eg
			// "SP::EcdsaSigner", see learn_projected_assoc_types).
			let mut it = path.segments.iter();
			if path.segments.len() == 2 {
				let first = format!("{}", it.next().unwrap().ident);
				let ident = &it.next().unwrap().ident;
				if first == "Self" {
					if let Some(res) = self.typed_generics.get(ident) {
						return Some(res);
					}
				} else if let Some(res) = self.assoc_generics.get(&(first, format!("{}", ident))) {
					return Some(res);
				}
			}
		}
		if let Some(parent) = self.parent {
			parent.maybe_resolve_path(path)
		} else {
			None
		}
	}
}

pub trait ResolveType<'a> { fn resolve_type(&'a self, ty: &'a syn::Type) -> &'a syn::Type; }
impl<'a, 'b, 'c: 'a + 'b> ResolveType<'c> for Option<&GenericTypes<'a, 'b>> {
	fn resolve_type(&'c self, ty: &'c syn::Type) -> &'c syn::Type {
		if let Some(us) = self {
			match ty {
				syn::Type::Path(p) => {
					if let Some(ident) = p.path.get_ident() {
						if let Some((ty, _, _)) = us.default_generics.get(ident) {
							return self.resolve_type(ty);
						}
					}
				},
				syn::Type::Reference(syn::TypeReference { elem, mutability, .. }) => {
					if let syn::Type::Path(p) = &**elem {
						if let Some(ident) = p.path.get_ident() {
							if let Some((_, refty, mut_ref_ty)) = us.default_generics.get(ident) {
								if mutability.is_some() {
									return self.resolve_type(mut_ref_ty);
								} else {
									return self.resolve_type(refty);
								}
							}
						}
					}
				}
				_ => {},
			}
			us.parent.resolve_type(ty)
		} else { ty }
	}
}

#[derive(Clone, PartialEq)]
// The type of declaration and the object itself
pub enum DeclType<'a> {
	MirroredEnum,
	Trait(&'a syn::ItemTrait),
	StructImported { generics: &'a syn::Generics  },
	StructIgnored,
	EnumIgnored { generics: &'a syn::Generics },
}

pub struct ImportResolver<'mod_lifetime, 'crate_lft: 'mod_lifetime> {
	pub crate_name: &'mod_lifetime str,
	library: &'crate_lft FullLibraryAST,
	module_path: &'mod_lifetime str,
	imports: HashMap<syn::Ident, (String, syn::Path)>,
	declared: HashMap<syn::Ident, DeclType<'crate_lft>>,
	priv_modules: HashSet<syn::Ident>,
}
impl<'mod_lifetime, 'crate_lft: 'mod_lifetime> ImportResolver<'mod_lifetime, 'crate_lft> {
	fn walk_use_intern<F: FnMut(syn::Ident, (String, syn::Path))>(
		crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>, u: &syn::UseTree,
		partial_path: &str,
		mut path: syn::punctuated::Punctuated<syn::PathSegment, syn::token::Colon2>, handle_use: &mut F
	) {
		let new_path;
		macro_rules! push_path {
			($ident: expr, $path_suffix: expr) => {
				if partial_path == "" && format!("{}", $ident) == "super" {
					let mut mod_iter = module_path.rsplitn(2, "::");
					mod_iter.next().unwrap();
					let super_mod = mod_iter.next().unwrap();
					new_path = format!("{}{}", super_mod, $path_suffix);
					assert_eq!(path.len(), 0);
					for module in super_mod.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
				} else if partial_path == "" && format!("{}", $ident) == "self" {
					new_path = format!("{}{}", module_path, $path_suffix);
					for module in module_path.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
				} else if partial_path == "" && format!("{}", $ident) == "crate" {
					new_path = format!("{}{}", crate_name, $path_suffix);
					let crate_name_ident = format_ident!("{}", crate_name);
					path.push(parse_quote!(#crate_name_ident));
				} else if partial_path == "" && !dependencies.contains(&$ident) {
					new_path = format!("{}::{}{}", module_path, $ident, $path_suffix);
					for module in module_path.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
					let ident_str = format_ident!("{}", $ident);
					path.push(parse_quote!(#ident_str));
				} else if format!("{}", $ident) == "self" {
					let mut path_iter = partial_path.rsplitn(2, "::");
					path_iter.next().unwrap();
					new_path = path_iter.next().unwrap().to_owned();
				} else {
					new_path = format!("{}{}{}", partial_path, $ident, $path_suffix);
				}
				let ident = &$ident;
				path.push(parse_quote!(#ident));
			}
		}
		match u {
			syn::UseTree::Path(p) => {
				push_path!(p.ident, "::");
				Self::walk_use_intern(crate_name, module_path, dependencies, &p.tree, &new_path, path, handle_use);
			},
			syn::UseTree::Name(n) => {
				push_path!(n.ident, "");
				let imported_ident = syn::Ident::new(new_path.rsplitn(2, "::").next().unwrap(), Span::call_site());
				handle_use(imported_ident, (new_path, syn::Path { leading_colon: Some(syn::Token![::](Span::call_site())), segments: path }));
			},
			syn::UseTree::Group(g) => {
				for i in g.items.iter() {
					Self::walk_use_intern(crate_name, module_path, dependencies, i, partial_path, path.clone(), handle_use);
				}
			},
			syn::UseTree::Rename(r) => {
				push_path!(r.ident, "");
				handle_use(r.rename.clone(), (new_path, syn::Path { leading_colon: Some(syn::Token![::](Span::call_site())), segments: path }));
			},
			syn::UseTree::Glob(_) => {
				eprintln!("Ignoring * use for {} - this may result in resolution failures", partial_path);
			},
		}
	}

	fn process_use_intern(crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>,
		imports: &mut HashMap<syn::Ident, (String, syn::Path)>, u: &syn::UseTree, partial_path: &str,
		path: syn::punctuated::Punctuated<syn::PathSegment, syn::token::Colon2>
	) {
		Self::walk_use_intern(crate_name, module_path, dependencies, u, partial_path, path,
			&mut |k, v| { imports.insert(k, v); });
	}

	fn process_use(crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>, imports: &mut HashMap<syn::Ident, (String, syn::Path)>, u: &syn::ItemUse) {
		if u.leading_colon.is_some() { eprintln!("Ignoring leading-colon use!"); return; }
		Self::process_use_intern(crate_name, module_path, dependencies, imports, &u.tree, "", syn::punctuated::Punctuated::new());
	}

	fn insert_primitive(imports: &mut HashMap<syn::Ident, (String, syn::Path)>, id: &str) {
		let ident = format_ident!("{}", id);
		let path = parse_quote!(#ident);
		imports.insert(ident, (id.to_owned(), path));
	}

	pub fn new(crate_name: &'mod_lifetime str, library: &'crate_lft FullLibraryAST, module_path: &'mod_lifetime str, contents: &'crate_lft [syn::Item]) -> Self {
		Self::from_borrowed_items(crate_name, library, module_path, &contents.iter().map(|a| a).collect::<Vec<_>>())
	}
	pub fn from_borrowed_items(crate_name: &'mod_lifetime str, library: &'crate_lft FullLibraryAST, module_path: &'mod_lifetime str, contents: &[&'crate_lft syn::Item]) -> Self {
		let mut imports = HashMap::new();
		// Add primitives to the "imports" list:
		Self::insert_primitive(&mut imports, "bool");
		Self::insert_primitive(&mut imports, "u128");
		Self::insert_primitive(&mut imports, "i64");
		Self::insert_primitive(&mut imports, "i32");
		Self::insert_primitive(&mut imports, "f64");
		Self::insert_primitive(&mut imports, "u64");
		Self::insert_primitive(&mut imports, "u32");
		Self::insert_primitive(&mut imports, "u16");
		Self::insert_primitive(&mut imports, "u8");
		Self::insert_primitive(&mut imports, "usize");
		Self::insert_primitive(&mut imports, "str");
		Self::insert_primitive(&mut imports, "String");

		// These are here to allow us to print native Rust types in trait fn impls even if we don't
		// have C mappings:
		Self::insert_primitive(&mut imports, "Result");
		Self::insert_primitive(&mut imports, "Vec");
		Self::insert_primitive(&mut imports, "Option");

		let mut declared = HashMap::new();
		let mut priv_modules = HashSet::new();

		for item in contents.iter() {
			match item {
				syn::Item::Use(u) => Self::process_use(crate_name, module_path, &library.dependencies, &mut imports, &u),
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {
						match export_status(&s.attrs) {
							ExportStatus::Export => { declared.insert(s.ident.clone(), DeclType::StructImported { generics: &s.generics }); },
							ExportStatus::NoExport => { declared.insert(s.ident.clone(), DeclType::StructIgnored); },
							ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
						}
					}
				},
				syn::Item::Type(t) if export_status(&t.attrs) == ExportStatus::Export => {
					if let syn::Visibility::Public(_) = t.vis {
						declared.insert(t.ident.clone(), DeclType::StructImported { generics: &t.generics });
					}
				},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export if is_enum_opaque(e) => { declared.insert(e.ident.clone(), DeclType::EnumIgnored { generics: &e.generics }); },
							ExportStatus::Export => { declared.insert(e.ident.clone(), DeclType::MirroredEnum); },
							ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
							_ => continue,
						}
					}
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						declared.insert(t.ident.clone(), DeclType::Trait(t));
					}
				},
				syn::Item::Mod(m) => {
					priv_modules.insert(m.ident.clone());
				},
				_ => {},
			}
		}

		Self { crate_name, library, module_path, imports, declared, priv_modules }
	}

	pub fn maybe_resolve_ident(&self, id: &syn::Ident) -> Option<String> {
		if let Some((imp, _)) = self.imports.get(id) {
			Some(imp.clone())
		} else if self.declared.get(id).is_some() {
			Some(self.module_path.to_string() + "::" + &format!("{}", id))
		} else { None }
	}

	fn maybe_resolve_imported_path(&self, p: &syn::Path, generics: Option<&GenericTypes>) -> Option<String> {
		if let Some(gen_types) = generics {
			if let Some(resp) = gen_types.maybe_resolve_path(p) {
				return Some(resp.clone());
			}
		}

		let result = if p.leading_colon.is_some() {
			let mut res: String = p.segments.iter().enumerate().map(|(idx, seg)| {
				format!("{}{}", if idx == 0 { "" } else { "::" }, seg.ident)
			}).collect();
			let firstseg = p.segments.iter().next().unwrap();
			if !self.library.dependencies.contains(&firstseg.ident) {
				res = self.crate_name.to_owned() + "::" + &res;
			}
			Some(res)
		} else if let Some(id) = p.get_ident() {
			self.maybe_resolve_ident(id)
		} else if p.segments.len() == 1 {
			let seg = p.segments.iter().next().unwrap();
			self.maybe_resolve_ident(&seg.ident)
		} else {
			let mut seg_iter = p.segments.iter();
			let first_seg = seg_iter.next().unwrap();
			let remaining: String = seg_iter.map(|seg| {
				format!("::{}", seg.ident)
			}).collect();
			let first_seg_str = format!("{}", first_seg.ident);
			if let Some((imp, _)) = self.imports.get(&first_seg.ident) {
				if remaining != "" {
					Some(imp.clone() + &remaining)
				} else {
					Some(imp.clone())
				}
			} else if let Some(_) = self.priv_modules.get(&first_seg.ident) {
				Some(format!("{}::{}{}", self.module_path, first_seg.ident, remaining))
			} else if first_seg_is_stdlib(&first_seg_str) || self.library.dependencies.contains(&first_seg.ident) {
				Some(first_seg_str + &remaining)
			} else if first_seg_str == "crate" {
				Some(self.crate_name.to_owned() + &remaining)
			} else if self.library.modules.get(&format!("{}::{}", self.module_path, first_seg.ident)).is_some() {
				Some(format!("{}::{}{}", self.module_path, first_seg.ident, remaining))
			} else { None }
		};
		// We're only set up to handle `Vec` imported via the prelude, but its often imported
		// via the alloc stdlib crate, so map it here. Similarly, canonicalize the various paths
		// by which `BTreeMap` may be imported.
		if result.as_ref().map(|s| s.as_str()) == Some("alloc::vec::Vec") {
			Some("Vec".to_string())
		} else if result.as_ref().map(|s| s.as_str()) == Some("alloc::collections::BTreeMap") ||
				result.as_ref().map(|s| s.as_str()) == Some("std::collections::BTreeMap") ||
				result.as_ref().map(|s| s.as_str()) == Some("alloc::collections::btree_map::BTreeMap") {
			Some("BTreeMap".to_string())
		} else {
			result
		}
	}

	pub fn maybe_resolve_path(&self, p: &syn::Path, generics: Option<&GenericTypes>) -> Option<String> {
		self.maybe_resolve_imported_path(p, generics).map(|mut path| {
			// Items publicly re-exported from private modules are declared in the re-exporting
			// module as far as we're concerned (see hoist_private_reexports)
			path = self.library.unhoisted_path(path);
			if path == "core::ops::Deref" || path == "core::ops::DerefMut" {
				let last_seg = p.segments.last().unwrap();
				if let syn::PathArguments::AngleBracketed(args) = &last_seg.arguments {
					assert_eq!(args.args.len(), 1);
					if let syn::GenericArgument::Binding(binding) = &args.args[0] {
						if let syn::Type::Path(p) = &binding.ty {
							if let Some(inner_ty) = self.maybe_resolve_path(&p.path, generics) {
								let mut module_riter = inner_ty.rsplitn(2, "::");
								let ty_ident = module_riter.next().unwrap();
								let module_name = module_riter.next().unwrap();
								let module = self.library.modules.get(module_name).unwrap();
								for item in module.items.iter() {
									match item {
										syn::Item::Trait(t) => {
											if t.ident == ty_ident {
												path = inner_ty;
												break;
											}
										},
										_ => {}
									}
								}
							}
						} else { unimplemented!(); }
					} else { unimplemented!(); }
				}
			}
			loop {
				// Now that we've resolved the path to the path as-imported, check whether the path
				// is actually a pub(.*) use statement and map it to the real path.
				let path_tmp = path.clone();
				let crate_name = path_tmp.splitn(2, "::").next().unwrap();
				let mut module_part_iter = path_tmp.split("::");
				let mut pos = module_part_iter.next().unwrap().len();
				while let Some(obj) = module_part_iter.next() {
					let module_path = &path_tmp[..pos];
					pos += 2 + obj.len();

					if let Some(m) = self.library.modules.get(module_path) {
						for item in m.items.iter() {
							if let syn::Item::Use(syn::ItemUse { vis, tree, .. }) = item {
								match vis {
									syn::Visibility::Public(_)|
									syn::Visibility::Crate(_)|
									syn::Visibility::Restricted(_) => {
										Self::walk_use_intern(crate_name, module_path,
											&self.library.dependencies, tree, "",
											syn::punctuated::Punctuated::new(), &mut |ident, (use_path, _)| {
												if format!("{}", ident) == obj {
													path = use_path;
												}
										});
									},
									syn::Visibility::Inherited => {},
								}
							} else if let syn::Item::ExternCrate(syn::ItemExternCrate { vis, ident, rename, .. }) = item {
								match vis {
									syn::Visibility::Public(_)|
									syn::Visibility::Crate(_)|
									syn::Visibility::Restricted(_) => {
										if let Some((_, ident)) = rename {
											if ident != obj { continue; }
										} else {
											if ident != obj { continue; }
										}

										path = format!("{}", ident) + &path_tmp[pos..];
									},
									syn::Visibility::Inherited => {},
								}
							}
						}
					}
				}
				break;
			}
			self.library.unhoisted_path(path)
		})
	}

	/// Map all the Paths in a Type into absolute paths given a set of imports (generated via process_use_intern)
	pub fn resolve_imported_refs(&self, mut ty: syn::Type) -> syn::Type {
		match &mut ty {
			syn::Type::Path(p) => {
				if p.path.segments.len() != 1 { unimplemented!(); }
				let mut args = p.path.segments[0].arguments.clone();
				if let syn::PathArguments::AngleBracketed(ref mut generics) = &mut args {
					for arg in generics.args.iter_mut() {
						if let syn::GenericArgument::Type(ref mut t) = arg {
							*t = self.resolve_imported_refs(t.clone());
						}
					}
				}
				if let Some((_, newpath)) = self.imports.get(single_ident_generic_path_to_ident(&p.path).unwrap()) {
					p.path = newpath.clone();
				}
				p.path.segments[0].arguments = args;
			},
			syn::Type::Reference(r) => {
				r.elem = Box::new(self.resolve_imported_refs((*r.elem).clone()));
			},
			syn::Type::Slice(s) => {
				s.elem = Box::new(self.resolve_imported_refs((*s.elem).clone()));
			},
			syn::Type::Tuple(t) => {
				for e in t.elems.iter_mut() {
					*e = self.resolve_imported_refs(e.clone());
				}
			},
			_ => unimplemented!(),
		}
		ty
	}
}

// The modules of the library are walked in map order to decide what is mapped (and who wins a
// name two items would share), so if we use the default hashing the output gets reordered on each
// genbindings run. Instead, we use SipHasher (which defaults to 0-keys) so that the order is
// stable across runs. It is deprecated, but the "replacement" doesn't actually accomplish the
// same goals, so we just ignore it.
#[allow(deprecated)]
pub type NonRandomHash = hash::BuildHasherDefault<hash::SipHasher>;

/// A public module
pub struct ASTModule {
	pub attrs: Vec<syn::Attribute>,
	pub items: Vec<syn::Item>,
	pub submods: Vec<String>,
}
/// A struct containing the syn::File AST for each file in the crate.
pub struct FullLibraryAST {
	pub modules: HashMap<String, ASTModule, NonRandomHash>,
	pub dependencies: HashSet<syn::Ident>,
	/// Private modules whose publicly re-exported items were hoisted into the re-exporting
	/// (parent) module, see `hoist_private_reexports`. Maps the private module's path to its
	/// parent's, so that paths naming items through the private module resolve to where the
	/// items are now declared. Also maps the original paths of individual types hoisted into
	/// a sibling module to their new paths, see `hoist_sibling_reexports`.
	pub hoisted_mods: HashMap<String, String>,
}

/// Collects the names a use tree imports from the private module `priv_mod` of the current
/// module, if it is of the form `[self::]priv_mod::{Name, ..}` (returning false for anything
/// else).
fn reexported_names(tree: &syn::UseTree, priv_mod: &syn::Ident, names: &mut Vec<String>) -> bool {
	fn leaves(tree: &syn::UseTree, names: &mut Vec<String>) -> bool {
		match tree {
			syn::UseTree::Name(n) => { names.push(format!("{}", n.ident)); true },
			syn::UseTree::Group(g) => g.items.iter().all(|t| leaves(t, names)),
			// Renames and re-exports of items in nested modules are not hoisted, nor are
			// glob re-exports (which upstream uses to switch between whole implementation
			// modules by cfg, eg `hash_tables`, rather than to export individual items)
			syn::UseTree::Rename(_)|syn::UseTree::Path(_)|syn::UseTree::Glob(_) => false,
		}
	}
	match tree {
		syn::UseTree::Path(p) if p.ident == "self" => reexported_names(&p.tree, priv_mod, names),
		syn::UseTree::Path(p) if p.ident == *priv_mod => leaves(&p.tree, names),
		_ => false,
	}
}

/// The identifier a (nameable) item declares, if any.
fn item_decl_ident(item: &syn::Item) -> Option<&syn::Ident> {
	match item {
		syn::Item::Struct(s) => Some(&s.ident),
		syn::Item::Enum(e) => Some(&e.ident),
		syn::Item::Trait(t) => Some(&t.ident),
		syn::Item::Type(t) => Some(&t.ident),
		syn::Item::Fn(f) => Some(&f.sig.ident),
		syn::Item::Const(c) => Some(&c.ident),
		syn::Item::Static(s) => Some(&s.ident),
		syn::Item::Union(u) => Some(&u.ident),
		syn::Item::Mod(m) => Some(&m.ident),
		_ => None,
	}
}

fn item_vis_mut(item: &mut syn::Item) -> Option<&mut syn::Visibility> {
	match item {
		syn::Item::Struct(s) => Some(&mut s.vis),
		syn::Item::Enum(e) => Some(&mut e.vis),
		syn::Item::Trait(t) => Some(&mut t.vis),
		syn::Item::Type(t) => Some(&mut t.vis),
		syn::Item::Fn(f) => Some(&mut f.vis),
		syn::Item::Const(c) => Some(&mut c.vis),
		syn::Item::Static(s) => Some(&mut s.vis),
		syn::Item::Union(u) => Some(&mut u.vis),
		syn::Item::Mod(m) => Some(&mut m.vis),
		syn::Item::Use(u) => Some(&mut u.vis),
		_ => None,
	}
}

/// Items which a module publicly re-exports from one of its own private (inline) modules -
/// `mod manager; pub use manager::{LiquidityManager, ..};` - are part of the module's public
/// API, but the module they are defined in cannot be named by downstream code (ie by the
/// generated bindings). Because we otherwise ignore everything declared in private modules,
/// we hoist the contents of such private modules into the re-exporting module here, as if the
/// re-exported items were declared there to begin with: the re-exported items stay public,
/// while everything else which was public in the private module is demoted to `pub(crate)`
/// (so that it is not mapped). The (now-empty) private module is left in place so that paths
/// through it still resolve, see `FullLibraryAST::hoisted_mods`.
///
/// Private modules with items whose names collide with the parent's (or with `use super::`
/// imports, which would change meaning) are left alone.
fn hoist_private_reexports(module: &str, items: &mut Vec<syn::Item>, hoisted_mods: &mut HashMap<String, String>) {
	let mut reexports: Vec<(syn::Ident, Vec<String>)> = Vec::new();
	for item in items.iter() {
		if let syn::Item::Mod(m) = item {
			if m.content.is_none() || export_status(&m.attrs) != ExportStatus::Export { continue; }
			if let syn::Visibility::Public(_) = m.vis { continue; }
			let mut names = Vec::new();
			for use_item in items.iter() {
				if let syn::Item::Use(u) = use_item {
					if let syn::Visibility::Public(_) = u.vis {} else { continue; }
					if u.leading_colon.is_some() || export_status(&u.attrs) != ExportStatus::Export { continue; }
					let mut these = Vec::new();
					if reexported_names(&u.tree, &m.ident, &mut these) { names.extend(these); }
				}
			}
			if !names.is_empty() { reexports.push((m.ident.clone(), names)); }
		}
	}
	for (mod_ident, names) in reexports {
		let mod_idx = items.iter().position(|item| if let syn::Item::Mod(m) = item { m.ident == mod_ident } else { false }).unwrap();
		let collides = {
			let priv_items = if let syn::Item::Mod(m) = &items[mod_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			priv_items.iter().any(|priv_item| {
				if let syn::Item::Use(u) = priv_item {
					if let syn::UseTree::Path(p) = &u.tree { if p.ident == "super" { return true; } }
				}
				match item_decl_ident(priv_item) {
					Some(id) => items.iter().any(|item| item_decl_ident(item) == Some(id)),
					None => false,
				}
			})
		};
		if collides {
			eprintln!("Not hoisting the public re-exports of private module {}::{} as its contents would conflict with its parent's", module, mod_ident);
			continue;
		}
		let mut priv_items = if let syn::Item::Mod(m) = &mut items[mod_idx] {
			core::mem::replace(&mut m.content.as_mut().unwrap().1, Vec::new())
		} else { unreachable!() };
		for priv_item in priv_items.iter_mut() {
			let reexported = match item_decl_ident(priv_item) {
				Some(id) => if let syn::Item::Mod(_) = priv_item { false } else { names.iter().any(|n| id == n) },
				None => false,
			};
			if !reexported {
				if let Some(vis) = item_vis_mut(priv_item) {
					if let syn::Visibility::Public(_) = vis {
						*vis = syn::Visibility::Crate(syn::VisCrate { crate_token: syn::Token![crate](Span::call_site()) });
					}
				}
			}
		}
		// Drop the re-exports themselves (now that the items are declared here)
		items.retain(|item| if let syn::Item::Use(u) = item {
			if let syn::Visibility::Public(_) = u.vis {
				u.leading_colon.is_some() || !reexported_names(&u.tree, &mod_ident, &mut Vec::new())
			} else { true }
		} else { true });
		let mod_idx = items.iter().position(|item| if let syn::Item::Mod(m) = item { m.ident == mod_ident } else { false }).unwrap();
		let tail = items.split_off(mod_idx + 1);
		items.extend(priv_items);
		items.extend(tail);
		eprintln!("Mapping the items {} publicly re-exports from its private module {} as if they were declared in it", module, mod_ident);
		hoisted_mods.insert(format!("{}::{}", module, mod_ident), module.to_owned());
	}
}

/// Like `hoist_private_reexports`, for a public module which re-exports types declared in a
/// private sibling module - `pub(crate) mod peer_state; pub mod service { pub use
/// super::peer_state::PaymentMethod; }`. As the private module is not the re-exporting
/// module's own, only the re-exported structs and enums themselves are moved into the
/// re-exporting module, along with their impl blocks (which are thus resolved with the
/// re-exporting module's imports; derived impls are written with absolute paths and do not
/// care). `items` are the items of the module containing both modules.
fn hoist_sibling_reexports(module: &str, items: &mut Vec<syn::Item>, hoisted: &mut HashMap<String, String>) {
	let priv_mods: Vec<syn::Ident> = items.iter().filter_map(|item| if let syn::Item::Mod(m) = item {
		if m.content.is_none() || export_status(&m.attrs) != ExportStatus::Export { return None; }
		if let syn::Visibility::Public(_) = m.vis { None } else { Some(m.ident.clone()) }
	} else { None }).collect();
	// (re-exporting module, private module, re-exported names)
	let mut reexports: Vec<(syn::Ident, syn::Ident, Vec<String>)> = Vec::new();
	for item in items.iter() {
		let child = if let syn::Item::Mod(m) = item { m } else { continue; };
		if let syn::Visibility::Public(_) = child.vis {} else { continue; }
		if export_status(&child.attrs) != ExportStatus::Export { continue; }
		let child_items = if let Some((_, child_items)) = &child.content { child_items } else { continue; };
		for child_item in child_items.iter() {
			let u = if let syn::Item::Use(u) = child_item { u } else { continue; };
			if let syn::Visibility::Public(_) = u.vis {} else { continue; }
			if u.leading_colon.is_some() || export_status(&u.attrs) != ExportStatus::Export { continue; }
			let super_tree = match &u.tree { syn::UseTree::Path(p) if p.ident == "super" => &*p.tree, _ => continue };
			for priv_mod in priv_mods.iter() {
				let mut names = Vec::new();
				if reexported_names(super_tree, priv_mod, &mut names) && !names.is_empty() {
					reexports.push((child.ident.clone(), priv_mod.clone(), names));
				}
			}
		}
	}
	for (child_ident, priv_ident, names) in reexports {
		let is_named_type = |item: &syn::Item, name: &String| match item {
			syn::Item::Struct(s) => s.ident == name && matches!(s.vis, syn::Visibility::Public(_)),
			syn::Item::Enum(e) => e.ident == name && matches!(e.vis, syn::Visibility::Public(_)),
			_ => false,
		};
		let impl_for = |item: &syn::Item, name: &String| if let syn::Item::Impl(i) = item {
			if let syn::Type::Path(p) = &*i.self_ty {
				p.qself.is_none() && p.path.segments.len() == 1 && p.path.segments[0].ident == name
			} else { false }
		} else { false };
		let mod_items = |items: &Vec<syn::Item>, ident: &syn::Ident| items.iter().position(|item|
			if let syn::Item::Mod(m) = item { m.ident == *ident } else { false }).unwrap();
		let priv_idx = mod_items(items, &priv_ident);
		let child_idx = mod_items(items, &child_ident);
		let movable = {
			let priv_items = if let syn::Item::Mod(m) = &items[priv_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			let child_items = if let syn::Item::Mod(m) = &items[child_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			names.iter().all(|name| priv_items.iter().any(|item| is_named_type(item, name)) &&
				!child_items.iter().any(|item| item_decl_ident(item).map(|id| id == name).unwrap_or(false)))
		};
		if !movable {
			eprintln!("Not hoisting the public re-exports of private module {}::{} in {}::{} as they are not all types (or would conflict)", module, priv_ident, module, child_ident);
			continue;
		}
		let mut moved = Vec::new();
		if let syn::Item::Mod(m) = &mut items[priv_idx] {
			let priv_items = &mut m.content.as_mut().unwrap().1;
			let mut kept = Vec::with_capacity(priv_items.len());
			for item in priv_items.drain(..) {
				if names.iter().any(|name| is_named_type(&item, name) || impl_for(&item, name)) {
					moved.push(item);
				} else {
					kept.push(item);
				}
			}
			*priv_items = kept;
		}
		if let syn::Item::Mod(m) = &mut items[child_idx] {
			let child_items = &mut m.content.as_mut().unwrap().1;
			// Drop the re-exports themselves (now that the types are declared here)
			child_items.retain(|item| if let syn::Item::Use(u) = item {
				if let (syn::Visibility::Public(_), syn::UseTree::Path(p)) = (&u.vis, &u.tree) {
					!(p.ident == "super" && reexported_names(&p.tree, &priv_ident, &mut Vec::new()))
				} else { true }
			} else { true });
			child_items.extend(moved);
		}
		for name in names {
			eprintln!("Mapping {} which {}::{} publicly re-exports from the private module {}::{} as if it were declared in it", name, module, child_ident, module, priv_ident);
			hoisted.insert(format!("{}::{}::{}", module, priv_ident, name), format!("{}::{}::{}", module, child_ident, name));
		}
	}
}

impl FullLibraryAST {
	/// Maps a path naming an item through a hoisted private module (see
	/// `hoist_private_reexports`), or a hoisted item itself (see `hoist_sibling_reexports`),
	/// to the path the item was hoisted to.
	pub fn unhoisted_path(&self, path: String) -> String {
		for (hoisted, new_path) in self.hoisted_mods.iter() {
			if path.starts_with(hoisted.as_str()) && (path.len() == hoisted.len() || path[hoisted.len()..].starts_with("::")) {
				// (Private modules themselves are still where they were)
				if path.len() == hoisted.len() && self.modules.contains_key(new_path) { continue; }
				return format!("{}{}", new_path, &path[hoisted.len()..]);
			}
		}
		path
	}

	fn load_module(&mut self, module: String, attrs: Vec<syn::Attribute>, mut items: Vec<syn::Item>) {
		if module != "" {
			hoist_private_reexports(&module, &mut items, &mut self.hoisted_mods);
			hoist_sibling_reexports(&module, &mut items, &mut self.hoisted_mods);
		}
		let mut non_mod_items = Vec::with_capacity(items.len());
		let mut submods = Vec::with_capacity(items.len());
		for item in items.drain(..) {
			match item {
				syn::Item::Mod(m) if m.content.is_some() => {
					if export_status(&m.attrs) == ExportStatus::Export {
						if let syn::Visibility::Public(_) = m.vis {
							let modident = format!("{}", m.ident);
							let modname = if module != "" {
								module.clone() + "::" + &modident
							} else {
								self.dependencies.insert(m.ident);
								modident.clone()
							};
							self.load_module(modname, m.attrs, m.content.unwrap().1);
							submods.push(modident);
						} else {
							non_mod_items.push(syn::Item::Mod(m));
						}
					}
				},
				syn::Item::Mod(_) => panic!("--pretty=expanded output should never have non-body modules"),
				syn::Item::ExternCrate(c) => {
					if export_status(&c.attrs) == ExportStatus::Export {
						self.dependencies.insert(c.ident.clone());
					}
					non_mod_items.push(syn::Item::ExternCrate(c));
				},
				_ => { non_mod_items.push(item); }
			}
		}
		self.modules.insert(module, ASTModule { attrs, items: non_mod_items, submods });
	}

	pub fn load_lib(lib: syn::File) -> Self {
		assert_eq!(export_status(&lib.attrs), ExportStatus::Export);
		let mut res = Self { modules: HashMap::default(), dependencies: HashSet::new(), hoisted_mods: HashMap::new() };
		res.load_module("".to_owned(), lib.attrs, lib.items);
		res
	}
}

/// List of manually-generated types which are clonable
fn initial_clonable_types() -> HashSet<String> {
	let mut res = HashSet::new();
	res.insert("crate::c_types::U5".to_owned());
	res.insert("crate::c_types::U128".to_owned());
	res.insert("crate::c_types::ThreeBytes".to_owned());
	res.insert("crate::c_types::FourBytes".to_owned());
	res.insert("crate::c_types::TwelveBytes".to_owned());
	res.insert("crate::c_types::SixteenBytes".to_owned());
	res.insert("crate::c_types::TwentyBytes".to_owned());
	res.insert("crate::c_types::ThirtyTwoBytes".to_owned());
	res.insert("crate::c_types::EightU16s".to_owned());
	res.insert("crate::c_types::SecretKey".to_owned());
	res.insert("crate::c_types::PublicKey".to_owned());
	res.insert("crate::c_types::TweakedPublicKey".to_owned());
	res.insert("crate::c_types::Transaction".to_owned());
	res.insert("crate::c_types::Witness".to_owned());
	res.insert("crate::c_types::Address".to_owned());
	res.insert("crate::c_types::WitnessVersion".to_owned());
	res.insert("crate::c_types::WitnessProgram".to_owned());
	res.insert("crate::c_types::TxIn".to_owned());
	res.insert("crate::c_types::TxOut".to_owned());
	res.insert("crate::c_types::ECDSASignature".to_owned());
	res.insert("crate::c_types::SchnorrSignature".to_owned());
	res.insert("crate::c_types::RecoverableSignature".to_owned());
	res.insert("crate::c_types::BigEndianScalar".to_owned());
	res.insert("crate::c_types::Bech32Error".to_owned());
	res.insert("crate::c_types::Secp256k1Error".to_owned());
	res.insert("crate::c_types::IOError".to_owned());
	res.insert("crate::c_types::Error".to_owned());
	res.insert("crate::c_types::Str".to_owned());

	// Because some types are manually-mapped to CVec_u8Z we may end up checking if its clonable
	// before we ever get to constructing the type fully via
	// `write_c_mangled_container_path_intern` (which will add it here too), so we have to manually
	// add it on startup.
	res.insert("crate::c_types::derived::CVec_u8Z".to_owned());

	// write_c_type_intern writes the empty string for the empty tuple. In order to ensure
	// COption_NoneZ is marked clonable, we have to support "cloning" "".
	res.insert("".to_owned());

	res
}

/// Top-level struct tracking everything which has been defined while walking the crate.
pub struct CrateTypes<'a> {
	/// This may contain structs or enums, but only when either is mapped as
	/// struct X { inner: *mut originalX, .. }
	pub opaques: HashMap<String, (&'a syn::Ident, &'a syn::Generics)>,
	/// structs that weren't exposed
	pub priv_structs: HashMap<String, &'a syn::Generics>,
	/// Generic structs which were dropped from `opaques` as their parameters are not understood
	/// and they have no aliases to be exported through. Functions mentioning them are skipped.
	pub unexportable_generics: HashSet<String>,
	/// Enums which are mapped as C enums with conversion functions
	pub mirrored_enums: HashMap<String, &'a syn::ItemEnum>,
	/// Traits which are mapped as a pointer + jump table
	pub traits: HashMap<String, &'a syn::ItemTrait>,
	/// Aliases from paths to some other Type
	pub type_aliases: HashMap<String, syn::Type>,
	/// Value is an alias to Key (maybe with some generics)
	pub reverse_alias_map: HashMap<String, Vec<(String, syn::PathArguments)>>,
	/// Set of containers which are clonable
	clonable_types: RefCell<HashSet<String>>,
	/// Traits whose C trait structs must be Clone although the trait itself does not require
	/// it: those bounding parameters which `#[derive(Clone)]`s, `Clone` impls or `Clone`
	/// bounds in the mapped crates require to be Clone, and their subtraits (see
	/// note_clone_requirements). Resolved trait paths, filled during the first pass.
	pub clone_required_traits: HashSet<String>,
	/// The traits in clone_required_traits, by AST object identity (see walk_supertraits)
	clone_required_trait_ptrs: HashSet<usize>,
	/// Opaque structs which are passed for parameters the mapped code requires to be Clone
	/// (`CM: Deref + Clone where CM::Target: AChannelManager`): the single implementors of
	/// non-exported traits bounding such parameters (see
	/// TypeResolver::is_single_implementor_trait). Where the native struct is not Clone
	/// itself, the C struct's Rust-level Clone hands out further non-owning references to the
	/// same object, like the reference which is passed for the parameter to begin with.
	pub clone_required_implementors: HashSet<String>,
	/// Bounds inferred for generic structs' type parameters which the struct leaves unbounded,
	/// from their inherent impl blocks (see impl_param_bounds), keyed by the identity of the
	/// struct's `syn::Generics` and the type parameter's position.
	pub inferred_param_bounds: HashMap<usize, HashMap<usize, Vec<&'a syn::TypeParamBound>>>,
	/// The same, keyed by the struct's path (for impl blocks on the struct, whose own generics
	/// list the struct's parameters in order)
	pub inferred_param_bounds_by_path: HashMap<String, HashMap<usize, Vec<&'a syn::TypeParamBound>>>,
	/// Set of traits for which the crate provides a blanket implementation for any type which
	/// derefs to an implementation of the trait.
	deref_impld_traits: RefCell<HashSet<String>>,
	/// Key impls Value
	pub trait_impls: HashMap<String, Vec<String>>,
	/// Value impls Key
	pub traits_impld: HashMap<String, Vec<String>>,
	/// The full set of modules in the crate(s)
	pub lib_ast: &'a FullLibraryAST,
}

impl<'a> CrateTypes<'a> {
	pub fn new(libast: &'a FullLibraryAST) -> Self {
		CrateTypes {
			opaques: HashMap::new(), mirrored_enums: HashMap::new(), traits: HashMap::new(),
			type_aliases: HashMap::new(), reverse_alias_map: HashMap::new(),
			priv_structs: HashMap::new(),
			unexportable_generics: HashSet::new(),
			clonable_types: RefCell::new(initial_clonable_types()),
			clone_required_traits: HashSet::new(), clone_required_trait_ptrs: HashSet::new(),
			clone_required_implementors: HashSet::new(),
			inferred_param_bounds: HashMap::new(), inferred_param_bounds_by_path: HashMap::new(),
			deref_impld_traits: RefCell::new(HashSet::new()),
			trait_impls: HashMap::new(), traits_impld: HashMap::new(),
			lib_ast: &libast,
		}
	}
	pub fn set_clonable(&self, object: String) {
		self.clonable_types.borrow_mut().insert(object);
	}
	/// Returns true if the given trait's C struct must be Clone without the trait requiring it
	/// (see clone_required_traits), ie a `Clone` supertrait is synthesized for it.
	pub fn trait_requires_clone(&self, t: &syn::ItemTrait) -> bool {
		self.clone_required_trait_ptrs.contains(&(t as *const syn::ItemTrait as usize))
	}
	/// Sets the final clone_required_traits (after supertrait propagation)
	pub fn finalize_clone_required_traits(&mut self, paths: HashSet<String>) {
		self.clone_required_trait_ptrs = paths.iter()
			.filter_map(|p| self.traits.get(p).map(|t| (*t as *const syn::ItemTrait) as usize)).collect();
		self.clone_required_traits = paths;
	}
	pub fn set_deref_impld(&self, trait_path: String) {
		self.deref_impld_traits.borrow_mut().insert(trait_path);
	}
	pub fn is_deref_impld(&self, trait_path: &str) -> bool {
		self.deref_impld_traits.borrow().contains(trait_path)
	}
	pub fn is_clonable(&self, object: &str) -> bool {
		self.clonable_types.borrow().contains(object)
	}
}

/// A struct which tracks resolving rust types into C-mapped equivalents, exists for one specific
/// module but contains a reference to the overall CrateTypes tracking.
pub struct TypeResolver<'mod_lifetime, 'crate_lft: 'mod_lifetime> {
	pub module_path: &'mod_lifetime str,
	pub crate_types: &'mod_lifetime CrateTypes<'crate_lft>,
	pub types: ImportResolver<'mod_lifetime, 'crate_lft>,
}

/// For an inherent impl block on a generic struct (`impl<W: Bound> Struct<W>`), returns the
/// struct's ident and, per type-parameter position of the struct, the bounds the impl places
/// on the parameter substituted there (inline and in the where clause). Used to infer the
/// bounds of parameters the struct itself leaves unbounded (eg `SyncFundingBuilder<W>`).
pub fn impl_param_bounds<'a>(i: &'a syn::ItemImpl) -> Option<(String, Vec<(usize, Vec<&'a syn::TypeParamBound>)>)> {
	if i.trait_.is_some() { return None; }
	let p = if let syn::Type::Path(p) = &*i.self_ty { p } else { return None };
	let seg = p.path.segments.last()?;
	let args = if let syn::PathArguments::AngleBracketed(a) = &seg.arguments { a } else { return None };
	let mut res = Vec::new();
	let mut type_idx = 0;
	for arg in args.args.iter() {
		match arg {
			syn::GenericArgument::Type(syn::Type::Path(ap)) => {
				if let Some(id) = ap.path.get_ident() {
					let param = i.generics.params.iter().find_map(|gp|
						if let syn::GenericParam::Type(tp) = gp { if tp.ident == *id { Some(tp) } else { None } } else { None });
					if let Some(tp) = param {
						let mut bounds: Vec<&syn::TypeParamBound> = tp.bounds.iter().collect();
						if let Some(wc) = &i.generics.where_clause {
							for pred in wc.predicates.iter() {
								if let syn::WherePredicate::Type(t) = pred {
									if let syn::Type::Path(bp) = &t.bounded_ty {
										if bp.path.get_ident() == Some(id) { bounds.extend(t.bounds.iter()); }
									}
								}
							}
						}
						if !bounds.is_empty() { res.push((type_idx, bounds)); }
					}
				}
				type_idx += 1;
			},
			syn::GenericArgument::Type(_) => { type_idx += 1; },
			_ => {},
		}
	}
	Some((format!("{}", seg.ident), res))
}

/// The values of well-known constants used as array lengths in the mapped code (eg
/// `[u8; PUBLIC_KEY_SIZE]`), which are defined in dependencies rather than the mapped crates
/// and so cannot be read from the AST.
pub fn well_known_array_len_const(path: &str) -> Option<&'static str> {
	match path {
		"bitcoin::secp256k1::constants::PUBLIC_KEY_SIZE"|"secp256k1::constants::PUBLIC_KEY_SIZE" => Some("33"),
		"bitcoin::secp256k1::constants::SECRET_KEY_SIZE"|"secp256k1::constants::SECRET_KEY_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::MESSAGE_SIZE"|"secp256k1::constants::MESSAGE_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::SCHNORR_PUBLIC_KEY_SIZE"|"secp256k1::constants::SCHNORR_PUBLIC_KEY_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::SCHNORR_SIGNATURE_SIZE"|"secp256k1::constants::SCHNORR_SIGNATURE_SIZE" => Some("64"),
		"bitcoin::secp256k1::constants::COMPACT_SIGNATURE_SIZE"|"secp256k1::constants::COMPACT_SIGNATURE_SIZE" => Some("64"),
		_ => None,
	}
}

impl<'a, 'c: 'a> TypeResolver<'a, 'c> {
	pub fn new(module_path: &'a str, types: ImportResolver<'a, 'c>, crate_types: &'a CrateTypes<'c>) -> Self {
		Self { module_path, types, crate_types }
	}

	// *************************************************
	// *** Well know type and conversion definitions ***
	// *************************************************

	/// Returns true we if can just skip passing this to C entirely
	pub fn skip_path(&self, full_path: &str) -> bool {
		full_path == "bitcoin::secp256k1::Secp256k1" ||
		full_path == "bitcoin::secp256k1::Signing" ||
		full_path == "bitcoin::secp256k1::Verification"
	}

	/// Returns true if the object is a primitive and is mapped as-is with no conversion
	/// whatsoever.
	pub fn is_primitive(&self, full_path: &str) -> bool {
		match full_path {
			"bool" => true,
			"i64" => true,
			"i32" => true,
			"f64" => true,
			"u64" => true,
			"u32" => true,
			"u16" => true,
			"u8" => true,
			"usize" => true,
			_ => false,
		}
	}
	/// Gets the C-mapped type for types which are outside of the crate, or which are manually
	/// ignored by for some reason need mapping anyway.
	fn c_type_from_path<'b>(&self, full_path: &'b str, is_ref: bool, _ptr_for_ref: bool) -> Option<&'b str> {
		if self.is_primitive(full_path) {
			return Some(full_path);
		}
		match full_path {
			// Note that no !is_ref types can map to an array because Rust and C's call semantics
			// for arrays are different (https://github.com/eqrion/cbindgen/issues/528)

			"[u8; 33]" if !is_ref => Some("crate::c_types::ThirtyThreeBytes"),
			"[u8; 32]" if !is_ref => Some("crate::c_types::ThirtyTwoBytes"),
			"[u8; 20]" if !is_ref => Some("crate::c_types::TwentyBytes"),
			"[u8; 16]" if !is_ref => Some("crate::c_types::SixteenBytes"),
			"[u8; 12]" if !is_ref => Some("crate::c_types::TwelveBytes"),
			"[u8; 4]" if !is_ref => Some("crate::c_types::FourBytes"),
			"[u8; 3]" if !is_ref => Some("crate::c_types::ThreeBytes"), // Used for RGB values
			"[u16; 32]" if !is_ref => Some("crate::c_types::ThirtyTwoU16s"),

			"str" => Some("crate::c_types::Str"),
			"alloc::string::String"|"String"|"std::path::PathBuf" => Some("crate::c_types::Str"),

			"bitcoin::address::Address"|"bitcoin::Address" => Some("crate::c_types::Address"),

			"std::time::Duration"|"core::time::Duration" => Some("u64"),
			"std::time::SystemTime" => Some("u64"),
			"std::io::Error"|"lightning::io::Error"|"lightning::io::ErrorKind" => Some("crate::c_types::IOError"),
			"std::io::ErrorKind" => Some("crate::c_types::IOError"),
			"core::fmt::Arguments" if is_ref => Some("crate::c_types::Str"),

			"core::convert::Infallible" => Some("crate::c_types::NotConstructable"),

			"bitcoin::bech32::Error"|"bech32::Error"
				if !is_ref => Some("crate::c_types::Bech32Error"),
			"bitcoin::secp256k1::Error"|"secp256k1::Error"
				if !is_ref => Some("crate::c_types::Secp256k1Error"),

			"core::num::ParseIntError" => Some("crate::c_types::Error"),
			"core::str::Utf8Error" => Some("crate::c_types::Error"),

			"bitcoin::bech32::u5"|"bech32::u5" => Some("crate::c_types::U5"),
			"u128" => Some("crate::c_types::U128"),
			"core::num::NonZeroU8" => Some("u8"),
			"core::num::NonZeroU64" => Some("u64"),

			"secp256k1::PublicKey"|"bitcoin::secp256k1::PublicKey" => Some("crate::c_types::PublicKey"),
			"bitcoin::key::TweakedPublicKey" => Some("crate::c_types::TweakedPublicKey"),
			"bitcoin::secp256k1::ecdsa::Signature" => Some("crate::c_types::ECDSASignature"),
			"bitcoin::secp256k1::schnorr::Signature" => Some("crate::c_types::SchnorrSignature"),
			"bitcoin::secp256k1::ecdsa::RecoverableSignature" => Some("crate::c_types::RecoverableSignature"),
			"bitcoin::secp256k1::SecretKey" if is_ref  => Some("*const [u8; 32]"),
			"bitcoin::secp256k1::SecretKey" if !is_ref => Some("crate::c_types::SecretKey"),
			"bitcoin::secp256k1::KeyPair"|"bitcoin::secp256k1::Keypair" if !is_ref => Some("crate::c_types::SecretKey"),
			"bitcoin::secp256k1::Scalar" if is_ref  => Some("*const crate::c_types::BigEndianScalar"),
			"bitcoin::secp256k1::Scalar" if !is_ref => Some("crate::c_types::BigEndianScalar"),
			"bitcoin::secp256k1::ecdh::SharedSecret" if !is_ref => Some("crate::c_types::ThirtyTwoBytes"),

			"bitcoin::Amount"|"bitcoin::amount::Amount" => Some("u64"),
			"bitcoin::SignedAmount"|"bitcoin::amount::SignedAmount" => Some("i64"),
			"bitcoin::FeeRate"|"bitcoin::fee_rate::FeeRate" => Some("u64"),
			"bitcoin::Weight" => Some("u64"),
			"bitcoin::Sequence" => Some("u32"),

			"bitcoin::script::Script"|"bitcoin::Script" => Some("crate::c_types::u8slice"),
			"bitcoin::script::ScriptBuf"|"bitcoin::ScriptBuf" => Some("crate::c_types::derived::CVec_u8Z"),
			"bitcoin::OutPoint"|"bitcoin::transaction::OutPoint" => Some("crate::lightning::chain::transaction::OutPoint"),
			"bitcoin::transaction::Transaction"|"bitcoin::Transaction" => Some("crate::c_types::Transaction"),
			"bitcoin::Witness" => Some("crate::c_types::Witness"),
			"bitcoin::TxIn"|"bitcoin::transaction::TxIn" if !is_ref => Some("crate::c_types::TxIn"),
			"bitcoin::TxOut"|"bitcoin::transaction::TxOut" => Some("crate::c_types::TxOut"),
			"bitcoin::network::constants::Network"|"bitcoin::network::Network"|"bitcoin::Network" => Some("crate::bitcoin::network::Network"),
			"bitcoin::WitnessVersion"|"bitcoin::address::WitnessVersion" => Some("crate::c_types::WitnessVersion"),
			"bitcoin::WitnessProgram"|"bitcoin::address::WitnessProgram" => Some("crate::c_types::WitnessProgram"),
			"bitcoin::block::Header" if is_ref  => Some("*const [u8; 80]"),
			"bitcoin::block::Block" if is_ref  => Some("crate::c_types::u8slice"),

			"bitcoin::locktime::absolute::LockTime" => Some("u32"),

			"bitcoin::Psbt"|"bitcoin::psbt::PartiallySignedTransaction" if !is_ref => Some("crate::c_types::derived::CVec_u8Z"),

			"bitcoin::PubkeyHash"|"bitcoin::hash_types::PubkeyHash"|
			"bitcoin::WPubkeyHash"|"bitcoin::hash_types::WPubkeyHash"|
			"bitcoin::ScriptHash"|"bitcoin::ScriptHash"
				if !is_ref => Some("crate::c_types::TwentyBytes"),
			"bitcoin::PubkeyHash"|"bitcoin::hash_types::PubkeyHash"|
			"bitcoin::WPubkeyHash"|"bitcoin::hash_types::WPubkeyHash"|
			"bitcoin::ScriptHash"|"bitcoin::ScriptHash"
				if is_ref => Some("*const [u8; 20]"),
			"bitcoin::WScriptHash"|"bitcoin::WScriptHash"
				if is_ref => Some("*const [u8; 32]"),

			// Newtypes that we just expose in their original form.
			"bitcoin::Txid"|"bitcoin::hash_types::Txid"|"bitcoin::BlockHash"|"bitcoin::hash_types::BlockHash"|"bitcoin::hashes::sha256::Hash"|"bitcoin::constants::ChainHash"
				if is_ref  => Some("*const [u8; 32]"),
			"bitcoin::Txid"|"bitcoin::hash_types::Txid"|"bitcoin::BlockHash"|"bitcoin::hash_types::BlockHash"|"bitcoin::hashes::sha256::Hash"|"bitcoin::constants::ChainHash"|"bitcoin::hashes::sha256::Hash"
				if !is_ref => Some("crate::c_types::ThirtyTwoBytes"),
			"bitcoin::secp256k1::Message" if !is_ref => Some("crate::c_types::ThirtyTwoBytes"),
			"bitcoin::secp256k1::Message" if is_ref => Some("*const [u8; 32]"),
			"lightning::types::payment::PaymentHash"|"lightning_types::payment::PaymentHash"
			|"lightning::types::payment::PaymentPreimage"|"lightning_types::payment::PaymentPreimage"
			|"lightning::types::payment::PaymentSecret"|"lightning_types::payment::PaymentSecret"
			|"lightning::ln::channelmanager::PaymentId"|"lightning::ln::channelmanager::InterceptId"
			|"lightning::sign::KeyMaterial"|"lightning::chain::ClaimId"
				if is_ref => Some("*const [u8; 32]"),
			"lightning::types::payment::PaymentHash"|"lightning_types::payment::PaymentHash"
			|"lightning::types::payment::PaymentPreimage"|"lightning_types::payment::PaymentPreimage"
			|"lightning::types::payment::PaymentSecret"|"lightning_types::payment::PaymentSecret"
			|"lightning::ln::channelmanager::PaymentId"|"lightning::ln::channelmanager::InterceptId"
			|"lightning::sign::KeyMaterial"|"lightning::chain::ClaimId"
				if !is_ref => Some("crate::c_types::ThirtyTwoBytes"),

			"lightning::util::ser::LengthLimitedRead"|"lightning::io::Read" => Some("crate::c_types::u8slice"),

			_ => None,
		}
	}

	// *************************************************
	// *** Type definition during main.rs processing ***
	// *************************************************

	pub fn maybe_resolve_path(&self, p_arg: &syn::Path, generics: Option<&GenericTypes>) -> Option<String> {
		self.types.maybe_resolve_path(p_arg, generics)
	}
	pub fn resolve_path(&self, p: &syn::Path, generics: Option<&GenericTypes>) -> String {
		self.maybe_resolve_path(p, generics).unwrap()
	}
}
