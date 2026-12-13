// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Converts a rust crate into a rust crate containing a number of C-exported wrapper functions and
//! classes (which is exportable using cbindgen).
//! In general, supports convering:
//!  * structs as a pointer to the underlying type (either owned or not owned),
//!  * traits as a void-ptr plus a jump table,
//!  * enums as an equivalent enum with all the inner fields mapped to the mapped types,
//!  * certain containers (tuples, slices, Vecs, Options, and Results currently) to a concrete
//!    version of a defined container template.
//!
//! It also generates relevant memory-management functions and free-standing functions with
//! parameters mapped.

use std::collections::{HashMap, hash_map, HashSet};
use std::env;
use std::io::Read;
use std::iter::FromIterator;
use std::process;

use proc_macro2::Span;
use syn::parse_quote;

mod types;
mod blocks;
mod uniffi_gen;
use types::*;

/// str.rsplit_once but with an older MSRV
fn rsplit_once<'a>(inp: &'a str, pattern: &str) -> Option<(&'a str, &'a str)> {
	let mut iter = inp.rsplitn(2, pattern);
	let second_entry = iter.next().unwrap();
	Some((iter.next().unwrap(), second_entry))
}

macro_rules! walk_supertraits { ($t: expr, $types: expr, ($( $($pat: pat)|* => $e: expr),*) ) => { {
	let types_opt: Option<&TypeResolver> = $types;
	// Traits whose C structs must be Clone because the mapped code requires parameters bounded
	// by them to be Clone are walked with a synthesized Clone supertrait (see
	// CrateTypes::clone_required_traits)
	let synthesized_clone: Option<syn::TypeParamBound> = match types_opt {
		Some(types) if types.crate_types.trait_requires_clone(&*$t) => Some(syn::parse_quote!(Clone)),
		_ => None,
	};
	let declared = if $t.colon_token.is_some() { Some($t.supertraits.iter()) } else { None };
	for st in declared.into_iter().flatten().chain(synthesized_clone.iter()) {
		match st {
			syn::TypeParamBound::Trait(supertrait) => {
				if supertrait.paren_token.is_some() || supertrait.lifetimes.is_some() {
					unimplemented!();
				}
				// First try to resolve path to find in-crate traits, but if that doesn't work
				// assume its a prelude trait (eg Clone, etc) and just use the single ident.
				if let Some(types) = types_opt {
					if let Some(path) = types.maybe_resolve_path(&supertrait.path, None) {
						let last_seg = supertrait.path.segments.iter().last().unwrap();
						match (&path as &str, &last_seg.ident, &last_seg.arguments) {
							$( $($pat)|* => $e, )*
						}
						continue;
					}
				}
				if let Some(ident) = supertrait.path.get_ident() {
					match (&format!("{}", ident) as &str, &ident, &syn::PathArguments::None) {
						$( $($pat)|* => $e, )*
					}
				} else if types_opt.is_some() {
					panic!("Supertrait unresolvable and not single-ident");
				}
			},
			syn::TypeParamBound::Lifetime(_) => unimplemented!(),
		}
	}
} } }

macro_rules! get_module_type_resolver {
	($type_in_module: expr, $crate_types: expr) => { {
		let module: &str = &$type_in_module;
		let mut module_iter = module.rsplitn(2, "::");
		module_iter.next().unwrap();
		let module = module_iter.next().unwrap();
		let imports = ImportResolver::new(module.splitn(2, "::").next().unwrap(), &$crate_types.lib_ast,
				module, &$crate_types.lib_ast.modules.get(module).unwrap().items);
		TypeResolver::new(module, imports, $crate_types)
	} }
}

fn create_alias_for_impl<F: FnMut(syn::ItemImpl, &mut TypeResolver)>(resolved_path: String, i: &syn::ItemImpl, types: &mut TypeResolver, mut callback: F) {
	if let Some(aliases) = types.crate_types.reverse_alias_map.get(&resolved_path).cloned() {
		let mut gen_types = Some(GenericTypes::new(Some(resolved_path.clone())));
		if !gen_types.as_mut().unwrap().learn_generics(&i.generics, types) {
			gen_types = None;
		}
		let alias_module = rsplit_once(&resolved_path, "::").unwrap().0;

		'alias_impls: for (alias_resolved, arguments) in aliases {
			let mut new_ty_generics = Vec::new();
			let mut new_ty_bounds = Vec::new();
			let mut need_generics = false;

			let alias_resolver_override;
			let alias_resolver = if alias_module != types.module_path {
				alias_resolver_override = ImportResolver::new(types.types.crate_name, &types.crate_types.lib_ast,
					alias_module, &types.crate_types.lib_ast.modules.get(alias_module).unwrap().items);
				&alias_resolver_override
			} else { &types.types };
			let mut where_clause = syn::WhereClause { where_token: syn::Token![where](Span::call_site()),
				predicates: syn::punctuated::Punctuated::new()
			};
			for (idx, gen) in i.generics.params.iter().enumerate() {
				match gen {
					syn::GenericParam::Type(type_param) => {
						'bounds_check: for bound in type_param.bounds.iter() {
							if let syn::TypeParamBound::Trait(trait_bound) = bound {
								// Derivable prelude-trait bounds (eg a derived Clone impl's
								// `F: Clone`) hold for any mappable argument
								if let Some(ident) = single_ident_generic_path_to_ident(&trait_bound.path) {
									match &format!("{}", ident) as &str {
										"Clone"|"Copy"|"Debug"|"PartialEq"|"Eq"|"PartialOrd"|"Ord"|"Hash"|"Default"|"Send"|"Sync"|"Sized" => continue 'bounds_check,
										_ => {},
									}
								}
								if let syn::PathArguments::AngleBracketed(ref t) = &arguments {
									// Impls with parameters beyond the alias' arguments (eg
									// `impl<T, Rhs: Borrow<Self>> BitOrAssign<Rhs> for Features<T>`)
									// cannot be instantiated for the alias
									if idx >= t.args.len() {
										eprintln!("Skipping impl on {} as it has generic parameters beyond the alias' arguments", alias_resolved);
										continue 'alias_impls;
									}
									if let syn::GenericArgument::Type(syn::Type::Path(p)) = &t.args[idx] {
										let generic_bound = types.maybe_resolve_path(&trait_bound.path, None)
											.unwrap_or_else(|| format!("{}::{}", types.module_path, single_ident_generic_path_to_ident(&trait_bound.path).unwrap()));

										if let Some(generic_arg) = alias_resolver.maybe_resolve_path(&p.path, None) {
											new_ty_generics.push((type_param.ident.clone(), syn::Type::Path(p.clone())));
											if let Some(traits_impld) = types.crate_types.trait_impls.get(&generic_arg) {
												for trait_impld in traits_impld {
													if *trait_impld == generic_bound { continue 'bounds_check; }
												}
												eprintln!("struct {}'s generic arg {} didn't match bound {}", alias_resolved, generic_arg, generic_bound);
												continue 'alias_impls;
											} else {
												eprintln!("struct {}'s generic arg {} didn't match bound {}", alias_resolved, generic_arg, generic_bound);
												continue 'alias_impls;
											}
										} else if gen_types.is_some() {
											let resp =  types.maybe_resolve_path(&p.path, gen_types.as_ref());
											if generic_bound == "core::ops::Deref" && resp.is_some() {
												new_ty_bounds.push((type_param.ident.clone(),
													string_path_to_syn_path("core::ops::Deref")));
												let mut bounds = syn::punctuated::Punctuated::new();
												bounds.push(syn::TypeParamBound::Trait(syn::TraitBound {
													paren_token: None,
													modifier: syn::TraitBoundModifier::None,
													lifetimes: None,
													path: string_path_to_syn_path(&types.resolve_path(&p.path, gen_types.as_ref())),
												}));
												let mut path = string_path_to_syn_path(&format!("{}::Target", type_param.ident));
												path.leading_colon = None;
												where_clause.predicates.push(syn::WherePredicate::Type(syn::PredicateType {
													lifetimes: None,
													bounded_ty: syn::Type::Path(syn::TypePath { qself: None, path }),
													colon_token: syn::Token![:](Span::call_site()),
													bounds,
												}));
											} else {
												new_ty_generics.push((type_param.ident.clone(),
													gen_types.as_ref().resolve_type(&syn::Type::Path(p.clone())).clone()));
											}
											need_generics = true;
										} else {
											unimplemented!();
										}
									} else { unimplemented!(); }
								} else { unimplemented!(); }
							} else { unimplemented!(); }
						}
					},
					syn::GenericParam::Lifetime(_) => {},
					syn::GenericParam::Const(_) => unimplemented!(),
				}
			}
			let mut params = syn::punctuated::Punctuated::new();
			let alias = string_path_to_syn_path(&alias_resolved);
			let real_aliased =
				if need_generics {
					let alias_generics = types.crate_types.opaques.get(&alias_resolved).unwrap().1;

					// If we need generics on the alias, create impl generic bounds...
					assert_eq!(new_ty_generics.len() + new_ty_bounds.len(), i.generics.params.len());
					let mut args = syn::punctuated::Punctuated::new();
					for (ident, param) in new_ty_generics.drain(..) {
						// TODO: We blindly assume that generics in the type alias and
						// the aliased type have the same names, which we really shouldn't.
						if alias_generics.params.iter().any(|generic|
							if let syn::GenericParam::Type(t) = generic { t.ident == ident } else { false })
						{
							args.push(parse_quote!(#ident));
						}
						params.push(syn::GenericParam::Type(syn::TypeParam {
							attrs: Vec::new(),
							ident,
							colon_token: None,
							bounds: syn::punctuated::Punctuated::new(),
							eq_token: Some(syn::token::Eq(Span::call_site())),
							default: Some(param),
						}));
					}
					for (ident, param) in new_ty_bounds.drain(..) {
						// TODO: We blindly assume that generics in the type alias and
						// the aliased type have the same names, which we really shouldn't.
						if alias_generics.params.iter().any(|generic|
							if let syn::GenericParam::Type(t) = generic { t.ident == ident } else { false })
						{
							args.push(parse_quote!(#ident));
						}
						params.push(syn::GenericParam::Type(syn::TypeParam {
							attrs: Vec::new(),
							ident,
							colon_token: Some(syn::token::Colon(Span::call_site())),
							bounds: syn::punctuated::Punctuated::from_iter(
								Some(syn::TypeParamBound::Trait(syn::TraitBound {
									path: param, paren_token: None, lifetimes: None,
									modifier: syn::TraitBoundModifier::None,
								}))
							),
							eq_token: None,
							default: None,
						}));
					}
					// ... and swap the last segment of the impl self_ty to use the generic bounds.
					let mut res = alias.clone();
					res.segments.last_mut().unwrap().arguments = syn::PathArguments::AngleBracketed(syn::AngleBracketedGenericArguments {
						colon2_token: None,
						lt_token: syn::token::Lt(Span::call_site()),
						args,
						gt_token: syn::token::Gt(Span::call_site()),
					});
					res
				} else { alias.clone() };
			callback(syn::ItemImpl {
				attrs: i.attrs.clone(),
				brace_token: syn::token::Brace(Span::call_site()),
				defaultness: None,
				generics: syn::Generics {
					lt_token: None,
					params,
					gt_token: None,
					where_clause: Some(where_clause),
				},
				impl_token: syn::Token![impl](Span::call_site()),
				items: i.items.clone(),
				self_ty: Box::new(syn::Type::Path(syn::TypePath { qself: None, path: real_aliased })),
				trait_: i.trait_.clone(),
				unsafety: None,
			}, types);
		}
	} else {
		eprintln!("Not implementing anything for {} due to it being marked not exported", resolved_path);
	}
}


// ********************************
// *** File/Crate Walking Logic ***
// ********************************


/// Walk the FullLibraryAST, determining if impl aliases need to be marked cloneable.
/// Checks whether the given impl block (whose self type is the generic parameter `self_ident`)
/// requires `self_ident` to deref to an implementation of the trait named by `trait_path` -
/// either via a `Deref<Target = T>` bound with `T` bounded by the trait, or via a
/// `self_ident::Target: Trait` where-clause predicate.
fn blanket_derefs_to_impl(i: &syn::ItemImpl, self_ident: &syn::Ident, trait_path: &syn::Path) -> bool {
	let trait_ident = &trait_path.segments.last().unwrap().ident;
	// Look for a `Deref<Target = T>` bound on `self_ident` with `T: Trait`.
	for param in i.generics.params.iter() {
		if let syn::GenericParam::Type(t) = param {
			if t.ident != *self_ident { continue; }
			for bound in t.bounds.iter() {
				if let syn::TypeParamBound::Trait(tr) = bound {
					let seg = tr.path.segments.last().unwrap();
					if seg.ident != "Deref" { continue; }
					if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
						for arg in args.args.iter() {
							if let syn::GenericArgument::Binding(b) = arg {
								if b.ident != "Target" { continue; }
								if let syn::Type::Path(target) = &b.ty {
									if let Some(target_ident) = target.path.get_ident() {
										// Is the deref target a param bounded by the trait?
										for target_param in i.generics.params.iter() {
											if let syn::GenericParam::Type(tp) = target_param {
												if tp.ident != *target_ident { continue; }
												for tb in tp.bounds.iter() {
													if let syn::TypeParamBound::Trait(ttr) = tb {
														if ttr.path.segments.last().unwrap().ident == *trait_ident {
															return true;
														}
													}
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	// Look for a `self_ident::Target: Trait` where-clause predicate.
	if let Some(wh) = &i.generics.where_clause {
		for pred in wh.predicates.iter() {
			if let syn::WherePredicate::Type(t) = pred {
				if let syn::Type::Path(p) = &t.bounded_ty {
					if p.path.segments.len() == 2 && p.path.segments[0].ident == *self_ident &&
							p.path.segments[1].ident == "Target" {
						for bound in t.bounds.iter() {
							if let syn::TypeParamBound::Trait(tr) = bound {
								if tr.path.segments.last().unwrap().ident == *trait_ident {
									return true;
								}
							}
						}
					}
				}
			}
		}
	}
	false
}

fn walk_ast_second_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let ASTModule { ref attrs, ref items, .. } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);

		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);
		let mut types = TypeResolver::new(module, import_resolver, crate_types);

		for item in items.iter() {
			match item {
				syn::Item::Impl(i) => {
					match export_status(&i.attrs) {
						ExportStatus::Export => {},
						ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
					}
					if let Some(trait_path) = i.trait_.as_ref() {
						if path_matches_nongeneric(&trait_path.1, &["core", "clone", "Clone"]) ||
						   path_matches_nongeneric(&trait_path.1, &["Clone"])
						{
							if let &syn::Type::Path(ref p) = &*i.self_ty {
								if let Some(resolved_path) = types.maybe_resolve_path(&p.path, None) {
									create_alias_for_impl(resolved_path, i, &mut types, |aliased_impl, types| {
										if let &syn::Type::Path(ref p) = &*aliased_impl.self_ty {
											if let Some(resolved_aliased_path) = types.maybe_resolve_path(&p.path, None) {
												crate_types.set_clonable("crate::".to_owned() + &resolved_aliased_path);
											}
										}
									});
								}
							}
						}
					}
					// Detect blanket implementations of a trait for any type which derefs to an
					// implementation of the trait. When one exists, the concrete trait structs we
					// generate get their implementation of the trait via the blanket impl (through
					// their `Deref` to the `*Ref` type), so we must not generate our own
					// (conflicting) implementation.
					if let Some(trait_path) = i.trait_.as_ref() {
						if let &syn::Type::Path(ref p) = &*i.self_ty {
							if let Some(self_ident) = p.path.get_ident() {
								let self_is_generic_param = i.generics.params.iter().any(|param|
									if let syn::GenericParam::Type(t) = param { t.ident == *self_ident } else { false });
								if self_is_generic_param && blanket_derefs_to_impl(i, self_ident, &trait_path.1) {
									if let Some(resolved_trait) = types.maybe_resolve_path(&trait_path.1, None) {
										crate_types.set_deref_impld(resolved_trait);
									}
								}
							}
						}
					}
				}
				_ => {}
			}
		}
	}
}

fn bound_is_clone(bound: &syn::TypeParamBound) -> bool {
	if let syn::TypeParamBound::Trait(t) = bound {
		path_matches_nongeneric(&t.path, &["core", "clone", "Clone"]) || path_matches_nongeneric(&t.path, &["Clone"])
	} else { false }
}

fn has_derive_clone(attrs: &[syn::Attribute]) -> bool {
	attrs.iter().any(|attr| attr.path.is_ident("derive") && match attr.parse_meta() {
		Ok(syn::Meta::List(l)) => l.nested.iter().any(|n|
			if let syn::NestedMeta::Meta(syn::Meta::Path(p)) = n { p.is_ident("Clone") } else { false }),
		_ => false,
	})
}

/// Notes the traits whose C trait structs must be Clone because the given generics require
/// parameters bounded by them to be Clone: all type parameters if `all_params` (ie for a
/// `#[derive(Clone)]`), otherwise those bounded by `Clone` inline or in the where clause.
/// `outer_generics` provides the bounds of enclosing (impl-level) parameters which a method's
/// where clause may reference (eg `ChannelManager::new`'s `where L: Clone`). Parameters bounded
/// through `Deref` count via their `P::Target: Trait` predicates, as the C bindings substitute
/// the trait struct (which derefs to itself) for them.
fn note_clone_requirements(generics: &syn::Generics, outer_generics: Option<&syn::Generics>, all_params: bool, extra_bounds: &HashMap<String, Vec<&syn::TypeParamBound>>, resolver: &ImportResolver, crate_types: &mut CrateTypes) {
	let mut scopes: Vec<(&syn::Generics, bool)> = vec![(generics, all_params)];
	if let Some(outer) = outer_generics { scopes.push((outer, false)); }
	let mut clone_params = HashSet::new();
	for (gens, all) in scopes.iter() {
		for param in gens.params.iter() {
			if let syn::GenericParam::Type(tp) = param {
				if *all || tp.bounds.iter().any(bound_is_clone) { clone_params.insert(format!("{}", tp.ident)); }
			}
		}
		if let Some(wh) = &gens.where_clause {
			for pred in wh.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if let syn::Type::Path(p) = &t.bounded_ty {
						if let Some(id) = p.path.get_ident() {
							if t.bounds.iter().any(bound_is_clone) { clone_params.insert(format!("{}", id)); }
						}
					}
				}
			}
		}
	}
	if clone_params.is_empty() { return; }
	for (gens, _) in scopes.iter() {
		let inferred = crate_types.inferred_param_bounds.get(&(*gens as *const syn::Generics as usize)).cloned();
		let mut type_idx = 0;
		for param in gens.params.iter() {
			if let syn::GenericParam::Type(tp) = param {
				let this_idx = type_idx;
				type_idx += 1;
				if !clone_params.contains(&format!("{}", tp.ident)) { continue; }
				// (Bounds the struct leaves to its impl blocks count too)
				let mut bounds: Vec<&syn::TypeParamBound> = if tp.bounds.is_empty() {
					inferred.as_ref().and_then(|m| m.get(&this_idx)).cloned().unwrap_or_default()
				} else { tp.bounds.iter().collect() };
				if let Some(extra) = extra_bounds.get(&format!("{}", tp.ident)) { bounds.extend(extra.iter().cloned()); }
				for bound in bounds.iter() {
					if let syn::TypeParamBound::Trait(tb) = bound {
						if let Some(resolved) = resolver.maybe_resolve_path(&tb.path, None) {
							crate_types.clone_required_traits.insert(resolved);
						}
					}
				}
			}
		}
		if let Some(wh) = &gens.where_clause {
			for pred in wh.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if let syn::Type::Path(p) = &t.bounded_ty {
						let segs: Vec<String> = p.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect();
						let applies = match segs.len() {
							1 => clone_params.contains(&segs[0]),
							2 => clone_params.contains(&segs[0]) && segs[1] == "Target",
							_ => false,
						};
						if !applies { continue; }
						for bound in t.bounds.iter() {
							if let syn::TypeParamBound::Trait(tb) = bound {
								if let Some(resolved) = resolver.maybe_resolve_path(&tb.path, None) {
									crate_types.clone_required_traits.insert(resolved);
								}
							}
						}
					}
				}
			}
		}
	}
}

/// Notes the Clone requirements (see note_clone_requirements) arising from one item (of the
/// given module items)
fn note_item_clone_requirements<'a>(item: &'a syn::Item, items: &'a [syn::Item], resolver: &ImportResolver, crate_types: &mut CrateTypes<'a>) {
	let no_extra = HashMap::new();
	match item {
		syn::Item::Struct(s) if has_derive_clone(&s.attrs) =>
			note_clone_requirements(&s.generics, None, true, &no_extra, resolver, crate_types),
		syn::Item::Enum(e) if has_derive_clone(&e.attrs) =>
			note_clone_requirements(&e.generics, None, true, &no_extra, resolver, crate_types),
		syn::Item::Fn(f) => note_clone_requirements(&f.sig.generics, None, false, &no_extra, resolver, crate_types),
		syn::Item::Impl(i) => {
			// Bounds the self type's struct leaves to its impl blocks apply to the impl's
			// parameters substituted for them (eg the (expanded) derived Clone impl's
			// `W: Clone` on `SyncFundingBuilder<W>`, where another impl bounds `W:
			// CoinSelectionSourceSync`)
			let mut extra: HashMap<String, Vec<&'a syn::TypeParamBound>> = HashMap::new();
			if let syn::Type::Path(p) = &*i.self_ty {
				if let Some(seg) = p.path.segments.last() {
					let st = items.iter().find_map(|it| if let syn::Item::Struct(st) = it {
						if st.ident == seg.ident { Some(st) } else { None } } else { None });
					if let (Some(st), syn::PathArguments::AngleBracketed(args)) = (st, &seg.arguments) {
						if let Some(inferred) = crate_types.inferred_param_bounds.get(&(&st.generics as *const syn::Generics as usize)) {
							let mut type_idx = 0;
							for arg in args.args.iter() {
								if let syn::GenericArgument::Type(ty) = arg {
									if let syn::Type::Path(ap) = ty {
										if let (Some(id), Some(b)) = (ap.path.get_ident(), inferred.get(&type_idx)) {
											extra.entry(format!("{}", id)).or_insert_with(Vec::new).extend(b.iter().cloned());
										}
									}
									type_idx += 1;
								}
							}
						}
					}
				}
			}
			if let Some((_, trait_path, _)) = &i.trait_ {
				if path_matches_nongeneric(trait_path, &["core", "clone", "Clone"]) || path_matches_nongeneric(trait_path, &["Clone"]) {
					note_clone_requirements(&i.generics, None, false, &extra, resolver, crate_types);
				}
			}
			for impl_item in i.items.iter() {
				if let syn::ImplItem::Method(m) = impl_item {
					note_clone_requirements(&m.sig.generics, Some(&i.generics), false, &extra, resolver, crate_types);
				}
			}
		},
		_ => {},
	}
}

fn walk_private_mod<'a>(ast_storage: &'a FullLibraryAST, orig_crate: &str, module: String, items: &'a syn::ItemMod, crate_types: &mut CrateTypes<'a>) {
	let import_resolver = ImportResolver::new(orig_crate, ast_storage, &module, &items.content.as_ref().unwrap().1);
	for item in items.content.as_ref().unwrap().1.iter() {
		note_item_clone_requirements(item, &items.content.as_ref().unwrap().1, &import_resolver, crate_types);
		match item {
			syn::Item::Mod(m) => walk_private_mod(ast_storage, orig_crate, format!("{}::{}", module, m.ident), m, crate_types),
			syn::Item::Impl(i) => {
				if let &syn::Type::Path(ref p) = &*i.self_ty {
					if let Some(trait_path) = i.trait_.as_ref() {
						if let Some(tp) = import_resolver.maybe_resolve_path(&trait_path.1, None) {
							if let Some(sp) = import_resolver.maybe_resolve_path(&p.path, None) {
								match crate_types.trait_impls.entry(sp.clone()) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push(tp.clone()); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![tp.clone()]); },
								}
								match crate_types.traits_impld.entry(tp) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push(sp); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![sp]); },
								}
							}
						}
					}
				}
			},
			_ => {},
		}
	}
}

/// Walk the FullLibraryAST, deciding how things will be mapped and adding tracking to CrateTypes.
/// Records the bounds generic structs' inherent impl blocks place on parameters the structs
/// themselves leave unbounded (see CrateTypes::inferred_param_bounds), for the given items
/// (and their private submodules).
fn infer_param_bounds<'a>(module: &str, items: &'a [syn::Item], crate_types: &mut CrateTypes<'a>) {
	for item in items.iter() {
		match item {
			syn::Item::Impl(i) => {
				if let Some((struct_ident, bounds)) = impl_param_bounds(i) {
					let st = items.iter().find_map(|it| if let syn::Item::Struct(st) = it {
						if format!("{}", st.ident) == struct_ident { Some(st) } else { None } } else { None });
					if let Some(st) = st {
						for (idx, b) in bounds {
							let unbounded = st.generics.params.iter().filter_map(|p| if let syn::GenericParam::Type(tp) = p { Some(tp) } else { None })
								.nth(idx).map(|tp| tp.bounds.is_empty()).unwrap_or(false);
							if unbounded {
								crate_types.inferred_param_bounds.entry(&st.generics as *const syn::Generics as usize)
									.or_insert_with(HashMap::new).entry(idx).or_insert_with(|| b.clone());
								crate_types.inferred_param_bounds_by_path.entry(format!("{}::{}", module, struct_ident))
									.or_insert_with(HashMap::new).entry(idx).or_insert(b);
							}
						}
					}
				}
			},
			syn::Item::Mod(m) => {
				if let Some((_, sub_items)) = &m.content { infer_param_bounds(&format!("{}::{}", module, m.ident), sub_items, crate_types); }
			},
			_ => {},
		}
	}
}

fn walk_ast_first_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &mut CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		infer_param_bounds(module, &astmod.items, crate_types);
	}
	for (module, astmod) in ast_storage.modules.iter() {
		let ASTModule { ref attrs, ref items, submods: _ } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);

		for item in items.iter() {
			note_item_clone_requirements(item, items, &import_resolver, crate_types);
			match item {
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {
						let struct_path = format!("{}::{}", module, s.ident);
						match export_status(&s.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => {
								crate_types.priv_structs.insert(struct_path, &s.generics);
								continue
							},
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						crate_types.opaques.insert(struct_path, (&s.ident, &s.generics));
					}
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export|ExportStatus::NotImplementable => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						}
						let trait_path = format!("{}::{}", module, t.ident);
						walk_supertraits!(t, None, (
							("Clone", _, _) => {
								crate_types.set_clonable("crate::".to_owned() + &trait_path);
							},
							(_, _, _) => {}
						) );
						crate_types.traits.insert(trait_path, &t);
					}
				},
				syn::Item::Type(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						let type_path = format!("{}::{}", module, t.ident);
						// Aliases of primitives (eg `type SerialId = u64`) are resolved to the
						// primitive wherever they are used, like non-path aliases
						let aliases_primitive = if let syn::Type::Path(p) = &*t.ty {
							match import_resolver.maybe_resolve_path(&p.path, None).as_deref() {
								Some("u8")|Some("u16")|Some("u32")|Some("u64")|Some("u128")|Some("usize")|
								Some("i8")|Some("i16")|Some("i32")|Some("i64")|Some("f32")|Some("f64")|Some("bool") => true,
								_ => false,
							}
						} else { false };
						match &*t.ty {
							syn::Type::Path(p) if !aliases_primitive => {
								// If its a path with no generics, assume we don't map the aliased type and map it opaque
								let args_obj = p.path.segments.last().unwrap().arguments.clone();
								match crate_types.reverse_alias_map.entry(import_resolver.maybe_resolve_path(&p.path, None).unwrap()) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push((type_path.clone(), args_obj)); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![(type_path.clone(), args_obj)]); },
								}

								crate_types.opaques.insert(type_path, (&t.ident, &t.generics));
							},
							_ => {
								crate_types.type_aliases.insert(type_path, import_resolver.resolve_imported_refs((*t.ty).clone()));
							}
						}
					}
				},
				syn::Item::Enum(e) if is_enum_opaque(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						let enum_path = format!("{}::{}", module, e.ident);
						crate_types.opaques.insert(enum_path, (&e.ident, &e.generics));
					}
				},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						// (Uninhabited enums are not mapped, see writeln_enum)
						if e.variants.is_empty() { continue; }
						let enum_path = format!("{}::{}", module, e.ident);
						crate_types.mirrored_enums.insert(enum_path, &e);
					}
				},
				syn::Item::Impl(i) => {
					if let &syn::Type::Path(ref p) = &*i.self_ty {
						if let Some(trait_path) = i.trait_.as_ref() {
							if path_matches_nongeneric(&trait_path.1, &["core", "clone", "Clone"]) ||
							   path_matches_nongeneric(&trait_path.1, &["Clone"]) {
								if let Some(full_path) = import_resolver.maybe_resolve_path(&p.path, None) {
									crate_types.set_clonable("crate::".to_owned() + &full_path);
								}
							}
							if let Some(tp) = import_resolver.maybe_resolve_path(&trait_path.1, None) {
								if let Some(sp) = import_resolver.maybe_resolve_path(&p.path, None) {
									match crate_types.trait_impls.entry(sp.clone()) {
										hash_map::Entry::Occupied(mut e) => { e.get_mut().push(tp.clone()); },
										hash_map::Entry::Vacant(e) => { e.insert(vec![tp.clone()]); },
									}
									match crate_types.traits_impld.entry(tp) {
										hash_map::Entry::Occupied(mut e) => { e.get_mut().push(sp); },
										hash_map::Entry::Vacant(e) => { e.insert(vec![sp]); },
									}
								}
							}
						}
					}
				},
				syn::Item::Mod(m) => walk_private_mod(ast_storage, orig_crate, format!("{}::{}", module, m.ident), m, crate_types),
				_ => {},
			}
		}
	}

	// Traits with a supertrait which cannot be mapped (eg the sealed ForwardTlvsInfo, whose
	// supertrait lives in a private module) can neither be implemented by foreign code nor
	// exported, so are not mapped at all.
	let mut sealed = Vec::new();
	for (path, t) in crate_types.traits.iter() {
		let resolver = get_module_type_resolver!(path, crate_types);
		let mut mappable = true;
		walk_supertraits!(t, Some(&resolver), (
			(s, i, _) => {
				let handled = crate_types.traits.contains_key(s) || s == "lightning::util::ser::Writeable" ||
					match &format!("{}", i) as &str {
						"Clone"|"Eq"|"PartialEq"|"Hash"|"Debug"|"Send"|"Sync"|"Sized"|"Default"|"Copy"|"PartialOrd"|"Ord" => true,
						_ => false,
					};
				if !handled { mappable = false; }
			}
		) );
		if !mappable { sealed.push(path.clone()); }
	}
	for path in sealed {
		eprintln!("Not mapping trait {} as it has a supertrait which cannot be mapped", path);
		crate_types.traits.remove(&path);
	}

	// Generic structs whose parameters are not understood are only exported through their
	// aliases (see writeln_struct). Where none exist (eg typestate builders), the struct is
	// not exported at all, and references to it (eg in functions returning the builder) must
	// not be mapped either, so treat it like a no-export struct.
	fn find_unexportable_generic_structs(module: &str, items: &[syn::Item], crate_types: &CrateTypes, unexportable: &mut Vec<String>) {
		for item in items.iter() {
			match item {
				syn::Item::Struct(s) if !s.generics.params.is_empty() => {
					let path = format!("{}::{}", module, s.ident);
					if !crate_types.opaques.contains_key(&path) || crate_types.reverse_alias_map.contains_key(&path) { continue; }
					let resolver = get_module_type_resolver!(path, crate_types);
					let mut gen_types = GenericTypes::new(Some(path.clone()));
					if !gen_types.learn_generics(&s.generics, &resolver) {
						unexportable.push(path);
					}
				},
				syn::Item::Mod(m) => {
					if let Some((_, sub_items)) = &m.content {
						find_unexportable_generic_structs(&format!("{}::{}", module, m.ident), sub_items, crate_types, unexportable);
					}
				},
				_ => {},
			}
		}
	}
	let mut unexportable = Vec::new();
	for (module, astmod) in ast_storage.modules.iter() {
		find_unexportable_generic_structs(module, &astmod.items, crate_types, &mut unexportable);
	}
	for path in unexportable {
		eprintln!("Not exporting {} as its generic parameters are not understood and it has no aliases", path);
		let (_, generics) = crate_types.opaques.remove(&path).unwrap();
		crate_types.priv_structs.insert(path.clone(), generics);
		crate_types.unexportable_generics.insert(path);
	}

	// Traits whose C structs must be Clone: those noted above (bounding parameters which the
	// mapped code requires to be Clone), and their subtraits. Traits declaring Clone themselves
	// already get a cloned callback, so need no synthesized supertrait.
	let mut required: HashSet<String> = crate_types.clone_required_traits.iter()
		.filter(|p| crate_types.traits.contains_key(*p)).cloned().collect();
	// Non-exported traits bounding such parameters map as their single (opaque) implementor,
	// whose C struct is then what must be Clone (see CrateTypes::clone_required_implementors)
	let implementors: HashSet<String> = crate_types.clone_required_traits.iter()
		.filter(|p| !crate_types.traits.contains_key(*p))
		.filter_map(|p| crate_types.traits_impld.get(p))
		.filter(|impls| impls.len() == 1 && crate_types.opaques.contains_key(&impls[0]))
		.map(|impls| impls[0].clone()).collect();
	crate_types.clone_required_implementors = implementors;
	loop {
		let mut added = Vec::new();
		for (path, t) in crate_types.traits.iter() {
			if required.contains(path) { continue; }
			let resolver = get_module_type_resolver!(path, crate_types);
			walk_supertraits!(t, Some(&resolver), (
				(s, _i, _) => { if required.contains(s) { added.push(path.clone()); } }
			) );
		}
		if added.is_empty() { break; }
		for p in added { required.insert(p); }
	}
	// Aliases of clonable generic structs are clonable
	let alias_clonables: Vec<String> = crate_types.reverse_alias_map.iter().filter(|(real, _)| crate_types.is_clonable(&format!("crate::{}", real)))
		.flat_map(|(_, aliases)| aliases.iter().map(|(alias, _)| format!("crate::{}", alias))).collect();
	for alias in alias_clonables { crate_types.set_clonable(alias); }
	required.retain(|p| !crate_types.traits.get(p).unwrap().supertraits.iter().any(bound_is_clone));
	for p in required.iter() {
		eprintln!("Trait {} must be Clone as the mapped code requires implementations to be", p);
		crate_types.set_clonable("crate::".to_owned() + p);
	}
	crate_types.finalize_clone_required_traits(required);
}

fn main() {
	let args: Vec<String> = env::args().collect();
	if args.len() != 2 {
		eprintln!("Usage: uniffi/src/dir");
		process::exit(1);
	}

	// First parse the full crate's ASTs, caching them so that we can hold references to the AST
	// objects in other datastructures:
	let mut lib_src = String::new();
	std::io::stdin().lock().read_to_string(&mut lib_src).unwrap();
	let lib_syntax = syn::parse_file(&lib_src).expect("Unable to parse file");
	let libast = FullLibraryAST::load_lib(lib_syntax);

	// ...then walk the ASTs tracking what types we will map, and how, so that we can resolve them
	// when parsing other file ASTs...
	let mut libtypes = CrateTypes::new(&libast);
	walk_ast_first_pass(&libast, &mut libtypes);

	// ... using the generated data, determine a few additional fields, specifically which type
	// aliases are to be clone-able...
	walk_ast_second_pass(&libast, &libtypes);

	// ... finally, build the uniffi-exported crate.
	let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
	uniffi_gen::write_uniffi_crate(&libast, &libtypes, &uniffi_types, &args[1]);
}
