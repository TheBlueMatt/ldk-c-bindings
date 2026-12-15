// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Converts a rust crate into a rust crate containing a number of uniffi-exported wrapper
//! objects, using the AST and the crate-wide tables built in main.rs.
//!
//! In broad strokes (see lightning-uniffi/README.md for the full set of mapping rules; what
//! cannot be mapped is marked as not exported to bindings upstream, or fails the generation, see
//! unmapped_errors), this maps:
//!  * structs (and enums which are not mapped as plain uniffi enums) as uniffi `Object`s wrapping
//!    the underlying native Rust type,
//!  * enums where all variants have no fields as plain (mirrored) uniffi `Enum`s,
//!  * (de)serialization of objects as `write` methods and `read` constructors where the native
//!    type implements the relevant `lightning::util::ser` traits,
//!  * getters for public fields of objects where the field type is trivially mappable (ints,
//!    bools, Strings, byte arrays/Vecs, other mapped objects or enums, and Options/Vecs thereof),
//!  * traits as a handle object holding "some implementation" - a dispatch enum over the mapped
//!    native implementors, called natively, and (where foreign code may implement the trait)
//!    implementations of a uniffi callback interface - see writeln_trait_dispatch.
//!
//! The crate's README documents every mapping rule.

use std::collections::{HashMap, HashSet};
use std::io::Write;

use proc_macro2::TokenTree;

use crate::types::*;
use crate::blocks::writeln_docs;

thread_local! {
	/// Why the mapping attempt in progress was abandoned, see [`skip`].
	static SKIP_REASON: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
	/// The public, exported API items which were not mapped, with the reason for each. Each of
	/// them fails the generation (see unmapped_errors) unless a stated rule covers it (see
	/// skipped_by_rule): what bindings leave out is what upstream marks as not exported.
	static UNMAPPED: std::cell::RefCell<std::collections::BTreeMap<(String, String), String>> =
		std::cell::RefCell::new(std::collections::BTreeMap::new());
	/// Items which were mapped in some way after all (eg an arguments struct whose constructor's
	/// arguments are taken by the function reading with it), and thus never belong in `UNMAPPED`.
	static MAPPED: std::cell::RefCell<HashSet<(String, String)>> = std::cell::RefCell::new(HashSet::new());
	/// The builder-style methods of types which are not `Clone` which a method writer came
	/// across (see builder_style_needs_clone), as "Type::method". Finding any fails the
	/// generation: main checks the crate for them before anything is written (see
	/// builder_style_offenders), and this once more afterwards.
	static BUILDER_STYLE_ERRORS: std::cell::RefCell<std::collections::BTreeSet<String>> =
		std::cell::RefCell::new(std::collections::BTreeSet::new());
	/// Why trait candidates could not be mapped (as of the last attempt), by trait path.
	static TRAIT_SKIPS: std::cell::RefCell<HashMap<String, String>> = std::cell::RefCell::new(HashMap::new());
	/// Why lifetime-bound structs are not exported as views (see decide_views), by struct path.
	static VIEW_SKIPS: std::cell::RefCell<HashMap<String, String>> = std::cell::RefCell::new(HashMap::new());
	/// The native types of the value objects (those holding their native value behind a lock,
	/// rather than sharing it via an `Arc`) whose native type is a concrete instantiation of a
	/// generic type rather than simply the type at the object's own path, by object path. See
	/// [`value_inst_ty`].
	static VALUE_INST_TYS: std::cell::RefCell<HashMap<String, String>> = std::cell::RefCell::new(HashMap::new());
	/// The mirrored enums (and structs mirrored as error enums) whose values hold a mapped
	/// object somewhere in a variant's fields, by path. See [`decide_object_holding_mirrors`].
	static OBJECT_HOLDING_MIRRORS: std::cell::RefCell<HashSet<String>> = std::cell::RefCell::new(HashSet::new());
}

/// Finds the mirrored enums (and structs mirrored as error enums) whose values hold a mapped
/// object in some field, directly or inside another such mirror: plain values which nonetheless
/// carry a handle with state of its own (see FieldConv::holds_object). Decided once, before
/// anything is written, purely from the types the fields name.
fn decide_object_holding_mirrors(libast: &FullLibraryAST, uniffi: &UniffiTypes) {
	let mut holding: HashSet<String> = HashSet::new();
	loop {
		let mut found = Vec::new();
		for (module, astmod) in libast.modules.iter() {
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, libast, module, &astmod.items);
			for item in astmod.items.iter() {
				let (ident, field_tys): (&syn::Ident, Vec<&syn::Type>) = match item {
					syn::Item::Enum(e) => (&e.ident, e.variants.iter().flat_map(|var| var.fields.iter().map(|field| &field.ty)).collect()),
					syn::Item::Struct(s) => (&s.ident, s.fields.iter().map(|field| &field.ty).collect()),
					_ => continue,
				};
				let path = format!("{}::{}", module, ident);
				if holding.contains(&path) { continue; }
				if !uniffi.mirror_enums.contains(&path) && !uniffi.mirror_structs.contains_key(&path) { continue; }
				let mut held = Vec::new();
				for ty in field_tys {
					collect_ty_paths(ty, &resolver, &|candidate| holding.contains(candidate) ||
						(uniffi.objects.contains_key(candidate) && !uniffi.mirror_enums.contains(candidate)), &mut held);
				}
				if !held.is_empty() { found.push(path); }
			}
		}
		if found.is_empty() { break; }
		holding.extend(found);
	}
	OBJECT_HOLDING_MIRRORS.with(|mirrors| *mirrors.borrow_mut() = holding);
}

/// The sentence documenting that a method hands out a copy of (part of) the state of the object
/// `ident` it is called on. Emitted on every synthesized accessor, and every native method
/// returning a reference, whose result holds a mapped object (see FieldConv::holds_object):
/// a handle of its own, which changing does nothing to the object it was read from. `setter`
/// names the method which writes a changed value back, where there is one.
fn write_copy_out_docs<W: Write>(w: &mut W, prefix: &str, ident: &str, setter: Option<&str>) {
	if let Some(setter) = setter {
		writeln!(w, "{}/// The returned value is a copy: changing it does not change this {}. To change this", prefix, ident).unwrap();
		writeln!(w, "{}/// {}, pass the changed value to `{}`.", prefix, ident, setter).unwrap();
	} else {
		writeln!(w, "{}/// The returned value is a copy: changing it does not change this {}.", prefix, ident).unwrap();
	}
}

/// The sentence documenting that a setter of the object `ident` stores a copy of the mapped
/// object(s) it is passed (see FieldConv::holds_object) rather than the object passed itself.
fn write_copy_in_docs<W: Write>(w: &mut W, prefix: &str, ident: &str) {
	writeln!(w, "{}/// This stores a copy of `val`: later changes to the value passed do not change this {}.", prefix, ident).unwrap();
}

// What the generated docs say about object lifetimes is written by the functions below and by
// nothing else, in one vocabulary: a holder *keeps* what it holds *alive*, *releases* it when it
// lets go, and an object is *freed* once everything holding it has released it. The whole
// story is the crate-level section (see writeln_crate_lifetime_docs), which each paragraph
// points to by its title; the README has it under the same title.

/// The title of the crate-level (and README) section on object lifetimes
const LIFETIMES_SECTION: &str = "Object lifetimes and reference cycles";

/// The crate-level section on object lifetimes, which the docs of the generated crate start
/// with: paragraph by paragraph (a paragraph starting with "```" is a code block, written out
/// as it is). The README has the same paragraphs under the same title.
const LIFETIMES_DOC: &[&str] = &[
	"Every object of these bindings refers to a native object, and native objects are shared: one is kept alive by every \
	 foreign-language object referring to it (each call returning it makes a new one) and by every native object holding it, \
	 and is freed when the last of them has released it. A foreign-language object releases the native one when it is freed \
	 itself - collected, or destroyed explicitly where the language has that, as with Kotlin's `destroy()`/`close()`. That \
	 does not free a native object which native code still holds, and such an object goes on working: the application need \
	 not hold on to anything it has passed to native code.",
	"The same goes for the implementations of traits written in a foreign language. Whatever was given an implementation \
	 (wrapped in its `Any{Trait}` handle) keeps it alive for as long as it holds it, whether or not the application still \
	 refers to it: a `ChainMonitor` its `Persist`, a `PeerManager` the socket descriptors of its connected peers. The \
	 constructors, setters and methods which keep what they are passed say so in their documentation; everything else only \
	 uses an implementation for the duration of the call.",
	"**Cycles are never freed.** An implementation which keeps alive - directly, through other objects, or through one of \
	 their handles - an object which holds that implementation forms a cycle through native memory, which no garbage \
	 collector sees: neither is ever freed, nor is anything either of them holds. A `Persist` implementation with a \
	 reference to the `ChainMonitor` it persists for (to call `channel_monitor_updated`), a socket with a reference to the \
	 `PeerManager` it delivers data to, or an event handler with a reference to the `BackgroundProcessor` it was given to \
	 (usually through an application object which has everything; the processor's thread then never stops) keeps most of \
	 a node alive after the application has dropped all of it. What makes a cycle is the object holding the \
	 implementation: an event handler which holds only the `ChannelManager` forms none, as nothing the `ChannelManager` \
	 holds leads back to the handler.",
	"The shortest cycle is an implementation which stores a handle of itself (`val handle = AnySocketDescriptor(this)`). \
	 Make handles where they are passed instead (or keep one in a weak reference, and make a new one when that is empty): \
	 they are cheap, and all handles of one implementation are the same implementation to native code (compared by the \
	 implementation's own `eq`/`hash` where the trait has them).",
	"**Hold weakly in the implementation, strongly in the application - the same object.** The way to avoid a cycle is the \
	 language's own weak reference (`WeakReference` in Kotlin and Java, `weak var` in Swift, `weakref.ref` in Python): the \
	 implementation holds a weak reference to the foreign-language object it needs, and the application holds that very \
	 object for as long as the node runs. When the application drops its objects, everything is freed.",
	"```kotlin\n\
	 class NodePersister : Persist {\n\
	 \x20   // (`var chainMonitor: ChainMonitor?` would be the cycle: the ChainMonitor keeps this\n\
	 \x20   // persister alive, and this persister would keep the ChainMonitor alive.)\n\
	 \x20   var chainMonitor: WeakReference<ChainMonitor>? = null\n\
	 \n\
	 \x20   // Called once an update which was reported as in progress is safely stored\n\
	 \x20   fun stored(channelId: ChannelId, updateId: ULong) {\n\
	 \x20       chainMonitor?.get()?.channelMonitorUpdated(channelId, updateId)\n\
	 \x20   }\n\
	 \x20   // ... persistNewChannel, updatePersistedChannel, ...\n\
	 }\n\
	 \n\
	 class Node(broadcaster: AnyBroadcasterInterface, logger: AnyLogger, fees: AnyFeeEstimator,\n\
	 \x20       keys: KeysManager) {\n\
	 \x20   private val persister = NodePersister()\n\
	 \x20   // Held here for as long as the node runs: the very object the persister refers to weakly\n\
	 \x20   val chainMonitor = ChainMonitor(null, broadcaster, logger, fees, AnyPersist(persister),\n\
	 \x20       keys.asEntropySource(), keys.asNodeSigner().getPeerStorageKey(), false)\n\
	 \x20   init { persister.chainMonitor = WeakReference(chainMonitor) }\n\
	 }\n\
	 ```",
	"The weak reference is to that one foreign-language object, not to the native object behind it. If the application \
	 does not keep the very object the weak reference points at - keeping, say, only the `ChannelManager`, which holds the \
	 `ChainMonitor` natively - the weak reference is cleared while the native object is still in use (at once where objects \
	 are reference counted, at some later collection otherwise), and what the implementation does through it silently stops \
	 happening. A `Persist` implementation which completes its writes later then still receives every update but can \
	 report none as complete: the channel stays paused without any error - payments simply never leave - and nothing can \
	 complete the update afterwards, as no call returns a `ChainMonitor` object again. An implementation which finds its \
	 weak reference empty should fail loudly rather than skip the call. An object received as an argument of a callback or \
	 returned from a call is a new foreign-language object each time, so a weak reference to one of those does not last \
	 either.",
	"**Or release at shutdown.** A cycle is also gone once the implementation releases what it holds: clears its reference, \
	 or destroys the object where the language has that. To shut down a node whose implementations hold its objects: stop \
	 the `BackgroundProcessor` (which joins its thread, after which native code calls implementations only from within \
	 calls the application makes), disconnect the peers (a `PeerManager` releases a socket descriptor when its peer is \
	 disconnected), then have every implementation release the objects it holds.",
];

/// Writes out the crate-level section on object lifetimes (see LIFETIMES_DOC)
fn writeln_crate_lifetime_docs<W: Write>(w: &mut W) {
	writeln!(w, "//!").unwrap();
	writeln!(w, "//! # {}", LIFETIMES_SECTION).unwrap();
	for paragraph in LIFETIMES_DOC.iter() {
		writeln!(w, "//!").unwrap();
		let mut docs = Vec::new();
		if paragraph.starts_with("```") {
			for line in paragraph.lines() { writeln!(&mut docs, "/// {}", line).unwrap(); }
		} else {
			writeln_doc_text(&mut docs, "", paragraph);
		}
		// (Written as item docs, turned into the crate's own)
		for line in String::from_utf8(docs).unwrap().lines() {
			writeln!(w, "//!{}", line[3..].trim_end()).unwrap();
		}
	}
}

/// The sentence pointing from an item's docs to the section on object lifetimes
fn lifetimes_pointer() -> String {
	format!("See \"{}\" in the documentation of these bindings.", LIFETIMES_SECTION)
}

/// The sentence giving the way out of a reference cycle, for an implementation which needs
/// `what` (which holds the implementation): a weak reference first, releasing at shutdown second
fn weak_reference_rule(what: &str) -> String {
	format!("An implementation which needs {} holds a weak reference (of its language) to the very object the application keeps, or releases its reference at shutdown.", what)
}

/// "a" or "an", as the given type name takes it
fn article(ident: &str) -> &'static str {
	if ident.starts_with(|c| "AEIOU".contains(c)) { "an" } else { "a" }
}

/// Writes the given text out as doc comment lines, wrapped like the docs written by hand
fn writeln_doc_text<W: Write>(w: &mut W, prefix: &str, text: &str) {
	let mut line = String::new();
	for word in text.split_whitespace() {
		if !line.is_empty() && line.len() + 1 + word.len() > 96 {
			writeln!(w, "{}/// {}", prefix, line).unwrap();
			line.clear();
		}
		if !line.is_empty() { line.push(' '); }
		line.push_str(word);
	}
	if !line.is_empty() { writeln!(w, "{}/// {}", prefix, line).unwrap(); }
}

/// The paragraph on the interface of a trait which foreign code may implement: what keeps an
/// implementation alive, and that it must not keep alive what holds it.
fn writeln_impl_lifetime_docs<W: Write>(w: &mut W, trait_name: &str) {
	let handle = handle_ident(trait_name);
	writeln_doc_text(w, "", &format!("Native code keeps an implementation alive for as long as it holds it: the application \
		need not hold on to an implementation it has passed in (wrapped in an [`{}`]). An implementation must not, in turn, keep \
		alive anything which holds the implementation - directly or through other objects: neither would ever be freed, nor would \
		anything either of them holds. {} {}", handle, weak_reference_rule("such an object"), lifetimes_pointer()));
}

/// What to do with a handle rather than storing it in its implementation: make one wherever
/// one is passed - unless the handle is a lock wrapper's object (`shares_lock`), which holds the
/// lock everything it is passed to shares, and of which the application thus keeps the one.
fn handle_instead(handle: &str, shares_lock: bool) -> String {
	if shares_lock {
		format!("The application keeps the `{}` instead, and passes that one object wherever it is needed (which then shares its lock).", handle)
	} else {
		format!("Make the `{}` where it is passed instead.", handle)
	}
}

/// The paragraph on a trait's handle: it keeps what it holds alive, and (where foreign code may
/// implement the trait) must not be stored in the implementation it holds.
fn writeln_handle_lifetime_docs<W: Write>(w: &mut W, handle: &str, foreign: bool, shares_lock: bool) {
	if foreign {
		writeln_doc_text(w, "", &format!("{} `{}` keeps the implementation it holds alive, and so does whatever it is passed \
			to, for as long as that holds it{}. An \
			implementation must not store an `{}` of itself, nor anything else which holds it - directly or through other \
			objects: neither would ever be freed. {} {} {}",
			capitalized(article(handle)), handle,
			if shares_lock { String::new() } else { format!(": the application may release the `{}` itself right after passing it on", handle) },
			handle, handle_instead(handle, shares_lock), weak_reference_rule("an object it was given to"), lifetimes_pointer()));
	} else {
		writeln_doc_text(w, "", &format!("{} `{}` keeps the object it came from alive, and so does whatever it is passed to, \
			for as long as that holds it. {}", capitalized(article(handle)), handle, lifetimes_pointer()));
	}
}

/// The paragraph on a handle's constructor from an implementation (its argument `arg`)
fn writeln_handle_ctor_lifetime_docs<W: Write>(w: &mut W, handle: &str, arg: &str, shares_lock: bool) {
	writeln_doc_text(w, "\t", &format!("The returned `{}` keeps `{}` alive, and so does whatever it is passed to, for as long \
		as that holds it. Do not store it in `{}` itself, which would then never be freed: {}.",
		handle, arg, arg, if shares_lock { "the application keeps it" } else { "make one wherever it is passed" }));
}

thread_local! {
	/// How many sentences on an object keeping an argument alive were written (see
	/// writeln_kept_alive_docs), which is how an object's writer learns that one was written
	/// on one of the object's own constructors, setters or methods.
	static KEPT_ALIVE_NOTES: std::cell::Cell<usize> = std::cell::Cell::new(0);
}
fn kept_alive_notes() -> usize {
	KEPT_ALIVE_NOTES.with(|notes| notes.get())
}

/// The sentence on a constructor, setter, method or function documenting that `holder` ("The
/// returned X", "This X") keeps the trait implementations passed as the given arguments alive.
/// It is written exactly where the shape of the native signature leaves the holder a way to
/// hold on to the argument (see unretainable_params) - and worded so that it stays true of a
/// holder which lets go of an implementation sooner than it could. `by_object` tells whether
/// the holder is the object whose constructor, setter or method is being written (rather than
/// something else the function returns), which makes that object one holding implementations.
fn writeln_kept_alive_docs<W: Write>(w: &mut W, prefix: &str, holder: &str, args: &[String], by_object: bool) {
	if args.is_empty() { return; }
	if by_object { KEPT_ALIVE_NOTES.with(|notes| notes.set(notes.get() + 1)); }
	let names: Vec<String> = args.iter().map(|arg| format!("`{}`", arg)).collect();
	let (list, plural) = match names.len() {
		1 => (names[0].clone(), false),
		n => (format!("{} and {}", names[..n - 1].join(", "), names[n - 1]), true),
	};
	writeln_doc_text(w, prefix, &format!("{} keeps the implementation{} passed as {} alive for as long as it holds {}.",
		holder, if plural { "s" } else { "" }, list, if plural { "them" } else { "it" }));
}

/// The paragraph on an object which holds trait implementations (one whose native type has a
/// parameter filled with a trait's handle, or which has a constructor, setter or method keeping
/// what it is passed alive, see writeln_kept_alive_docs): the cycle rule from the object's side.
fn writeln_holder_lifetime_docs<W: Write>(w: &mut W, ident: &str) {
	writeln_doc_text(w, "", &format!("{} {} keeps the trait implementations it is given alive for as long as it holds them. \
		An implementation given to {} {} must not, in turn, keep that {} alive - directly or through other objects: neither \
		would ever be freed. {} {}", capitalized(article(ident)), ident, article(ident), ident, ident,
		weak_reference_rule(&format!("the {}", ident)), lifetimes_pointer()));
}

/// The type parameters declared in `generics` which nothing a function returns can hold a
/// value of, by the shape of the signature alone: a parameter which is not itself part of the
/// returned type `ret` (if anything which may hold values is returned) and is not bounded by
/// a lifetime cannot have been stored anywhere which outlives the call - there is no type to
/// store it as. (A parameter of the *type* a method belongs to is not declared by the method,
/// and may be held by the object.) Arguments whose type names such a parameter are only used.
fn unretainable_params(generics: &syn::Generics, ret: Option<&syn::Type>) -> HashSet<String> {
	let mut free = HashSet::new();
	for param in generics.params.iter() {
		let tp = if let syn::GenericParam::Type(tp) = param { tp } else { continue; };
		let name = format!("{}", tp.ident);
		let is_lifetime = |bound: &syn::TypeParamBound| matches!(bound, syn::TypeParamBound::Lifetime(_));
		let mut lifetime_bound = tp.bounds.iter().any(is_lifetime);
		if let Some(where_clause) = &generics.where_clause {
			for pred in where_clause.predicates.iter() {
				if let syn::WherePredicate::Type(pred) = pred {
					if matches!(&pred.bounded_ty, syn::Type::Path(p) if p.qself.is_none() && p.path.is_ident(&tp.ident)) && pred.bounds.iter().any(is_lifetime) {
						lifetime_bound = true;
					}
				}
			}
		}
		if lifetime_bound || ret.map(|ret| ty_holds_param(ret, &name)).unwrap_or(false) { continue; }
		free.insert(name);
	}
	free
}

/// What to call the value of the given return type in a sentence ("The returned X"): the name
/// of the type (of what a `Result` or `Option` of it holds), `self_ident` standing in for `Self`.
fn returned_value_name(ret: &syn::Type, self_ident: Option<&str>) -> String {
	let mut ty = ret;
	loop {
		match ty {
			syn::Type::Path(p) if p.qself.is_none() => {
				let last = p.path.segments.last().unwrap();
				let ident = format!("{}", last.ident);
				if ident == "Result" || ident == "Option" {
					if let Some(inner) = first_type_arg(&p.path) { ty = inner; continue; }
				}
				if ident == "Self" {
					if let Some(self_ident) = self_ident { return format!("The returned {}", self_ident); }
				} else if last.arguments.is_empty() || matches!(last.arguments, syn::PathArguments::AngleBracketed(_)) {
					return format!("The returned {}", ident);
				}
				return "What this returns".to_owned();
			},
			_ => return "What this returns".to_owned(),
		}
	}
}

/// Whether a value of the given type may hold a value of the type parameter `name`: the
/// parameter appears in it as a type by itself (a projection like `P::Signer` is not a `P`).
fn ty_holds_param(ty: &syn::Type, name: &str) -> bool {
	match ty {
		syn::Type::Path(p) => {
			if p.qself.is_none() && p.path.is_ident(name) { return true; }
			p.path.segments.iter().any(|seg| match &seg.arguments {
				syn::PathArguments::AngleBracketed(args) => args.args.iter().any(|arg|
					matches!(arg, syn::GenericArgument::Type(t) if ty_holds_param(t, name))),
				_ => false,
			})
		},
		syn::Type::Reference(r) => ty_holds_param(&r.elem, name),
		syn::Type::Tuple(t) => t.elems.iter().any(|elem| ty_holds_param(elem, name)),
		syn::Type::Array(a) => ty_holds_param(&a.elem, name),
		syn::Type::Slice(s) => ty_holds_param(&s.elem, name),
		syn::Type::Paren(t) => ty_holds_param(&t.elem, name),
		syn::Type::Group(t) => ty_holds_param(&t.elem, name),
		_ => false,
	}
}

/// Whether the given type names one of the given type parameters anywhere, as a type by
/// itself or as what an associated type is projected from.
fn ty_names_param(ty: &syn::Type, names: &HashSet<String>) -> bool {
	match ty {
		syn::Type::Path(p) => {
			if let Some(qself) = &p.qself {
				if ty_names_param(&qself.ty, names) { return true; }
			} else if p.path.leading_colon.is_none() && names.contains(&format!("{}", p.path.segments[0].ident)) {
				return true;
			}
			p.path.segments.iter().any(|seg| match &seg.arguments {
				syn::PathArguments::AngleBracketed(args) => args.args.iter().any(|arg| match arg {
					syn::GenericArgument::Type(t) => ty_names_param(t, names),
					syn::GenericArgument::Binding(binding) => ty_names_param(&binding.ty, names),
					_ => false,
				}),
				_ => false,
			})
		},
		syn::Type::Reference(r) => ty_names_param(&r.elem, names),
		syn::Type::Tuple(t) => t.elems.iter().any(|elem| ty_names_param(elem, names)),
		syn::Type::Array(a) => ty_names_param(&a.elem, names),
		syn::Type::Slice(s) => ty_names_param(&s.elem, names),
		syn::Type::Paren(t) => ty_names_param(&t.elem, names),
		syn::Type::Group(t) => ty_names_param(&t.elem, names),
		_ => false,
	}
}

/// The given word with its first letter in upper case
fn capitalized(word: &str) -> String {
	let mut chars = word.chars();
	match chars.next() {
		Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
		None => String::new(),
	}
}

/// Writes out the (capped, see writeln_docs_capped) native docs followed by the given generated
/// note as a paragraph of its own, if there is one: native docs always come first.
fn writeln_docs_with_note<W: Write>(w: &mut W, attrs: &[syn::Attribute], prefix: &str, max_bytes: usize, note: &[u8]) {
	let mut docs = Vec::new();
	writeln_docs_capped(&mut docs, attrs, prefix, max_bytes);
	w.write_all(&docs).unwrap();
	if note.is_empty() { return; }
	if !docs.is_empty() { writeln!(w, "{}///", prefix).unwrap(); }
	w.write_all(note).unwrap();
}

/// If the object at the given path holds a concrete instantiation of a generic native type by
/// value, behind a lock (rather than via an `Arc` it shares with other native objects, see
/// UniffiTypes::objects), returns that native type. Such objects are value objects in every
/// respect (see FieldConv::Obj and FieldConv::TakeableObj) but for the spelling of their native
/// type. Decided once, in walk_ast_uniffi, before any type is mapped.
fn value_inst_ty(path: &str) -> Option<String> {
	VALUE_INST_TYS.with(|tys| tys.borrow().get(path).cloned())
}

/// Records that the object at the given path holds the given instantiation of a generic native
/// type by value (see [`value_inst_ty`]).
fn set_value_inst_ty(path: &str, native_ty: String) {
	VALUE_INST_TYS.with(|tys| { tys.borrow_mut().insert(path.to_owned(), native_ty); });
}

/// Abandons a mapping attempt, recording why for whoever reports the item as unmapped.
fn skip<T>(reason: String) -> Option<T> {
	SKIP_REASON.with(|r| *r.borrow_mut() = Some(reason));
	None
}

/// Takes the reason the last mapping attempt was abandoned for.
fn take_skip_reason() -> String {
	SKIP_REASON.with(|r| r.borrow_mut().take()).unwrap_or_else(|| "no mapping".to_owned())
}

/// Why a function which is not an ordinary Rust function is not mapped: `async` ones by rule
/// (see skipped_by_rule), anything else for want of a mapping
fn not_callable_reason(sig: &syn::Signature) -> String {
	if sig.asyncness.is_some() { "is `async`".to_owned() } else { "is `unsafe`, `extern` or variadic".to_owned() }
}

/// The rule by which a public item which is not marked as not exported to bindings may be left
/// unmapped without failing the generation, if one covers it. There are few, each for something
/// which is not API in the bindings' sense or which bindings reach another way; anything else
/// which cannot be mapped is an error (see unmapped_errors), to be mapped or marked upstream.
fn skipped_by_rule(item: &str, reason: &str) -> Option<&'static str> {
	if reason.contains("is `async`") {
		// (as the C bindings generator did)
		Some("`async` functions are not exported: bindings have no executor to run them on, and rust-lightning gives each a synchronous counterpart")
	} else if item.contains(" as ") {
		Some("trait impls are no items of their own: `AsRef`, `Deref`, `TryFrom` and `FromStr` impls are conveniences exported as accessors and constructors where one can be offered, and a type's impl of a mapped trait as the trait's handle where it can be used as one")
	} else if reason.contains("which is not the instantiation") {
		// (as the C bindings generator did)
		Some("an impl block written for another instantiation of a generic type than the one exported does not exist on the exported type")
	} else if reason.starts_with("(a method of") || item.contains("(the methods of") {
		Some("a method an object only has through `Deref` is the target's method: what cannot be passed on is still reached through the target, which the object hands out")
	} else if reason.contains("cannot be called on the handle from foreign code") {
		Some("a trait's method is exported for implementations of the trait whether or not foreign code can also call it on the trait's handle")
	} else { None }
}

/// The public items which could not be mapped, are not marked as not exported to bindings and
/// are not covered by a rule (see skipped_by_rule), each as an error message. If there are any
/// the generation fails: what bindings leave out is decided upstream, where the documentation
/// of each such item says that (and why) it is not exported.
pub fn unmapped_errors() -> Vec<String> {
	// (What a rule covers is not an error, but not passed over in silence either)
	UNMAPPED.with(|unmapped| for ((module, item), reason) in unmapped.borrow().iter() {
		if let Some(rule) = skipped_by_rule(item, reason) {
			eprintln!("note: `{}` (in `{}`) is not exported: {} [by rule: {}]", item, module, reason, rule);
		}
	});
	UNMAPPED.with(|unmapped| unmapped.borrow().iter().filter(|((_, item), reason)| skipped_by_rule(item, reason).is_none())
		.map(|((module, item), reason)| format!("`{}` (in `{}`): {}", item, module, reason)).collect())
}

/// Records a public API item (eg `Type::method`) of the given module as not mapped.
fn note_unmapped(module: &str, item: String, reason: String) {
	let key = (module.to_owned(), item);
	if MAPPED.with(|m| m.borrow().contains(&key)) { return; }
	UNMAPPED.with(|u| { u.borrow_mut().insert(key, reason); });
}

/// Records a public API item as mapped, whatever other attempts at mapping it concluded.
fn note_mapped(module: &str, item: String) {
	let key = (module.to_owned(), item);
	UNMAPPED.with(|u| { u.borrow_mut().remove(&key); });
	MAPPED.with(|m| { m.borrow_mut().insert(key); });
}

/// Splits `module::Type` into its two parts.
fn split_type_path(path: &str) -> (&str, &str) {
	match path.rfind("::") {
		Some(idx) => (&path[..idx], &path[idx + 2..]),
		None => ("", path),
	}
}

/// Renders a type (or other syntax element) roughly as it is spelled in source.
fn src_str<T: quote::ToTokens>(t: &T) -> String {
	let mut res = t.to_token_stream().to_string();
	for (from, to) in [(" :: ", "::"), (" < ", "<"), (" > ", ">"), ("< ", "<"), (" >", ">"), ("& ", "&"),
			(" ,", ","), (" ;", ";"), ("( ", "("), (" )", ")"), ("[ ", "["), (" ]", "]"), ("' ", "'"), (" :", ":")] {
		res = res.replace(from, to);
	}
	res
}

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
	// (Docs cut off inside a code block end that block: what follows them is prose again)
	let fences = String::from_utf8_lossy(&buf[..end]).lines()
		.filter(|line| line.trim_start().trim_start_matches('/').trim_start().starts_with("```")).count();
	if fences % 2 == 1 { writeln!(w, "{}/// ```", prefix).unwrap(); }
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
	/// them, matching how the native generic types are used). The exception are the generic
	/// types which [`value_inst_ty`] returns the instantiation for: their objects hold it by
	/// value, behind a lock, like those of non-generic types.
	pub objects: HashMap<String, (Option<String>, &'a syn::Ident)>,
	/// Enums with only unit (field-less) variants, which are mapped as plain uniffi enums,
	/// mirroring the native enum.
	pub unit_enums: HashMap<String, &'a syn::ItemEnum>,
	/// Enums with (mappable) fields, which are mapped as uniffi enums with fields, mirroring the
	/// native enum.
	pub mirror_enums: HashSet<String>,
	/// While writing an alias of a generic struct (eg PaymentForwardNode = ForwardNode<ForwardTlvs>),
	/// the alias' arguments by the struct's parameter names, substituted into its field types
	pub current_type_substs: std::cell::RefCell<HashMap<String, syn::Type>>,
	/// Mirrored enums whose native form holds references (eg UnsignedGossipMessage<'a>): the
	/// mirror is built by cloning the referents out, and the native enum is only built from
	/// the mirror via an owned holder (`{Enum}Owned`) which the references borrow from.
	pub borrowing_enums: HashSet<String>,
	/// Traits which are mapped: each has a dispatch enum over its mapped native implementors and
	/// a handle object holding one (see writeln_trait_dispatch), which is what stands for "some
	/// implementation" of the trait everywhere, and - where foreign code may implement it - a
	/// uniffi callback interface under the trait's own name, with an adapter struct
	/// implementing the native trait for its implementations.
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
	/// The lock wrappers of the mapped crates (see LockWrapper and detect_lock_wrappers), by the
	/// wrapper struct's path.
	pub lock_wrappers: std::collections::BTreeMap<String, LockWrapper>,
	/// The mapped objects whose native value lives inside a lock wrapper (as a variant of the
	/// wrapper's dispatch enum) rather than directly in the object, with how it is reached. Such
	/// objects hold an `Arc` of the wrapper, shared with the wrapper's own object (see
	/// LockWrapper), which is what lets a scorer be both a `ProbabilisticScorer` object with all
	/// its methods and the scorer of a router, with a single lock around the single state.
	pub held_in: HashMap<String, HeldIn>,
	/// Lifetime-bound types passed by reference into trait methods (eg the CandidateRouteHop of
	/// ScoreLookUp::channel_penalty_msat), which foreign implementations receive as a Record of
	/// what the type's argument-less `&self` accessors return (see snapshot_getters). Filled as
	/// trait methods are mapped, like `tuples`.
	pub snapshots: std::cell::RefCell<std::collections::BTreeSet<String>>,
	/// The exported types with lifetime (and no type) parameters which have no mapping of their
	/// own as values - structs (other than those returned as their Display form) and enums which
	/// could not be mirrored - and so may be passed as snapshots (see `snapshots`).
	pub snapshot_candidates: HashSet<String>,
	/// Native tuple types encountered while mapping, which are mapped as synthesized uniffi
	/// Records (in the generated tuples module) with fields lettered a, b, c... The key is the
	/// record's name (derived from the element types) and the value the elements' uniffi types.
	/// Filled lazily (from map_field_ty) as tuples are encountered, hence the RefCell; a BTreeMap
	/// keeps the generated module deterministic.
	pub tuples: std::cell::RefCell<std::collections::BTreeMap<String, Vec<String>>>,
	/// The field names of non-generic structs whose fields are all public and named. Value
	/// objects wrapping such structs can be passed to native functions taking them by value
	/// even when the struct is not Clone, by rebuilding it field-by-field (eg
	/// OptionalOfferPaymentParams, see ArgConv::OwnedRebuild).
	pub value_fields: HashMap<String, Vec<String>>,
	/// Types with (possibly cross-module) FromStr impls, which get from_str constructors, with
	/// the impl's `Err` type spelled with absolute paths (see absolute_ty) where it can be, so
	/// that it maps like any other error type (see map_err_ty) wherever the constructor is
	/// written
	pub fromstr_impls: HashMap<String, Option<syn::Type>>,
	/// The std traits (Display, Debug, PartialEq, Hash) each type implements, by (possibly
	/// cross-module) manual impls or derives. Objects export these as uniffi's Display/Debug/
	/// Eq/Hash traits (foreign-language string conversion, equality and hashing), via impls on
	/// the wrapper delegating to the native type's.
	pub std_impls: HashMap<String, HashSet<String>>,
	/// The lengths of the fixed-size byte arrays (`[u8; N]`) encountered while mapping, each
	/// mapped as a length-checked uniffi custom type (`Bytes{N}`, see the generated
	/// custom_types module). Filled lazily like `tuples`.
	pub byte_arrays: std::cell::RefCell<std::collections::BTreeSet<String>>,
	/// The (element type, length) pairs of fixed-length arrays of non-u8 primitives mapped as
	/// `{Prim}Array{N}` custom types (see FieldConv::PrimArr), likewise filled lazily
	pub prim_arrays: std::cell::RefCell<std::collections::BTreeSet<(String, String)>>,
	/// The (resolved) paths of the types appearing as the error type of some `Result`-returning
	/// native function, method, trait method, `FromStr` or `TryFrom` impl. Mapped enums among them are
	/// declared as uniffi Errors (raisable and catchable in foreign languages) rather than plain
	/// enums.
	pub error_types: HashSet<String>,
	/// Non-generic structs used as the error type of a mapped trait method (eg LightningError,
	/// ReplayEvent), mirrored as single-variant uniffi Error enums (named after the struct, the
	/// variant likewise) rather than mapped as objects: uniffi callback interfaces can only
	/// raise enum errors. Requires all the struct's fields to be public and mappable. The value
	/// is the struct's construction suffix for field-less structs (see unit_structs), or None
	/// for structs with named fields.
	pub mirror_structs: HashMap<String, Option<&'static str>>,
	/// Non-Clone value objects with consuming (`self`) methods (eg BackgroundProcessor's
	/// stop/join), whose wrappers hold the native value in an `Option` so that consuming
	/// methods can take it out. Any use of the wrapper after a consuming method panics (an
	/// InternalError on the foreign side), as the C bindings' moved objects do.
	pub option_held: HashSet<String>,
	/// Lifetime-bound guard structs (eg LockedChannelMonitor) without methods of their own which
	/// Deref to a mapped object, mapped to the object's path. Such a pure guard is exported as a
	/// view object lending that object out wherever it can be (see decide_views); methods
	/// returning one which cannot return a clone of the deref'd object instead (see
	/// FieldConv::DerefClone).
	pub guard_derefs: HashMap<String, String>,
	/// Native `Result<T, E>` types appearing in mapped fields/arguments, mapped as synthesized
	/// uniffi enums (`Ok { value }`/`Err { error }`) in the generated tuples module, keyed by
	/// name with their (ok, err) uniffi types. Filled lazily like `tuples`.
	pub results: std::cell::RefCell<std::collections::BTreeMap<String, (String, String)>>,
	/// `impl From<X> for Y` impls on local types, keyed by Y's path, with the impl's module and
	/// the source type X, mapped as `from_{x}` constructors. Where the impl lives outside Y's own
	/// module (eg lightning-invoice's `impl From<PrivateRoute> for RouteHint`, or the impls in its
	/// private `de` module), X is spelled with absolute paths (see absolute_ty), so that it
	/// resolves in Y's module, where the constructor is written.
	pub from_impls: HashMap<String, Vec<(String, syn::Type)>>,
	/// `impl TryFrom<X> for Y` impls on local types, keyed by Y's path: the fallible counterparts
	/// of `from_impls`, mapped as `try_from_{x}` constructors (`{snake}_try_from_{x}` free
	/// functions for mirrored enums) raising the impl's `Error` type, see TryFromImpl.
	pub try_from_impls: HashMap<String, Vec<TryFromImpl>>,
	/// Lifetime-bound structs (guards like ReadOnlyNetworkGraph and TrustedCommitmentTransaction,
	/// and builders like InvoiceRequestWithDerivedPayerSigningPubkeyBuilder) exported as view
	/// objects of their own, returned by the methods producing them (see ViewInfo), by the
	/// struct's path.
	pub views: HashMap<String, ViewInfo>,
	/// The value objects which some borrow-only view (see ViewKind::Borrow) borrows from. These
	/// hold their native value as `RwLock<Arc<Native>>` rather than `RwLock<Native>`: creating a
	/// view clones the Arc (no data is copied), and whatever mutates the object does so
	/// copy-on-write (`Arc::make_mut`), so that a live view keeps seeing the value as it was
	/// when the view was created, like the native borrow it stands for.
	pub cow_objects: HashSet<String>,
	/// The idents of all mapped types (uniffi exposes types in a single flat namespace)
	pub claimed_type_idents: HashSet<String>,
	/// Exported structs with lifetime (and no type) parameters, which cannot be mapped as
	/// objects (see guard_derefs/views for how some are handled). Those with a
	/// Display impl map as Strings in return positions (FieldConv::DisplayStr).
	pub lifetime_structs: HashSet<String>,
	/// Bounds inferred for generic structs' type parameters which the struct leaves unbounded,
	/// from their inherent impl blocks (eg `impl<W: CoinSelectionSourceSync>
	/// SyncFundingBuilder<W>`), by struct path and type parameter position.
	pub inferred_param_bounds: HashMap<String, HashMap<usize, Vec<syn::TypeParamBound>>>,
	/// Generic enums mirrored as uniffi enums (also present in mirror_enums), with the concrete
	/// native instantiation and the substitutions of their type parameters (whose fields map
	/// via FieldConv::ParamObj)
	pub generic_enums: HashMap<String, (String, Vec<(String, ParamSubst)>)>,
	/// The parameter substitutions in scope while mapping a generic enum's fields (see
	/// FieldConv::ParamObj)
	pub current_param_substs: std::cell::RefCell<HashMap<String, ParamSubst>>,
	/// The concrete instantiations (eg `PayerProofBuilder<ExplicitSigningPubkey>`) of generic
	/// structs which are not mapped as generic objects (their parameters do not resolve to
	/// substitutions) found in exported signatures, by the generic struct's path. Each is
	/// mapped as a value object of its own (also present in `objects`, with its native type
	/// available from [`value_inst_ty`]), in the struct's module and named after the struct
	/// and its type arguments. Contains each instantiation's (resolved) type arguments and
	/// its object's path.
	pub instantiations: HashMap<String, Vec<(Vec<String>, String)>>,
	/// `impl AsRef<T> for X` impls on local types, keyed by X's path, with the target type T
	/// as written, mapped as `as_{t}` accessors on X's object returning the T it holds (often
	/// the only way to reach it, eg an UnsignedPayerProof's TaggedHash). Each also has T as
	/// spelled for X's module, where the accessor is written: with absolute paths (see
	/// absolute_ty) if the impl is in another module, or None if it cannot be spelled there.
	pub as_ref_impls: HashMap<String, Vec<(syn::Type, Option<syn::Type>)>>,
}

impl<'a> UniffiTypes<'a> {
	/// If `resolved` (which `path` resolved to) is a generic struct mapped per concrete
	/// instantiation (see UniffiTypes::instantiations) and `path` spells one of those
	/// instantiations, returns the path of that instantiation's object.
	fn instantiation_obj(&self, path: &syn::Path, resolved: &str, resolver: &ImportResolver) -> Option<String> {
		let instantiations = self.instantiations.get(resolved)?;
		let args = concrete_type_args(path, resolver, &self.current_type_substs.borrow())?;
		instantiations.iter().find(|(inst_args, _)| *inst_args == args).map(|(_, obj_path)| obj_path.clone())
	}
}

/// The (resolved) paths of the type arguments of the given path's last segment, if they are all
/// plain paths without arguments of their own. Type parameters being substituted (see
/// UniffiTypes::current_type_substs) resolve to their substitution.
fn concrete_type_args(path: &syn::Path, resolver: &ImportResolver, type_substs: &HashMap<String, syn::Type>) -> Option<Vec<String>> {
	let args = match &path.segments.last()?.arguments {
		syn::PathArguments::AngleBracketed(args) => args,
		_ => return None,
	};
	let mut res = Vec::new();
	for arg in args.args.iter() {
		let mut arg_ty = match arg {
			syn::GenericArgument::Type(ty) => ty,
			// (An instantiation is one whatever lifetimes it is used at)
			syn::GenericArgument::Lifetime(_) => continue,
			_ => return None,
		};
		if let syn::Type::Path(arg_p) = arg_ty {
			if let Some(subst) = arg_p.path.get_ident().and_then(|ident| type_substs.get(&format!("{}", ident))) {
				arg_ty = subst;
			}
		}
		match arg_ty {
			syn::Type::Path(arg_p) if arg_p.qself.is_none() &&
					arg_p.path.segments.iter().all(|seg| seg.arguments.is_empty()) =>
				res.push(resolver.maybe_resolve_path(&arg_p.path)?),
			_ => return None,
		}
	}
	Some(res)
}

/// A "lock wrapper": a generic struct which owns a value of its single type parameter behind a
/// lock, recognized purely by its shape (see detect_lock_wrappers) - it is constructed from the
/// value, and lends it out through a trait's `&self` methods returning guards which `Deref`
/// (for reading) and `DerefMut` (for writing) to it. rust-lightning's
/// `MultiThreadedLockableScore<T: Score>` is one: what a router or background processor
/// holds to read scores while finding routes and to update them from payment results.
///
/// Such a wrapper has exactly one instantiation, which must hold whichever implementation of
/// the bounding trait is in use, so its parameter is the bounding trait's *dispatch enum* over
/// every mapped native implementor (plus the trait's adapter for foreign implementations):
/// native implementors stay statically dispatched - one branch per call rather than a call
/// through the foreign language - and native code generic over the trait is instantiated with
/// the enum.
///
/// To foreign code this is the mapping every trait has (see writeln_trait_dispatch) - an
/// interface to implement, a handle (named by handle_ident) holding some implementation, an
/// `as_{trait}` method on each native implementor returning it - with one difference in how it
/// is held, which is what the native lock is there for: the wrapper's own mapped object *is*
/// the handle of the bounding trait, the enum inside it holds the native values themselves
/// (other traits' dispatch enums hold the implementors' objects), and each mapped implementor's
/// object holds its native value inside a wrapper it shares with the handle. The one lock
/// around the value is thus the wrapper's, which native code takes once for as long as it
/// needs the implementation (a router, for a whole route computation) rather than once per
/// call.
#[derive(Clone)]
pub struct LockWrapper {
	/// The trait bounding the wrapper's parameter (eg Score)
	pub bound: String,
	/// The bounding trait's flattened chain (see MappedTrait::chain), as paths: a parameter
	/// bounded by any of them can be filled by the dispatch enum.
	pub chain: Vec<String>,
	/// The name of the wrapper's associated function constructing it from the wrapped value
	pub ctor: String,
	/// The full paths of the trait methods lending the wrapped value out for reading and for
	/// writing (eg LockableScore::read_lock/write_lock)
	pub read_fn: String,
	pub write_fn: String,
	/// The guard types those methods return, which never leave the generated code
	pub guards: Vec<String>,
	/// The (local) traits the wrapper implements: the one lending the value out and those built
	/// on it. Parameters bounded by them are filled by the wrapper's object (as their one mapped
	/// implementor, see trait_bound_subst), which is all these traits are for.
	pub slot_traits: Vec<String>,
	/// The structs which implement the bounding trait's interface natively, in source order
	pub implementors: Vec<String>,
	/// The path (within the generated crate) of the dispatch enum filling the parameter
	pub enum_path: String,
	/// Set once the bounding trait is mapped, from which point on the wrapper is a mapped object
	/// and its implementors are held in it (see UniffiTypes::held_in)
	pub active: bool,
	/// Set if the bounding trait turned out not to be mappable: the wrapper is then just
	/// another (unmappable) generic struct
	pub void: bool,
}

/// How the native value of an object held inside a lock wrapper (see UniffiTypes::held_in) is
/// reached: through the wrapper's lock, and the object's variant of the dispatch enum.
#[derive(Clone)]
pub struct HeldIn {
	/// The wrapper's path
	pub wrapper: String,
	/// The trait bounding the wrapper's parameter, which the wrapper's object is the handle of
	/// (and is named as, see handle_ident)
	pub bound: String,
	/// The wrapper instantiation objects hold an Arc of
	pub inner_ty: String,
	read_fn: String,
	write_fn: String,
	/// The full path of the wrapper's constructor
	ctor: String,
	/// The dispatch enum's path (crate::-prefixed), and the object's variant of it
	enum_path: String,
	variant: String,
	/// Whether the native type is Clone (by-value uses clone it) - if not, they move it out,
	/// leaving the object consumed
	clonable: bool,
}

impl HeldIn {
	/// The read guard of the wrapper held by the wrapper object `obj`
	fn read_guard(&self, obj: &str) -> String {
		format!("{}(&*{}.inner)", self.read_fn, obj)
	}
	/// The write guard of the wrapper held by the wrapper object `obj`
	fn write_guard(&self, obj: &str) -> String {
		format!("{}(&*{}.inner)", self.write_fn, obj)
	}
	/// A reference to the native value given a reference to the dispatch enum
	fn variant_ref(&self, enum_ref: &str) -> String {
		format!("{}::as_{}({})", self.enum_path, snake_case(&self.variant), enum_ref)
	}
	/// A mutable reference to the native value given a mutable reference to the dispatch enum
	fn variant_mut(&self, enum_ref: &str) -> String {
		format!("{}::as_{}_mut({})", self.enum_path, snake_case(&self.variant), enum_ref)
	}
	/// A reference to the native value of the wrapper object `obj`, borrowing from a read guard
	/// which lives until the end of the enclosing statement
	fn read_ref(&self, obj: &str) -> String {
		self.variant_ref(&format!("&*{}", self.read_guard(obj)))
	}
	/// A mutable reference to the native value of the wrapper object `obj`, borrowing from a
	/// write guard which lives until the end of the enclosing statement
	fn write_ref(&self, obj: &str) -> String {
		self.variant_mut(&format!("&mut *{}", self.write_guard(obj)))
	}
	/// The `inner` of a new wrapper object holding the owned native value `expr`
	fn wrap(&self, expr: &str) -> String {
		format!("std::sync::Arc::new({}({}::{}({})))", self.ctor, self.enum_path, self.variant, expr)
	}
	/// The owned native value of the wrapper object `obj`: a clone, or, for types which are
	/// not Clone, the value itself, moved out of the object (which can no longer be used, like
	/// the native value it was moved out of). Moving requires that nothing else shares the
	/// value - a router still scoring with it would otherwise be left without a scorer.
	fn owned(&self, obj: &str) -> String {
		if self.clonable {
			format!("Clone::clone({})", self.read_ref(obj))
		} else {
			format!("{{ assert!(std::sync::Arc::strong_count(&{}.inner) == 1, \"{} cannot be moved while it is shared (with an {} it was turned into, or whatever that was handed to)\"); {}::take_{}(&mut *{}) }}",
				obj, self.variant, handle_ident(path_ident(&self.bound)), self.enum_path, snake_case(&self.variant), self.write_guard(obj))
		}
	}
}

/// How a lifetime-bound guard struct is exported as a view object, decided purely by the
/// struct's fields (see classify_guard_fields)
#[derive(Clone, PartialEq, Eq)]
pub enum ViewKind {
	/// Every lifetime-carrying field is a plain reference or an `Option` of one (eg
	/// TrustedCommitmentTransaction, or the offer builders with their signing context): the view
	/// object holds the native guard itself, alongside an Arc of the native value it borrows
	/// from (see the generated lib.rs' OwnedGuard), created by running the producing method
	/// exactly once. It lends the guard out to all of its methods - those taking `&self`, and
	/// (through closures which cannot tell how long the guard really borrows for, see
	/// write_native_method) those taking `&mut self` or `self`.
	Borrow,
	/// Some field is a lock guard (eg ReadOnlyNetworkGraph, LockedChannelMonitor): the view
	/// object holds only the producing object (and the arguments its producing method was
	/// called with, see ViewInfo::lock), and acquires the native guard anew within each call
	/// by running that method again, so that no lock is ever held between calls. Contains the
	/// name of the producing method.
	Lock(String),
}

/// How a lock-holding view (see ViewKind::Lock) re-acquires its native guard within each call:
/// by running the method which produced it again, with the arguments it was first given
/// (which the view object keeps, as owned native values), and taking the guard out of what the
/// method returns. Decided by lock_producer.
#[derive(Clone, Default)]
pub struct LockProducer {
	/// The producing method's arguments which the view keeps, in order: the native type each is
	/// stored as, and whether the method takes it by reference (rather than by value, for which
	/// the stored value is cloned on each call).
	args: Vec<(String, bool)>,
	/// The expressions passed for each of the method's arguments, in order, with `{obj}` standing
	/// for the view object
	call_args: Vec<String>,
	/// What takes the guard out of the method's return value: empty for a method returning the
	/// plain guard, and one step per `Option` (false) or `Result` (true) around it otherwise.
	/// If a step finds no guard - the method, which returned one when the view was created, no
	/// longer does - the call on the view panics.
	unwraps: Vec<bool>,
}

impl LockProducer {
	/// Whether re-running the producing method can fail to yield the guard
	fn fallible(&self) -> bool { !self.unwraps.is_empty() }
	/// The type of the view object's field holding the kept arguments
	fn args_ty(&self) -> String {
		format!("({})", self.args.iter().map(|(ty, _)| format!("{},", ty)).collect::<Vec<_>>().join(" "))
	}
}

/// A lifetime-bound guard struct exported as a view object (see UniffiTypes::views)
#[derive(Clone)]
pub struct ViewInfo {
	pub kind: ViewKind,
	/// The path of the mapped object whose methods produce the guard, and which the guard
	/// borrows from: the first of `parents` (empty if there are none).
	pub parent: String,
	/// The paths of the mapped objects whose methods produce the guard, each of which a view
	/// returned by one of its methods borrows from (and keeps alive). Lock-holding guards,
	/// guards with type parameters and guards which are plain references (see `by_ref`) have
	/// exactly one; a borrow-only view may have several (eg an invoice builder, which borrows
	/// from the InvoiceRequest or the VerifiedInvoiceRequest it answers), or none at all if only
	/// the guard's own associated functions construct it, from `'static` data alone.
	pub parents: Vec<String>,
	/// The paths of the mapped objects which a view holding its guard may borrow from besides
	/// the object whose method returned it: those which a producing method takes by a reference
	/// carrying one of the guard's lifetimes (eg the Offer which
	/// OffersMessageFlow::create_invoice_request_builder builds a request for). A view returned
	/// by such a method keeps the object it was passed alive along with its parent (see
	/// write_view_producer).
	pub arg_owners: Vec<String>,
	/// The number of lifetime parameters the guard struct has (zero for a `by_ref` guard). The
	/// view holds the guard with all of them set to the one lifetime of its borrow (see the
	/// generated lib.rs' GuardLifetime).
	pub lifetimes: usize,
	/// Whether the guard struct is `Clone`, in which case methods consuming it run on a copy
	/// (like those of any other object held by value)
	pub clonable: bool,
	/// Whether some exported method of the guard takes it by value (and so, for a guard which is
	/// not `Clone`, leaves the view consumed)
	pub consumed: bool,
	/// Whether some exported method of the guard takes it mutably or by value: the guard then
	/// has state of its own, which can be copied (see writeln_uniffi_view on `clone`), rather
	/// than being an immutable snapshot of what it borrows from
	pub mutable: bool,
	/// Whether the view stands for a plain reference to a generic struct (without lifetime
	/// parameters, and not mapped as an object in its own right) which methods of the parent
	/// hand out - eg LiquidityManagerSync::lsps2_client_handler's `Option<&LSPS2ClientHandler<ES,
	/// KVStoreSyncWrapper<KS>>>` - rather than for a struct with a lifetime parameter: the
	/// "guard" the view holds is then that reference itself.
	pub by_ref: bool,
	/// For a guard with type parameters (eg LSPS2ServiceHandlerSync<'a, CM, K, T>) or a
	/// generic struct handed out by reference (see `by_ref`): the native types which the
	/// methods producing it instantiate its type parameters with, in order, with the
	/// parent's own parameter substitutions applied. Empty for guards generic over their
	/// lifetime alone.
	pub type_args: Vec<String>,
	/// The substitutions of those type parameters, where the producers instantiate them with
	/// one of the parent's own parameters. Parameters instantiated with some other type built
	/// from them (eg `KVStoreSyncWrapper<KS>`) are None: they are part of the native type, but
	/// arguments of such a type are not mappable.
	pub type_substs: Vec<Option<ParamSubst>>,
	/// For a lock-holding view (see ViewKind::Lock), how each call re-acquires the guard
	pub lock: LockProducer,
	/// For a view of a struct which stands for one instantiation of a generic struct (see
	/// FullLibraryAST::monomorphs), the generic struct's path and the instantiation's type
	/// arguments, which the guard's native type is spelled with
	pub native: Option<(String, Vec<String>)>,
}

impl ViewInfo {
	/// The native type the view of the struct at `path` holds a value of, borrowing for the
	/// given lifetime
	fn guard_ty(&self, path: &str, lifetime: &str) -> String {
		let lifetimes = vec![lifetime; self.lifetimes.max(1)].join(", ");
		if let Some((struct_path, args)) = &self.native {
			return format!("{}<{}, {}>", struct_path, lifetimes, args.join(", "));
		}
		if self.by_ref {
			format!("&{} {}<{}>", lifetime, path, self.type_args.join(", "))
		} else if self.type_args.is_empty() {
			format!("{}<{}>", path, lifetimes)
		} else {
			format!("{}<{}, {}>", path, lifetimes, self.type_args.join(", "))
		}
	}
	/// What a view which can no longer be used says when it is used regardless
	fn gone_msg(&self, path: &str) -> String {
		if self.consumed && !self.clonable {
			format!("{} was freed, or consumed by an earlier call, and can no longer be used", path_ident(path))
		} else {
			format!("{} was freed and can no longer be used", path_ident(path))
		}
	}
}

/// A trait mapped as a uniffi callback interface (see UniffiTypes::traits)
pub struct MappedTrait<'a> {
	/// The trait's AST item
	pub t: &'a syn::ItemTrait,
	/// The substitutions for any generic parameters, used to instantiate the native trait in
	/// the adapter's impl
	pub subst_tys: Vec<String>,
	/// The concrete substitutions for any associated types (name, native path). Associated
	/// types bounded by a mapped trait are projected to that trait's handle.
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
	/// Whether the trait (or a chain member) has a Writeable supertrait, satisfied by an injected
	/// `write` method (see writeln_uniffi_trait)
	pub has_writeable: bool,
	/// The chain member (path) declaring each entry of assoc_substs
	pub assoc_owners: Vec<String>,
	/// The provided (default-bodied) methods of the chain which are not part of the uniffi
	/// trait, by chain index and method name, with the reason (see decide_provided_methods).
	/// Every other provided method is a regular method of the uniffi trait.
	pub hidden_provided: HashMap<(usize, String), String>,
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
		"bitcoin::Block"|"bitcoin::block::Block"|"bitcoin::blockdata::block::Block" =>
			Some(("bitcoin::block::Block", "Block")),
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
		"bitcoin::Address"|"bitcoin::address::Address" =>
			Some(("bitcoin::Address", "Address")),
		"bitcoin::Witness"|"bitcoin::witness::Witness"|"bitcoin::blockdata::witness::Witness" =>
			Some(("bitcoin::Witness", "Witness")),
		"bitcoin::Sequence"|"bitcoin::transaction::Sequence"|"bitcoin::blockdata::transaction::Sequence" =>
			Some(("bitcoin::Sequence", "Sequence")),
		"bitcoin::secp256k1::Message"|"secp256k1::Message" =>
			Some(("bitcoin::secp256k1::Message", "Message")),
		"bitcoin::PubkeyHash"|"bitcoin::hash_types::PubkeyHash"|"bitcoin::crypto::key::PubkeyHash" =>
			Some(("bitcoin::PubkeyHash", "PubkeyHash")),
		"bitcoin::WPubkeyHash"|"bitcoin::hash_types::WPubkeyHash"|"bitcoin::crypto::key::WPubkeyHash" =>
			Some(("bitcoin::WPubkeyHash", "WPubkeyHash")),
		"bitcoin::ScriptHash"|"bitcoin::hash_types::ScriptHash"|"bitcoin::script::ScriptHash"|"bitcoin::blockdata::script::ScriptHash" =>
			Some(("bitcoin::ScriptHash", "ScriptHash")),
		"bitcoin::WScriptHash"|"bitcoin::hash_types::WScriptHash"|"bitcoin::script::WScriptHash"|"bitcoin::blockdata::script::WScriptHash" =>
			Some(("bitcoin::WScriptHash", "WScriptHash")),
		"bitcoin::WitnessProgram"|"bitcoin::script::WitnessProgram"|"bitcoin::witness_program::WitnessProgram"|"bitcoin::blockdata::script::witness_program::WitnessProgram" =>
			Some(("bitcoin::WitnessProgram", "WitnessProgram")),
		"bitcoin::WitnessVersion"|"bitcoin::script::WitnessVersion"|"bitcoin::witness_version::WitnessVersion"|"bitcoin::blockdata::script::witness_version::WitnessVersion" =>
			Some(("bitcoin::WitnessVersion", "WitnessVersion")),
		"bitcoin::SignedAmount"|"bitcoin::amount::SignedAmount" =>
			Some(("bitcoin::amount::SignedAmount", "SignedAmount")),
		"bitcoin::secp256k1::Keypair"|"secp256k1::Keypair" =>
			Some(("bitcoin::secp256k1::Keypair", "Keypair")),
		"bitcoin::TweakedPublicKey"|"bitcoin::key::TweakedPublicKey"|"bitcoin::crypto::key::TweakedPublicKey" =>
			Some(("bitcoin::key::TweakedPublicKey", "TweakedPublicKey")),
		"core::num::NonZeroU64"|"std::num::NonZeroU64" =>
			Some(("core::num::NonZeroU64", "NonZeroU64")),
		"bitcoin::script::PushBytesBuf"|"bitcoin::blockdata::script::PushBytesBuf" =>
			Some(("bitcoin::script::PushBytesBuf", "PushBytesBuf")),
		// Named DnsName, as it sits in uniffi's flat namespace next to every other name
		"dnssec_prover::rr::Name" =>
			Some(("crate::custom_types::DnsName", "DnsName")),
		_ => None,
	}
}

/// Looks the given resolved path up in well_known_custom_type, as it is or as a path into an
/// external crate: the import resolver only knows the crates some mapped crate declares via
/// `extern crate`, and takes a path into any other (eg `dnssec_prover::rr::Name`) for one
/// into a submodule of the importing module (`lightning::onion_message::dns_resolution::
/// dnssec_prover::rr::Name`).
fn well_known_custom_type_at(resolved_path: &str, crate_types: &CrateTypes) -> Option<(&'static str, &'static str)> {
	well_known_custom_type(resolved_path).or_else(|| {
		let module_end = resolved_path.match_indices("::").map(|(idx, _)| idx)
			.filter(|idx| crate_types.lib_ast.modules.contains_key(&resolved_path[..*idx])).last()?;
		well_known_custom_type(&resolved_path[module_end + 2..])
	})
}

/// The names which well_known_custom_type types are exposed under in uniffi's flat namespace.
/// Mapped types with conflicting names must be skipped.
fn well_known_custom_type_names() -> &'static [&'static str] {
	&["PublicKey", "SecretKey", "ECDSASignature", "SchnorrSignature", "Txid", "BlockHash", "Header", "Block", "Psbt",
	  "Sha256Hash", "ChainHash", "ScriptBuf", "PaymentHash", "PaymentPreimage", "PaymentSecret",
	  "PaymentId", "InterceptId", "ClaimId", "Transaction", "TxIn", "TxOut", "BitcoinOutPoint",
	  "Network", "SatAmount", "Weight", "FeeRate", "LockTime", "PathBuf", "Scalar", "SharedSecret",
	  "RecoverableSignature", "Address", "Witness", "Sequence", "Message", "PubkeyHash", "WPubkeyHash",
	  "ScriptHash", "WScriptHash", "WitnessProgram", "WitnessVersion", "SignedAmount", "Keypair",
	  "TweakedPublicKey", "NonZeroU64", "DnsName", "PushBytesBuf"]
}

// ***********************************************************************************
// *** Everything the generator knows about specific types of the mapped library and ***
// *** its dependencies is tabulated here (and in well_known_custom_type above). The ***
// *** mapping logic itself is driven by the AST alone.                              ***
// ***********************************************************************************

/// The serialization traits of the mapped library, whose impls map to write()/read()
/// methods (the generated code also names these paths directly).
const SER_WRITEABLE: &str = "lightning::util::ser::Writeable";
const SER_READABLE: &str = "lightning::util::ser::Readable";
const SER_LENGTH_READABLE: &str = "lightning::util::ser::LengthReadable";
const SER_MAYBE_READABLE: &str = "lightning::util::ser::MaybeReadable";
const SER_READABLE_ARGS: &str = "lightning::util::ser::ReadableArgs";

/// The type parameter of the process-global secp256k1 context, which is what is passed for
/// context arguments (see is_secp_ctx_path): a context argument typed with any other concrete
/// context type cannot be filled, and a function generic over the context it is passed and
/// returns in a type gives back that type at this one.
pub(crate) const GLOBAL_SECP_CTX_TY: &str = "bitcoin::secp256k1::All";

/// Returns true if the given (resolved) path is a secp256k1 context marker trait (Signing or
/// Verification), ie bounds a context-type parameter. Context arguments are not exposed over
/// the FFI at all (the global context is passed instead), see is_secp_ctx_path.
pub(crate) fn is_secp_ctx_bound(resolved_path: &str) -> bool {
	match resolved_path {
		"bitcoin::secp256k1::Signing"|"secp256k1::Signing"|
		"bitcoin::secp256k1::Verification"|"secp256k1::Verification" => true,
		_ => false,
	}
}

/// The borrowed (unsized) forms of well-known owned types, mapped to the owned type's path:
/// `&Borrowed` arguments are taken as the owned type (which deref-coerces), `&Borrowed`
/// returns are converted via ToOwned, and generic parameters bounded by `AsRef<Borrowed>` are
/// instantiated at the owned type (see ParamSubst::OwnedForm).
fn well_known_borrowed_form(resolved_path: &str) -> Option<&'static str> {
	match resolved_path {
		"str" => Some("String"),
		"bitcoin::Script"|"bitcoin::script::Script"|"bitcoin::blockdata::script::Script" =>
			Some("bitcoin::script::ScriptBuf"),
		"bitcoin::script::PushBytes"|"bitcoin::blockdata::script::PushBytes" =>
			Some("bitcoin::script::PushBytesBuf"),
		_ => None,
	}
}
/// The conversion for the owned form named by well_known_borrowed_form
fn owned_form_conv(owned_path: &str) -> FieldConv {
	if owned_path == "String" { FieldConv::Str } else {
		FieldConv::CloneNative(well_known_custom_type(owned_path).expect("owned forms are custom types").0.to_owned())
	}
}

/// Well-known lock guard types. A lifetime-bound struct holding one must never be kept alive
/// by a foreign object (std lock guards are not Send, and a forgotten object would hold the
/// lock indefinitely), see ViewKind::Lock.
fn well_known_lock_guard(resolved_path: &str) -> bool {
	match resolved_path {
		"std::sync::RwLockReadGuard"|"std::sync::RwLockWriteGuard"|"std::sync::MutexGuard"|
		"lightning::sync::RwLockReadGuard"|"lightning::sync::RwLockWriteGuard"|"lightning::sync::MutexGuard" => true,
		_ => false,
	}
}

/// The methods of the std prelude's traits which plain values commonly implement. A method call
/// resolves to one of these on any value implementing the trait before auto-deref gets to look
/// at what the value's type `Deref`s to, so a method of that name is never taken to be reached
/// through `Deref` (see write_deref_methods).
const PRELUDE_TRAIT_METHODS: &[&str] = &[
	"clone", "clone_from", "to_owned", "clone_into", "to_string", "into", "try_into", "as_ref", "as_mut",
	"eq", "ne", "partial_cmp", "lt", "le", "gt", "ge", "cmp", "max", "min", "clamp", "into_iter",
];

// *** Names. uniffi exports every item under one name for all target languages (converting
// *** only its case per language), so items keep their native names except where a name
// *** cannot work in some target language. What the generator knows of the target languages'
// *** constraints is tabulated here; the renaming rules themselves are mechanical.

/// What is appended to the name of an enum variant which would otherwise hide a type (see
/// exported_variant_names), as often as it takes.
const RENAMED_VARIANT_SUFFIX: &str = "Variant";

/// The name of the only variant of the error enum a struct is mirrored as (see
/// UniffiTypes::mirror_structs). It names what is mirrored, as the variants of the generated
/// `UnitError` and `StrError` do, and is subject to exported_variant_names like any other.
const MIRROR_STRUCT_VARIANT: &str = "Struct";

/// uniffi built-in types which uniffi's Kotlin bindings name unqualified wherever they are
/// used (all others are spelled with their package, or have no name at all), with that name:
/// a variant of that name hides them just as it would hide a generated type.
const TARGET_BUILTIN_TYPE_NAMES: &[(&str, &str)] = &[("Vec", "List"), ("HashMap", "Map")];

/// The names of what uniffi's Kotlin bindings declare or use inside the class of every enum
/// with fields (and of every error) besides its variants and its fields' types.
const TARGET_ENUM_SCOPE_NAMES: &[&str] = &["Companion", "ErrorHandler", "Disposable"];

/// Methods which the objects of a target language already have, as (name, number of arguments
/// besides the receiver, whether constructors - static functions in the target languages - of
/// that name and argument count are affected as well). A method uniffi would export under such
/// a name (names are compared as target_camel_case spells them, so `notify_all` is
/// `notifyAll`) is exported with RENAMED_METHOD_SUFFIX appended instead, see
/// exported_method_name. Argument and return types are not compared. This governs every
/// method name taken from the mapped code (methods of objects and views - their own and those
/// they have through `Deref` -, trait methods - on the uniffi trait and on the trait's handle
/// alike -, and the variant accessors and constructors of enums mapped as objects); the fixed names the generator adds itself (`new`, `write`, `free`,
/// `get_*`, `as_*`, `from_*`, `try_from_*`, ...) are simply none of these.
const TARGET_RESERVED_METHOD_NAMES: &[(&str, usize, bool)] = &[
	// The final methods of `java.lang.Object`, which nothing on the JVM may redeclare (Kotlin:
	// "accidental override"). `getClass` is not listed: a method only clashes with it if it
	// returns a `java.lang.Class`, which no uniffi method does.
	("wait", 0, false), ("wait", 1, false), ("wait", 2, false), ("notify", 0, false), ("notify_all", 0, false),
	// A method of this signature *is* the JVM finalizer: it compiles, and the garbage
	// collector then calls it on every object it collects.
	("finalize", 0, false),
	// The members of `kotlin.Any`, which every Kotlin class has (including the companion
	// objects holding constructors) and which uniffi's objects override for the exported
	// `Display`/`Hash` impls. (`to_string` is one of PRELUDE_TRAIT_METHODS above as well, which
	// is about what a native call resolves to rather than about names: a `to_string` an object
	// would have through `Deref` is not exported at all, its own under another name.)
	("to_string", 0, true), ("hash_code", 0, true),
	// What uniffi's Kotlin bindings give every object (and every trait implementation's
	// wrapper) of their own.
	("destroy", 0, false), ("close", 0, false), ("uniffi_clone_pointer", 0, false),
];

/// What is appended to the name of a method which cannot be exported under its own (see
/// TARGET_RESERVED_METHOD_NAMES), as often as it takes. Must survive uniffi's case conversions,
/// which drop a bare trailing underscore.
const RENAMED_METHOD_SUFFIX: &str = "_native";

/// Converts an identifier to UpperCamelCase exactly as uniffi's bindings generators (which use
/// the `heck` crate) do for the type and variant names of the languages which spell those so
/// (lowerCamelCase method names differ in their first word's case only): words end at
/// non-alphanumerics, before a capital following a non-capital, and before the last capital of
/// a run followed by a lowercase letter (`HTLCEvent` -> `HtlcEvent`, `DNSSECQuery` ->
/// `DnssecQuery`, `notify_all` -> `NotifyAll`). Two names which are equal here are the same
/// name to (some) target language.
fn target_camel_case(ident: &str) -> String {
	let mut res = String::new();
	for part in ident.split(|c: char| !c.is_alphanumeric()) {
		let chars: Vec<char> = part.chars().collect();
		let mut push_word = |word: &[char]| {
			for (idx, c) in word.iter().enumerate() {
				if idx == 0 { res.extend(c.to_uppercase()); } else { res.extend(c.to_lowercase()); }
			}
		};
		// Where the current word starts, and whether it is (so far) in lowercase (1), in
		// uppercase (2) or neither (0)
		let (mut init, mut mode) = (0, 0);
		for (idx, c) in chars.iter().enumerate() {
			if let Some(next) = chars.get(idx + 1) {
				let next_mode = if c.is_lowercase() { 1 } else if c.is_uppercase() { 2 } else { mode };
				if next_mode == 1 && next.is_uppercase() {
					push_word(&chars[init..idx + 1]);
					init = idx + 1;
					mode = 0;
				} else if mode == 2 && c.is_uppercase() && next.is_lowercase() {
					push_word(&chars[init..idx]);
					init = idx;
					mode = 0;
				} else {
					mode = next_mode;
				}
			} else {
				push_word(&chars[init..]);
			}
		}
	}
	res
}

/// The names (as target languages spell them, see target_camel_case) of the types which the
/// given uniffi type (as FieldConv::uniffi_ty prints it) refers to by name in the target
/// languages: the generated types (which all live in this crate and are exported under the last
/// segment of their path), the custom types (exported under their tabulated names), and the
/// built-ins of TARGET_BUILTIN_TYPE_NAMES.
fn target_type_names(uniffi_ty: &str) -> Vec<String> {
	let mut names = Vec::new();
	for path in uniffi_ty.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':') {
		let last_segment = path.rsplit("::").next().unwrap_or("");
		if path.starts_with("crate::") {
			names.push(target_camel_case(last_segment));
		} else if let Some((_, custom_name)) = well_known_custom_type(path) {
			names.push(target_camel_case(custom_name));
		} else if let Some((_, target_name)) = TARGET_BUILTIN_TYPE_NAMES.iter().find(|(builtin, _)| *builtin == last_segment) {
			names.push((*target_name).to_owned());
		}
	}
	names
}

/// Returns the names under which the variants of a uniffi enum are exported, given each
/// variant's native name and the uniffi types of its fields.
///
/// Where the variants are types of their own nested in the enum's (in Kotlin, for every enum
/// with fields and for every error, which is what `nested` says this enum is), a variant named
/// like the enum, like a type any of the enum's fields uses, or like something else uniffi
/// puts in that scope hides that from all of the enum's variants: uniffi spells type names
/// unqualified, so a field `v1: InvoiceRequest` of an enum with an `InvoiceRequest` variant
/// would be of the variant's type, and an error with a variant of its own name would be its own
/// supertype. Such variants - and only those - are exported with RENAMED_VARIANT_SUFFIX
/// appended, as often as it takes for the name to be free.
fn exported_variant_names(enum_name: &str, variants: &[(String, Vec<String>)], nested: bool) -> Vec<String> {
	if !nested { return variants.iter().map(|(name, _)| name.clone()).collect(); }
	let mut hidden: HashSet<String> = TARGET_ENUM_SCOPE_NAMES.iter().map(|name| (*name).to_owned()).collect();
	hidden.insert(target_camel_case(enum_name));
	for (_, field_tys) in variants.iter() {
		for field_ty in field_tys.iter() {
			hidden.extend(target_type_names(field_ty));
		}
	}
	let mut taken: HashSet<String> = variants.iter().map(|(name, _)| target_camel_case(name)).collect();
	variants.iter().map(|(native_name, _)| {
		let mut name = native_name.clone();
		while hidden.contains(&target_camel_case(&name)) || (name != *native_name && taken.contains(&target_camel_case(&name))) {
			name.push_str(RENAMED_VARIANT_SUFFIX);
		}
		taken.insert(target_camel_case(&name));
		name
	}).collect()
}

/// Returns the name under which a method natively named `native_name`, exported with
/// `arg_count` arguments besides its receiver (as a constructor if `is_ctor`), is exported: its
/// own, unless the objects of some target language already have a method of that name and
/// argument count (see TARGET_RESERVED_METHOD_NAMES), in which case RENAMED_METHOD_SUFFIX is
/// appended - as often as it takes for the name to be neither reserved nor one of `taken`
/// (the names already exported on the same object or trait).
fn exported_method_name(native_name: &str, arg_count: usize, is_ctor: bool, taken: &HashSet<String>) -> String {
	let reserved = |name: &str| TARGET_RESERVED_METHOD_NAMES.iter().any(|(reserved, reserved_args, ctors)|
		*reserved_args == arg_count && (*ctors || !is_ctor) && target_camel_case(reserved) == target_camel_case(name));
	let mut name = native_name.to_owned();
	while reserved(&name) || (name != native_name && taken.iter().any(|taken| target_camel_case(taken) == target_camel_case(&name))) {
		name.push_str(RENAMED_METHOD_SUFFIX);
	}
	name
}

/// exported_method_name for a method of (any member of the chain of) a mapped trait taking the
/// given arguments, the names taken being those of all the methods of the uniffi trait.
fn exported_trait_method_name(mt: &MappedTrait, native_name: &str, args: &[(String, TraitArgConv)]) -> String {
	let taken: HashSet<String> = mt.chain.iter().flat_map(|(_, _, chain_t)| chain_t.items.iter()).filter_map(|item| match item {
		syn::TraitItem::Method(m) => Some(format!("{}", m.sig.ident)),
		_ => None,
	}).collect();
	let arg_count = args.iter().filter(|(_, conv)| !matches!(conv, TraitArgConv::SkipSecp(_))).count();
	exported_method_name(native_name, arg_count, false, &taken)
}

/// Writes the note added to the docs of a method exported under another name than its native
/// one (see exported_method_name).
fn writeln_renamed_method_docs<W: Write>(w: &mut W, native_name: &str, name: &str) {
	if native_name == name { return; }
	writeln!(w, "\t///").unwrap();
	writeln!(w, "\t/// (Natively `{}`: exported as `{}`, as the objects of some target languages already have", native_name, name).unwrap();
	writeln!(w, "\t/// a method named `{}` which takes as many arguments.)", native_name).unwrap();
}

/// Moves the named constructors out of the (generated) method block of an object which is
/// raised as an error, returning them as plain associated functions together with a
/// `{snake_case_object}_{constructor}` free function exported in place of each.
///
/// uniffi's Kotlin bindings give an object a companion object which either holds its named
/// constructors or is what lifts the object when it is raised, never both, so an error object
/// with named constructors does not compile there. A primary constructor (`new`) is not part
/// of the companion object and stays. This works on the generated text, as constructors are
/// written by many rules (native associated functions, `From` and `TryFrom` impls, `read`,
/// `from_str`, enum variants, ...) which all end up in the one block.
fn split_error_object_ctors(methods: &mut Vec<u8>, ident: &str, module: &str, claimed_fn_names: &mut HashSet<String>) -> (Vec<u8>, Vec<u8>) {
	let text = String::from_utf8(core::mem::take(methods)).expect("generated code is UTF-8");
	let (mut plain, mut fns) = (Vec::new(), Vec::new());
	let mut item: Vec<&str> = Vec::new();
	for line in text.lines() {
		item.push(line);
		// (Each method ends with the only line closing a block at its indentation)
		if line != "\t}" { continue; }
		let sig = item.iter().find(|l| l.starts_with("\tpub fn ")).expect("every generated method has a signature")["\tpub fn ".len()..].to_owned();
		let name = sig.split('(').next().unwrap().to_owned();
		if name == "new" || !item.iter().any(|l| *l == "\t#[uniffi::constructor]") {
			for l in item.drain(..) { writeln!(methods, "{}", l).unwrap(); }
			continue;
		}
		// The signature is `name(arg: Type, ..) -> Self {` or `.. -> Result<Self, Error> {`
		let mut depth = 0;
		let args_end = sig.char_indices().find(|(_, c)| {
			match c { '('|'<'|'[' => depth += 1, ')'|'>'|']' => depth -= 1, _ => {} }
			depth == 0 && *c == ')'
		}).expect("constructor signatures have an argument list").0;
		let args = &sig[name.len() + 1..args_end];
		let mut arg_names: Vec<&str> = Vec::new();
		let (mut depth, mut arg_start) = (0, 0);
		for (idx, c) in args.char_indices().chain(core::iter::once((args.len(), ','))) {
			match c { '('|'<'|'[' => depth += 1, ')'|'>'|']' => depth -= 1, _ => {} }
			if depth == 0 && c == ',' {
				if let Some(arg_name) = args[arg_start..idx].split(':').next().map(|n| n.trim()).filter(|n| !n.is_empty()) {
					arg_names.push(arg_name);
				}
				arg_start = idx + 1;
			}
		}
		let call = format!("{}::{}({})", ident, name, arg_names.join(", "));
		let ret = sig[args_end + 1..].trim_start_matches(" -> ").trim_end_matches(" {");
		let (fn_ret, fn_body) = if ret == "Self" {
			(format!("std::sync::Arc<{}>", ident), format!("std::sync::Arc::new({})", call))
		} else if let Some(err) = ret.strip_prefix("Result<Self, ") {
			(format!("Result<std::sync::Arc<{}>, {}", ident, err), format!("{}.map(std::sync::Arc::new)", call))
		} else { panic!("Unexpected return type of constructor {}::{}: {}", ident, name, ret) };
		let fn_name = format!("{}_{}", snake_case(ident), name);
		let exported = claimed_fn_names.insert(fn_name.clone());
		if !exported {
			note_unmapped(module, format!("{}::{}", ident, name), format!("an object raised as an error cannot have named constructors in every target language, and the function `{}` it would be exported as instead already exists", fn_name));
		}
		if exported { writeln!(fns, "").unwrap(); }
		for l in item.drain(..) {
			if l == "\t#[uniffi::constructor]" { continue; }
			if exported && l.starts_with("\t///") { writeln!(fns, "{}", &l[1..]).unwrap(); }
			writeln!(plain, "{}", l).unwrap();
		}
		if !exported { continue; }
		writeln!(fns, "///").unwrap();
		writeln!(fns, "/// (A constructor of {}, exported as a function: an object which is raised as an error cannot", ident).unwrap();
		writeln!(fns, "/// have named constructors in every target language.)").unwrap();
		writeln!(fns, "#[uniffi::export]").unwrap();
		writeln!(fns, "pub fn {}({}) -> {} {{", fn_name, args, fn_ret).unwrap();
		writeln!(fns, "\t{}", fn_body).unwrap();
		writeln!(fns, "}}").unwrap();
	}
	assert!(item.is_empty(), "generated method blocks end with a method");
	(plain, fns)
}

#[cfg(test)]
mod name_tests {
	use super::*;

	fn variants(variants: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
		variants.iter().map(|(name, tys)| ((*name).to_owned(), tys.iter().map(|ty| (*ty).to_owned()).collect())).collect()
	}

	#[test]
	fn camel_case_matches_uniffi() {
		// (Each of these is what uniffi-bindgen 0.29.5 names the item in Kotlin)
		for (native, target) in [("DNSSECQuery", "DnssecQuery"), ("ECDSASignature", "EcdsaSignature"),
			("LSPS0ClientEvent", "Lsps0ClientEvent"), ("LSPS5ClientError", "Lsps5ClientError"),
			("UTXOLookupError", "UtxoLookupError"), ("Bolt11InvoiceDescription", "Bolt11InvoiceDescription"),
			("HTLCDescriptor", "HtlcDescriptor"), ("PubKeyHash", "PubKeyHash"), ("PubkeyHash", "PubkeyHash"),
			("notify_all", "NotifyAll"), ("wait_native", "WaitNative"), ("wait_", "Wait")] {
			assert_eq!(target_camel_case(native), target);
		}
	}

	#[test]
	fn variants_hiding_types_are_renamed() {
		let obj = "std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>";
		// A variant named like the type of its own field, and nothing else
		let names = exported_variant_names("OffersMessage", &variants(&[("InvoiceRequest", &[obj]), ("Invoice", &["crate::a::Bolt12Invoice"])]), true);
		assert_eq!(names, ["InvoiceRequestVariant", "Invoice"]);
		// ... like the type of another variant's field, inside containers, or as a custom type
		let names = exported_variant_names("E", &variants(&[("InvoiceRequest", &[]), ("Other", &[&format!("Option<Vec<{}>>", obj)]),
			("ScriptHash", &[]), ("PubKeyHash", &["bitcoin::PubkeyHash", "bitcoin::ScriptHash"])]), true);
		assert_eq!(names, ["InvoiceRequestVariant", "Other", "ScriptHashVariant", "PubKeyHash"]);
		// ... compared as the target languages spell names
		let names = exported_variant_names("E", &variants(&[("DnssecQuery", &["crate::m::DNSSECQuery"])]), true);
		assert_eq!(names, ["DnssecQueryVariant"]);
		// ... like the enum itself, like what uniffi declares in the enum's class, or like the
		// unqualified name of a built-in used by a field (only)
		let names = exported_variant_names("Foo", &variants(&[("Foo", &[]), ("Companion", &[]), ("List", &["Vec<u8>"]), ("Map", &[])]), true);
		assert_eq!(names, ["FooVariant", "CompanionVariant", "ListVariant", "Map"]);
		// The new name must be free as well
		let names = exported_variant_names("E", &variants(&[("A", &["crate::m::A", "crate::m::AVariant"]), ("AVariantVariant", &[])]), true);
		assert_eq!(names, ["AVariantVariantVariant", "AVariantVariant"]);
		// Enums whose variants are plain constants keep every name
		let names = exported_variant_names("Foo", &variants(&[("Foo", &[]), ("Companion", &[])]), false);
		assert_eq!(names, ["Foo", "Companion"]);
		// The synthetic variant of a mirrored struct
		let names = exported_variant_names("LightningError", &variants(&[(MIRROR_STRUCT_VARIANT, &["String", "crate::m::ErrorAction"])]), true);
		assert_eq!(names, ["Struct"]);
		let names = exported_variant_names("Struct", &variants(&[(MIRROR_STRUCT_VARIANT, &[])]), true);
		assert_eq!(names, ["StructVariant"]);
	}

	#[test]
	fn error_object_ctors_become_functions() {
		// A primary constructor, a fallible conversion (as `TryFrom` impls are mapped) with
		// nested generic arguments, a plain named constructor and a method
		let block = [
			"\t/// Makes one", "\t#[uniffi::constructor]", "\tpub fn new(a: u8) -> Self {", "\t\tSelf { a }", "\t}",
			"\t/// Converts", "\t#[uniffi::constructor]",
			"\tpub fn try_from_bytes(value: Vec<u8>, map: std::collections::HashMap<u8, Vec<(u8, u8)>>) -> Result<Self, crate::m::E> {",
			"\t\tconvert(value, map)", "\t}",
			"\t#[uniffi::constructor]", "\tpub fn bad_prefix() -> Self {", "\t\tSelf { a: 0 }", "\t}",
			"\tpub fn variant_name(&self) -> String {", "\t\tname(self)", "\t}", "",
		].join("\n");
		let mut methods = block.into_bytes();
		let mut claimed = HashSet::new();
		claimed.insert("parse_error_bad_prefix".to_owned());
		let (plain, fns) = split_error_object_ctors(&mut methods, "ParseError", "m", &mut claimed);
		let (methods, plain, fns) = (String::from_utf8(methods).unwrap(), String::from_utf8(plain).unwrap(), String::from_utf8(fns).unwrap());
		// `new` and the method stay exported on the object
		assert!(methods.contains("#[uniffi::constructor]\n\tpub fn new(a: u8) -> Self {") && methods.contains("pub fn variant_name(&self)"));
		assert!(!methods.contains("try_from_bytes") && !methods.contains("bad_prefix"));
		// The named constructors become plain associated functions ...
		assert!(plain.contains("\t/// Converts\n\tpub fn try_from_bytes(value: Vec<u8>, map: std::collections::HashMap<u8, Vec<(u8, u8)>>) -> Result<Self, crate::m::E> {"));
		assert!(plain.contains("\tpub fn bad_prefix() -> Self {") && !plain.contains("uniffi::constructor"));
		// ... with an exported function each, unless a function of that name exists already
		assert!(fns.contains("/// Converts\n"));
		assert!(fns.contains("#[uniffi::export]\npub fn parse_error_try_from_bytes(value: Vec<u8>, map: std::collections::HashMap<u8, Vec<(u8, u8)>>) -> Result<std::sync::Arc<ParseError>, crate::m::E> {\n\tParseError::try_from_bytes(value, map).map(std::sync::Arc::new)\n}"));
		assert!(claimed.contains("parse_error_try_from_bytes") && !fns.contains("parse_error_bad_prefix"));
	}

	#[test]
	fn reserved_methods_are_renamed() {
		let none = HashSet::new();
		assert_eq!(exported_method_name("wait", 0, false, &none), "wait_native");
		assert_eq!(exported_method_name("notify_all", 0, false, &none), "notify_all_native");
		assert_eq!(exported_method_name("finalize", 0, false, &none), "finalize_native");
		// Only with the reserved argument count, and - constructors being static - only if those
		// are affected too
		assert_eq!(exported_method_name("notify", 1, false, &none), "notify");
		assert_eq!(exported_method_name("wait_timeout", 1, false, &none), "wait_timeout");
		assert_eq!(exported_method_name("close", 0, true, &none), "close");
		assert_eq!(exported_method_name("to_string", 0, true, &none), "to_string_native");
		assert_eq!(exported_method_name("get_class", 0, false, &none), "get_class");
		// The new name must not be another method's
		let mut taken = HashSet::new();
		taken.insert("wait_native".to_owned());
		assert_eq!(exported_method_name("wait", 0, false, &taken), "wait_native_native");
		assert_eq!(exported_method_name("wait_native", 0, false, &taken), "wait_native");
		// Every suffixed name survives uniffi's case conversions as a different name
		for (name, _, _) in TARGET_RESERVED_METHOD_NAMES.iter() {
			assert_ne!(target_camel_case(&format!("{}{}", name, RENAMED_METHOD_SUFFIX)), target_camel_case(name));
		}
	}
}

/// Writes the note added to the docs of a variant exported under another name than its native
/// one (see exported_variant_names).
fn writeln_renamed_variant_docs<W: Write>(w: &mut W, native_name: &str, name: &str) {
	if native_name == name { return; }
	writeln!(w, "\t///").unwrap();
	writeln!(w, "\t/// (Natively the `{}` variant: exported as `{}`, as a variant named like its enum or", native_name, name).unwrap();
	writeln!(w, "\t/// like a type used by the enum's fields hides that type from them in some languages.)").unwrap();
}

/// Well-known reader traits (bounding `R: Read`-style generic parameters, whose `&mut R`
/// arguments are drained into a byte Vec), with the expression draining the reader `{r}`
/// into `buf`. Local traits with such a supertrait (eg LengthLimitedRead: Read) qualify too,
/// see reader_trait_drain.
fn well_known_reader_drain(resolved_trait: &str) -> Option<&'static str> {
	match resolved_trait {
		// (lightning::io re-exports bitcoin::io)
		"lightning::io::Read"|"bitcoin::io::Read" => Some("{r}.read_to_limit(&mut buf, u64::MAX)"),
		"std::io::Read" => Some("{r}.read_to_end(&mut buf)"),
		_ => None,
	}
}

/// Well-known non-rust-lightning enums (and enum-like types) mirrored as uniffi enums defined
/// in the generated lib.rs, mapping the resolved path of the type as it appears in the source
/// to the (uniffi, native) type names used in generated code. `IoError` (a uniffi Error, so
/// that foreign code can raise and catch I/O errors by kind - eg the `ErrorKind::NotFound`
/// the `KVStoreSync` API requires for missing keys) mirrors `lightning::io::Error` (the
/// re-exported bitcoin-io error; `std::io::Error` converts into it) and `IoErrorKind` mirrors
/// its `ErrorKind`.
fn well_known_tabulated_enum(resolved_path: &str) -> Option<(&'static str, &'static str)> {
	match resolved_path {
		"lightning::io::Error"|"bitcoin::io::Error"|"bitcoin_io::Error" => Some(("IoError", "lightning::io::Error")),
		"std::io::Error" => Some(("IoError", "std::io::Error")),
		"lightning::io::ErrorKind"|"bitcoin::io::ErrorKind"|"bitcoin_io::ErrorKind" => Some(("IoErrorKind", "lightning::io::ErrorKind")),
		"bitcoin::secp256k1::Error"|"secp256k1::Error" => Some(("Secp256k1Error", "bitcoin::secp256k1::Error")),
		_ => None,
	}
}

/// The variants of `bitcoin::secp256k1::Error` mirrored by the generated `Secp256k1Error` error.
/// The native `InvalidParityValue` variant carries the (private, unreadable) invalid parity
/// integer, which the mirror drops: converting back constructs it from a fixed invalid value.
const SECP256K1_ERRORS: &[(&str, Option<&str>)] = &[
	("IncorrectSignature", None), ("InvalidMessage", None), ("InvalidPublicKey", None),
	("InvalidSignature", None), ("InvalidSecretKey", None), ("InvalidSharedSecret", None),
	("InvalidRecoveryId", None), ("InvalidTweak", None), ("NotEnoughMemory", None),
	("InvalidPublicKeySum", None),
	("InvalidParityValue", Some("(bitcoin::secp256k1::Parity::from_i32(2).expect_err(\"2 is not a parity\"))")),
	("InvalidEllSwift", None),
];

/// The variants of `io::ErrorKind` shared by std and bitcoin-io, mirrored by the generated
/// `IoErrorKind` enum and `IoError` error (one variant per kind, each carrying the message).
const IO_ERROR_KINDS: &[&str] = &[
	"NotFound", "PermissionDenied", "ConnectionRefused", "ConnectionReset", "ConnectionAborted",
	"NotConnected", "AddrInUse", "AddrNotAvailable", "BrokenPipe", "AlreadyExists", "WouldBlock",
	"InvalidInput", "InvalidData", "TimedOut", "WriteZero", "Interrupted", "UnexpectedEof", "Other",
];

/// The path of the error type native deserialization (`Readable` and friends) fails with
const SER_DECODE_ERROR: &str = "lightning::ln::msgs::DecodeError";

/// Resolves a trait bound to a reader drain expression (see well_known_reader_drain), walking
/// the supertraits of local traits (eg LengthLimitedRead: Read).
fn reader_trait_drain(resolved_trait: &str, crate_types: &CrateTypes, depth: usize) -> Option<&'static str> {
	if let Some(drain) = well_known_reader_drain(resolved_trait) { return Some(drain); }
	if depth > 4 { return None; }
	// (Looked up in the AST directly, as such traits need not be exported themselves)
	let mut path_it = resolved_trait.rsplitn(2, "::");
	let ident = path_it.next()?;
	let module = path_it.next()?;
	let items = &crate_types.lib_ast.modules.get(module)?.items;
	let t = items.iter().find_map(|item| match item {
		syn::Item::Trait(t) if format!("{}", t.ident) == ident => Some(t),
		_ => None,
	})?;
	let resolver = ImportResolver::new(module.splitn(2, "::").next().unwrap(), &crate_types.lib_ast, module, items);
	for supertrait in t.supertraits.iter() {
		if let syn::TypeParamBound::Trait(tr) = supertrait {
			if let Some(resolved) = resolver.maybe_resolve_path(&tr.path) {
				if let Some(drain) = reader_trait_drain(&resolved, crate_types, depth + 1) { return Some(drain); }
			}
		}
	}
	None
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
	// Bounds may also be given in the where clause (`where T: Signing + Verification`)
	let where_bounds = where_param_bounds(generics);
	for param in generics.params.iter() {
		match param {
			syn::GenericParam::Lifetime(_) => {},
			syn::GenericParam::Type(tp) => {
				let extra = where_bounds.get(&format!("{}", tp.ident)).map(|v| &v[..]).unwrap_or(&[]);
				if tp.bounds.is_empty() && extra.is_empty() { return None; }
				let mut bounds = Vec::new();
				for bound in tp.bounds.iter().chain(extra.iter()) {
					if let syn::TypeParamBound::Trait(tr) = bound {
						match resolver.maybe_resolve_path(&tr.path).as_deref() {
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
	// (Marker-only predicates, eg on an enclosing impl's parameters, don't matter)
	if generics.where_clause.as_ref().map(|wc| wc.predicates.iter().filter(|p| !marker_only_predicate(p)).count()).unwrap_or(0) !=
			where_bounds.values().map(|v| v.len()).sum::<usize>() {
		return None;
	}
	Some(if res.is_empty() { res } else { format!("<{}>", res) })
}

/// Spells out the generics of a trait method which is generic over substituted parameters (eg
/// EventsProvider::process_pending_events' `<H: Deref>(..) where H::Target: EventHandler`) for an
/// implementation of the method written in the generated crate: the parameter list and the
/// where clause (either of which may be empty), with every trait named by its full path. Returns
/// None if the generics are anything but type parameters and where predicates on them (or on
/// their `Deref` targets) bounded by plain traits.
fn method_generics_str(generics: &syn::Generics, resolver: &ImportResolver) -> Option<(String, String)> {
	fn bounds_str<'b, I: Iterator<Item = &'b syn::TypeParamBound>>(bounds: I, resolver: &ImportResolver) -> Option<String> {
		let mut res = Vec::new();
		for bound in bounds {
			let tb = if let syn::TypeParamBound::Trait(tb) = bound { tb } else { return None; };
			if tb.lifetimes.is_some() { return None; }
			let modifier = if let syn::TraitBoundModifier::Maybe(_) = tb.modifier { "?" } else { "" };
			let last = tb.path.segments.last().unwrap();
			let name = format!("{}", last.ident);
			let path = match (&name as &str, &last.arguments) {
				("Deref", syn::PathArguments::None) => "core::ops::Deref".to_owned(),
				// `Deref<Target: Trait>`
				("Deref", syn::PathArguments::AngleBracketed(args)) if args.args.len() == 1 => match &args.args[0] {
					syn::GenericArgument::Constraint(constraint) if constraint.ident == "Target" =>
						format!("core::ops::Deref<Target: {}>", bounds_str(constraint.bounds.iter(), resolver)?),
					_ => return None,
				},
				("Sized", syn::PathArguments::None)|("Send", syn::PathArguments::None)|("Sync", syn::PathArguments::None)|
				("Clone", syn::PathArguments::None)|("Copy", syn::PathArguments::None) => name.clone(),
				(_, syn::PathArguments::None) => resolver.maybe_resolve_path(&tb.path)?,
				_ => return None,
			};
			res.push(format!("{}{}", modifier, path));
		}
		Some(res.join(" + "))
	}
	let mut params = Vec::new();
	let mut param_names = Vec::new();
	for param in generics.params.iter() {
		let tp = if let syn::GenericParam::Type(tp) = param { tp } else { return None; };
		if tp.default.is_some() { return None; }
		param_names.push(format!("{}", tp.ident));
		if tp.bounds.is_empty() {
			params.push(format!("{}", tp.ident));
		} else {
			params.push(format!("{}: {}", tp.ident, bounds_str(tp.bounds.iter(), resolver)?));
		}
	}
	let mut predicates = Vec::new();
	if let Some(wc) = &generics.where_clause {
		for pred in wc.predicates.iter() {
			let t = if let syn::WherePredicate::Type(t) = pred { t } else { return None; };
			if t.lifetimes.is_some() { return None; }
			// `P: Trait` or `P::Target: Trait`
			let bounded = match &t.bounded_ty {
				syn::Type::Path(bounded_p) if bounded_p.qself.is_none() && bounded_p.path.segments.len() <= 2 &&
						bounded_p.path.segments.iter().all(|seg| seg.arguments.is_empty()) &&
						param_names.contains(&format!("{}", bounded_p.path.segments[0].ident)) =>
					bounded_p.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect::<Vec<_>>().join("::"),
				_ => return None,
			};
			predicates.push(format!("{}: {}", bounded, bounds_str(t.bounds.iter(), resolver)?));
		}
	}
	Some((
		if params.is_empty() { String::new() } else { format!("<{}>", params.join(", ")) },
		if predicates.is_empty() { String::new() } else { format!("where {}", predicates.join(", ")) },
	))
}

/// Returns the given generics with any inferred bounds (see UniffiTypes::inferred_param_bounds)
/// filled in for the type parameters left unbounded
fn with_inferred_bounds(generics: &syn::Generics, inferred: Option<&HashMap<usize, Vec<syn::TypeParamBound>>>) -> syn::Generics {
	let mut res = generics.clone();
	if let Some(inferred) = inferred {
		let mut type_idx = 0;
		for param in res.params.iter_mut() {
			if let syn::GenericParam::Type(tp) = param {
				if tp.bounds.is_empty() {
					if let Some(bounds) = inferred.get(&type_idx) {
						tp.bounds = bounds.iter().cloned().collect();
					}
				}
				type_idx += 1;
			}
		}
	}
	res
}

/// Returns true if the given where predicate only bounds its type by marker traits (Clone,
/// Copy, Send, Sync, Sized, Debug), which never affect how it is mapped (eg
/// `ChannelManager::new`'s `where L: Clone`: adapters and shared objects are Clone).
fn marker_only_predicate(pred: &syn::WherePredicate) -> bool {
	match pred {
		syn::WherePredicate::Type(t) => !t.bounds.is_empty() && t.bounds.iter().all(|b| match b {
			syn::TypeParamBound::Trait(tb) => match &format!("{}", tb.path.segments.last().unwrap().ident) as &str {
				"Clone"|"Copy"|"Send"|"Sync"|"Sized"|"Debug" => true,
				_ => false,
			},
			syn::TypeParamBound::Lifetime(_) => true,
		}),
		syn::WherePredicate::Lifetime(_) => true,
		_ => false,
	}
}

/// Returns true if the generics have no where clause, or one of marker-only predicates (see
/// marker_only_predicate)
fn where_clause_trivial(generics: &syn::Generics) -> bool {
	generics.where_clause.as_ref().map(|wc| wc.predicates.iter().all(marker_only_predicate)).unwrap_or(true)
}

/// The bounds given in a where clause directly on the generics' type parameters (`where T:
/// Trait`), by parameter name
fn where_param_bounds(generics: &syn::Generics) -> HashMap<String, Vec<syn::TypeParamBound>> {
	let mut res: HashMap<String, Vec<syn::TypeParamBound>> = HashMap::new();
	if let Some(wc) = &generics.where_clause {
		for pred in wc.predicates.iter() {
			if let syn::WherePredicate::Type(t) = pred {
				if let syn::Type::Path(p) = &t.bounded_ty {
					if let Some(ident) = p.path.get_ident() {
						if generics.params.iter().any(|param| if let syn::GenericParam::Type(tp) = param { tp.ident == *ident } else { false }) {
							res.entry(format!("{}", ident)).or_insert_with(Vec::new).extend(t.bounds.iter().cloned());
						}
					}
				}
			}
		}
	}
	res
}

/// Finds the empty struct (eg IgnoringMessageHandler for the custom message handler traits)
/// which is the given trait's unique mapped native implementor, if any: a parameter bounded by
/// such a trait can default to it. Like the implementor fallbacks in trait_bound_subst, this
/// must wait for any implementor which may still be decided in a later round (the first
/// returned bool), so decisions and later re-derivations never disagree.
///
/// Only the implementors in the trait's own crate count: what a slot of the trait defaults to
/// is a matter of the crate defining the trait and its slots, which implementations added by
/// crates building on it (eg lightning-liquidity's LiquidityManagerSync, a CustomMessageHandler)
/// do not change.
fn empty_implementor(trait_path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_structs: &HashSet<String>) -> (bool, Option<(String, String)>) {
	let trait_crate = trait_path.splitn(2, "::").next().unwrap();
	let implementors_pending = crate_types.traits_impld.get(trait_path)
		.map(|implementors| implementors.iter().any(|imp| pending_structs.contains(imp))).unwrap_or(false);
	let empty = crate_types.traits_impld.get(trait_path).and_then(|implementors| {
		if implementors_pending { return None; }
		let unique: HashSet<&String> = implementors.iter().filter(|imp| imp.splitn(2, "::").next().unwrap() == trait_crate).collect();
		if unique.iter().any(|imp| uniffi.objects.get(*imp).map(|(inst, _)| inst.is_some()).unwrap_or(false)) {
			return None;
		}
		let mut empties = unique.iter().filter_map(|imp| {
			// (The default is constructed as the empty struct's mapped value object, which must
			// hold the native struct plainly - see ParamSubst::arg_conv_expr)
			if uniffi.option_held.contains(*imp) { return None; }
			uniffi.unit_structs.get(*imp).map(|suffix| ((**imp).clone(), suffix.to_string()))
		});
		match (empties.next(), empties.next()) {
			(Some(empty), None) => Some(empty),
			_ => None,
		}
	});
	(implementors_pending, empty)
}

/// Resolves a trait bound (on a Deref target) to a parameter substitution: either the trait is
/// mapped, and the parameter is substituted with its handle (see handle_ident; taken as an
/// Option where the trait's own crate has an empty native implementation to default to), or it
/// is not, but exactly one mapped shared object implements it natively (eg the traits a lock
/// wrapper lends its value out through), in which case that object is substituted (shared with
/// the object's wrapper).
fn trait_bound_subst(trait_path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_traits: &HashSet<String>, pending_structs: &HashSet<String>) -> Option<ParamSubst> {
	let (implementors_pending, empty_implementor) = empty_implementor(trait_path, crate_types, uniffi, pending_structs);
	// (Whether the trait bounding a lock wrapper's parameter has a handle of its own depends on
	// whether the wrapper is mapped, see trait_has_handle)
	if uniffi.lock_wrappers.values().any(|lw| lw.bound == trait_path && !lw.active && !lw.void) { return None; }
	if let Some(mt) = uniffi.traits.get(trait_path) {
		// Every mapped trait's slots are filled by the trait's handle, whose dispatch enum
		// covers the trait's mapped native implementors (called natively) and, where foreign
		// code may implement the trait, its implementations. A foreign-implementable trait
		// whose only native implementor is an empty struct defaults to that one.
		if trait_has_handle(trait_path, uniffi) {
			if implementors_pending { return None; }
			if let Some((empty_path, suffix)) = empty_implementor {
				if mt.foreign_implementable {
					return Some(ParamSubst::TraitHandleOrEmpty(trait_path.to_owned(), empty_path, suffix));
				}
			}
			return Some(ParamSubst::TraitHandle(trait_path.to_owned()));
		}
	}
	// A trait which may still be mapped in a later decision round must not (yet) fall back to
	// an implementor substitution, as the final mapping must be used consistently.
	if pending_traits.contains(trait_path) { return None; }
	if let Some(implementors) = crate_types.traits_impld.get(trait_path) {
		let unique: HashSet<&String> = implementors.iter().collect();
		// Defer while any implementor may still be decided in a later round, so that decisions
		// and later re-derivations (eg when emitting impl blocks) never disagree.
		if unique.iter().any(|imp| pending_structs.contains(*imp)) { return None; }
		// (This is also how the traits a lock wrapper lends its value out through - eg
		// DefaultRouter's `S::Target: LockableScore` - are filled: the wrapper's object is
		// their one mapped implementor. An object held inside a lock wrapper, on the other
		// hand, has no Arc of its own native type to share.)
		let mut mapped = unique.iter().filter_map(|imp| {
			match uniffi.objects.get(*imp) {
				Some((Some(instantiation), _)) if !uniffi.held_in.contains_key(*imp) =>
					Some(((**imp).clone(), instantiation.clone())),
				_ => None,
			}
		});
		if let Some((path, wrapped)) = mapped.next() {
			if mapped.next().is_none() {
				return Some(ParamSubst::SharedObjParam(path, wrapped));
			}
		}
		// Failing that, a unique empty-struct implementor of the (unmapped) trait is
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

/// Finds the trait at the given (resolved) path in the AST, with the module it is defined in.
/// (Looked up in the AST directly, as crate_types.traits only lists exported traits without
/// lifetime parameters.)
fn find_trait_ast<'a>(path: &str, ast_storage: &'a FullLibraryAST) -> Option<(&'a String, &'a syn::ItemTrait)> {
	let (module, ident) = split_type_path(path);
	let (module_key, astmod) = ast_storage.modules.get_key_value(module)?;
	astmod.items.iter().find_map(|item| match item {
		syn::Item::Trait(t) if t.ident == ident => Some((module_key, t)),
		_ => None,
	})
}

/// Finds the lock wrappers of the mapped crates (see LockWrapper), which are recognized by
/// shape alone. A lock wrapper is an exported struct which
///  * has a single generic parameter `T`, a type bounded by a single trait,
///  * has a public associated function taking nothing but a `T` and returning `Self`, and
///  * implements a trait with argument-less `&self` methods returning associated types which
///    that trait bounds by `Deref<Target = Self::X>` (lending the value out for reading) and
///    by `DerefMut<Target = Self::Y>` (for writing), where the impl binds `X` and `Y` to `T`.
///
/// The objects held inside the wrapper are the structs implementing the bounding trait's
/// interface natively: every trait of its flattened chain which has items (a trait without any,
/// like `Score: ScoreLookUp + ScoreUpdate + Writeable`, only names the combination of its
/// supertraits, and is implemented by the dispatch enum itself), plus the serialization trait
/// where that is a supertrait.
fn detect_lock_wrappers<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) -> std::collections::BTreeMap<String, LockWrapper> {
	let mut res = std::collections::BTreeMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			if let syn::Visibility::Public(_) = s.vis {} else { continue; }
			if export_status(&s.attrs) != ExportStatus::Export { continue; }
			if s.generics.params.len() != 1 || s.generics.where_clause.is_some() { continue; }
			let tp = if let syn::GenericParam::Type(tp) = &s.generics.params[0] { tp } else { continue; };
			let mut trait_bounds = tp.bounds.iter().filter_map(|bound|
				if let syn::TypeParamBound::Trait(tb) = bound { Some(tb) } else { None });
			let bound = match (trait_bounds.next(), trait_bounds.next()) {
				(Some(tb), None) => match resolver.maybe_resolve_path(&tb.path) { Some(bound) => bound, None => continue },
				_ => continue,
			};
			let (bound_module, bound_t) = match find_trait_ast(&bound, ast_storage) { Some(found) => found, None => continue };

			let mut ctor = None;
			let mut read_fn = None;
			let mut write_fn = None;
			let mut guards = Vec::new();
			for other in astmod.items.iter() {
				let i = if let syn::Item::Impl(i) = other { i } else { continue; };
				let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
				if self_p.path.segments.last().map(|seg| seg.ident != s.ident).unwrap_or(true) { continue; }
				// The name this impl block gives the struct's parameter
				let impl_param = match first_type_arg(&self_p.path) {
					Some(syn::Type::Path(p)) => match p.path.get_ident() { Some(ident) => ident.clone(), None => continue },
					_ => continue,
				};
				let is_param = |ty: &syn::Type| if let syn::Type::Path(p) = ty { p.qself.is_none() && p.path.is_ident(&impl_param) } else { false };
				// `Self::X` paths
				let self_assoc = |ty: &syn::Type| if let syn::Type::Path(p) = ty {
					if p.qself.is_none() && p.path.segments.len() == 2 && p.path.segments[0].ident == "Self" {
						Some(p.path.segments[1].ident.clone())
					} else { None }
				} else { None };
				match &i.trait_ {
					None => {
						for impl_item in i.items.iter() {
							let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
							if let syn::Visibility::Public(_) = m.vis {} else { continue; }
							if export_status(&m.attrs) != ExportStatus::Export || !m.sig.generics.params.is_empty() { continue; }
							let takes_value = m.sig.inputs.len() == 1 && match &m.sig.inputs[0] {
								syn::FnArg::Typed(arg) => receiver_of(&m.sig.inputs[0]).is_none() && is_param(&arg.ty),
								_ => false,
							};
							let returns_self = match &m.sig.output {
								syn::ReturnType::Type(_, ty) => match &**ty {
									syn::Type::Path(p) => p.qself.is_none() && p.path.segments.last().map(|seg| seg.ident == "Self" || seg.ident == s.ident).unwrap_or(false),
									_ => false,
								},
								syn::ReturnType::Default => false,
							};
							if takes_value && returns_self && ctor.is_none() { ctor = Some(format!("{}", m.sig.ident)); }
						}
					},
					Some((_, trait_p, _)) => {
						let lend_path = match resolver.maybe_resolve_path(trait_p) { Some(path) => path, None => continue };
						let lend_t = match find_trait_ast(&lend_path, ast_storage) { Some((_, t)) => t, None => continue };
						for trait_item in lend_t.items.iter() {
							let m = if let syn::TraitItem::Method(m) = trait_item { m } else { continue; };
							if m.sig.inputs.len() != 1 || receiver_of(&m.sig.inputs[0]) != Some((true, false)) { continue; }
							if m.sig.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Lifetime(_))) { continue; }
							let guard_assoc = match &m.sig.output {
								syn::ReturnType::Type(_, ty) => match self_assoc(ty) { Some(assoc) => assoc, None => continue },
								syn::ReturnType::Default => continue,
							};
							// What the trait says the returned guard derefs to, and how
							let mut lends = None;
							for assoc_item in lend_t.items.iter() {
								let at = if let syn::TraitItem::Type(at) = assoc_item { at } else { continue; };
								if at.ident != guard_assoc { continue; }
								for at_bound in at.bounds.iter() {
									let tb = if let syn::TypeParamBound::Trait(tb) = at_bound { tb } else { continue; };
									let seg = tb.path.segments.last().unwrap();
									let mutable = if seg.ident == "DerefMut" { true } else if seg.ident == "Deref" { false } else { continue; };
									if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
										for arg in args.args.iter() {
											if let syn::GenericArgument::Binding(binding) = arg {
												if binding.ident == "Target" {
													if let Some(target_assoc) = self_assoc(&binding.ty) { lends = Some((mutable, target_assoc)); }
												}
											}
										}
									}
								}
							}
							let (mutable, target_assoc) = match lends { Some(lends) => lends, None => continue };
							// ... which this impl must bind to the struct's parameter
							let binds_param = i.items.iter().any(|impl_item| if let syn::ImplItem::Type(it) = impl_item {
								it.ident == target_assoc && is_param(&it.ty)
							} else { false });
							if !binds_param { continue; }
							let accessor = format!("{}::{}", lend_path, m.sig.ident);
							if mutable {
								if write_fn.is_none() { write_fn = Some(accessor); } else { continue; }
							} else {
								if read_fn.is_none() { read_fn = Some(accessor); } else { continue; }
							}
							for impl_item in i.items.iter() {
								if let syn::ImplItem::Type(it) = impl_item {
									if it.ident != guard_assoc { continue; }
									if let syn::Type::Path(guard_p) = &it.ty {
										if let Some(guard) = resolver.maybe_resolve_path(&guard_p.path) { guards.push(guard); }
									}
								}
							}
						}
					},
				}
			}
			let (ctor, read_fn, write_fn) = match (ctor, read_fn, write_fn) {
				(Some(ctor), Some(read_fn), Some(write_fn)) => (ctor, read_fn, write_fn),
				_ => continue,
			};

			let (chain, has_debug, has_eq, has_hash, has_writeable) =
				match resolve_trait_chain(&bound, bound_module, bound_t, ast_storage, crate_types) {
					Some(chain_info) => chain_info,
					None => continue,
				};
			if has_debug || has_eq || has_hash { continue; }
			let mut interface: Vec<String> = chain.iter().filter(|(_, _, chain_t)| !chain_t.items.is_empty())
				.map(|(chain_path, _, _)| chain_path.clone()).collect();
			if has_writeable { interface.push(SER_WRITEABLE.to_owned()); }
			if interface.is_empty() { continue; }

			let wrapper_path = format!("{}::{}", module, s.ident);
			let mut implementors = Vec::new();
			for (imp_module, imp_astmod) in ast_storage.modules.iter() {
				for imp_item in imp_astmod.items.iter() {
					let imp = if let syn::Item::Struct(imp) = imp_item { imp } else { continue; };
					if let syn::Visibility::Public(_) = imp.vis {} else { continue; }
					if export_status(&imp.attrs) != ExportStatus::Export { continue; }
					if imp.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Type(_))) { continue; }
					let imp_path = format!("{}::{}", imp_module, imp.ident);
					if imp_path == wrapper_path { continue; }
					let impls = match crate_types.trait_impls.get(&imp_path) { Some(impls) => impls, None => continue };
					if interface.iter().all(|required| impls.contains(required)) {
						implementors.push(imp_path);
					}
				}
			}
			let bound_ident = path_ident(&bound).to_owned();
			let mut slot_traits: Vec<String> = crate_types.trait_impls.get(&wrapper_path).map(|impls| impls.iter()
				.filter(|trait_path| find_trait_ast(trait_path, ast_storage).is_some() &&
					![SER_WRITEABLE, SER_READABLE, SER_LENGTH_READABLE, SER_MAYBE_READABLE, SER_READABLE_ARGS].contains(&&trait_path[..]))
				.cloned().collect()).unwrap_or_default();
			slot_traits.sort();
			slot_traits.dedup();
			res.insert(wrapper_path, LockWrapper {
				chain: chain.iter().map(|(chain_path, _, _)| chain_path.clone()).collect(),
				bound, ctor, read_fn, write_fn, guards, slot_traits, implementors,
				enum_path: format!("{}::{}", module, dispatch_ident(&bound_ident)),
				active: false, void: false,
			});
		}
	}
	res
}

/// Whether a dispatch enum can implement the given mapped trait by forwarding each method of
/// its flattened chain to whichever implementation it holds (see LockWrapper): the trait must
/// have no generic parameters, associated types or injected `eq`/`hash`, and every method of
/// the chain - provided ones included, as native implementors may override them - must have a
/// mapped signature (which is what the enum's impls are printed from) that is not generic over
/// a substituted parameter.
fn dispatchable_trait(trait_path: &str, ast_storage: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> bool {
	let mt = match uniffi.traits.get(trait_path) { Some(mt) => mt, None => return false };
	if !mt.subst_tys.is_empty() || !mt.assoc_substs.is_empty() || mt.has_debug || mt.has_eq || mt.has_hash { return false; }
	for (_, chain_module, chain_t) in mt.chain.iter() {
		let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
		for item in chain_t.items.iter() {
			match item {
				syn::TraitItem::Method(m) => match map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, uniffi) {
					Some((_, _, _, false, _)) => {},
					_ => return false,
				},
				_ => return false,
			}
		}
	}
	true
}

/// Looks up whether a parameter bounded directly by the given trait is filled by a lock
/// wrapper's dispatch enum (see LockWrapper): `Ok(Some(..))` with the substitution if so,
/// `Err` if that cannot be told yet (the wrapper's bounding trait may still be mapped in a
/// later decision round), and `Ok(None)` if no lock wrapper is involved.
fn dispatch_subst(trait_path: &str, uniffi: &UniffiTypes, pending_traits: &HashSet<String>) -> Result<Option<DispatchSubst>, ()> {
	for (wrapper_path, lw) in uniffi.lock_wrappers.iter() {
		if !lw.chain.iter().any(|member| member == trait_path) { continue; }
		if lw.active {
			// A value of the enum can only be made from a (possibly foreign) implementation of
			// the wrapper's own bounding trait, through that trait's adapter
			let foreign = if trait_path == lw.bound && uniffi.dispatch_has_foreign(lw) { Some(lw.bound.clone()) } else { None };
			return Ok(Some(DispatchSubst {
				enum_path: format!("crate::{}", lw.enum_path), wrapper: wrapper_path.clone(),
				read_fn: lw.read_fn.clone(), write_fn: lw.write_fn.clone(), foreign,
			}));
		}
		if !lw.void && pending_traits.contains(&lw.bound) { return Err(()); }
	}
	Ok(None)
}

/// Returns true if another of the generics' type parameters is bounded as a `Deref` to the
/// given one (`S: Deref<Target = SC>`)
fn is_deref_target_param(generics: &syn::Generics, param_name: &str) -> bool {
	generics.params.iter().any(|param| if let syn::GenericParam::Type(tp) = param {
		tp.bounds.iter().any(|bound| if let syn::TypeParamBound::Trait(tb) = bound {
			let seg = tb.path.segments.last().unwrap();
			seg.ident == "Deref" && if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
				args.args.iter().any(|arg| if let syn::GenericArgument::Binding(binding) = arg {
					binding.ident == "Target" && if let syn::Type::Path(p) = &binding.ty { p.path.is_ident(param_name) } else { false }
				} else { false })
			} else { false }
		} else { false })
	} else { false })
}

impl<'a> UniffiTypes<'a> {
	/// Whether the dispatch enum of the given (active) lock wrapper has a variant for foreign
	/// implementations: the bounding trait's adapter, where it has one
	fn dispatch_has_foreign(&self, lw: &LockWrapper) -> bool {
		self.traits.get(&lw.bound).map(|mt| mt.foreign_implementable && mt.has_adapter).unwrap_or(false)
	}
	/// The variants of the given lock wrapper's dispatch enum holding native implementors, in
	/// order: the variant's name (the implementor's), the mapped object's path, and the native
	/// type it holds
	fn dispatch_variants(&self, wrapper_path: &str) -> Vec<(String, String, String)> {
		let lw = self.lock_wrappers.get(wrapper_path).expect("lock wrappers are tracked");
		lw.implementors.iter().filter_map(|imp| {
			if self.held_in.get(imp).map(|held_in| held_in.wrapper != wrapper_path).unwrap_or(true) { return None; }
			match self.objects.get(imp) {
				Some((Some(instantiation), _)) => Some((path_ident(imp).to_owned(), imp.clone(), instantiation.clone())),
				_ => None,
			}
		}).collect()
	}
}

/// Attempts to resolve each generic type parameter of a generic type (or impl block) to a
/// concrete substitution, returning None if any parameter cannot (yet) be substituted.
///
/// Parameters which are `Deref` bound with their `Target` bound to a mapped trait (whether via
/// `where P::Target: Trait`, or inline via `P: Deref<Target: Trait>`), or bound by it directly,
/// are substituted with the trait's handle. Parameters `Deref` bound with their `Target` bound to
/// (an instantiation of) an already-mapped generic type (`P: Deref<Target = Ty<...>>`) are
/// substituted with the Arc shared with the object wrapping that type.
/// `allow_empty_defaults` is set for type-level parameters (of structs, enums, traits and
/// their impl blocks), whose foreign-implementable-trait slots may default to the trait's
/// empty native implementor; a function's own parameters are values which must be passed.
/// Why the generic parameters of a function could not be resolved (see resolve_generic_params),
/// as far as that can be told from the parameters alone: one bounded by a closure trait
/// (`F: Fn(u64) -> bool`, inline or in the where clause) is named, as closures have no mapping
/// whatever else the function takes.
fn unresolved_generics_reason(generics: &syn::Generics) -> String {
	let where_bounds = where_param_bounds(generics);
	for param in generics.params.iter() {
		let type_param = if let syn::GenericParam::Type(t) = param { t } else { continue; };
		let param_name = format!("{}", type_param.ident);
		let extra_bounds = where_bounds.get(&param_name).map(|v| &v[..]).unwrap_or(&[]);
		for bound in type_param.bounds.iter().chain(extra_bounds.iter()) {
			if let syn::TypeParamBound::Trait(tr) = bound {
				let last = tr.path.segments.last().unwrap();
				if let syn::PathArguments::Parenthesized(_) = &last.arguments {
					return format!("its generic parameter `{}` is a closure (`{}`), which has no mapping", param_name, src_str(&tr.path));
				}
			}
		}
	}
	format!("its generic parameters `{}` cannot be resolved", src_str(&generics.params))
}

#[cfg(test)]
mod generics_tests {
	use super::*;

	#[test]
	fn closure_parameters_are_named() {
		let f: syn::ItemFn = syn::parse_str("fn f<'a, R: Router, F>(router: &R, get: F) where F: Fn(u64, u32) -> Result<(), ()> {}").unwrap();
		assert_eq!(unresolved_generics_reason(&f.sig.generics), "its generic parameter `F` is a closure (`Fn (u64, u32) -> Result<(), ()>`), which has no mapping");
		let f: syn::ItemFn = syn::parse_str("fn f<F: FnOnce(&Message) -> bool, E>(sign: F) {}").unwrap();
		assert!(unresolved_generics_reason(&f.sig.generics).starts_with("its generic parameter `F` is a closure (`FnOnce"));
		// (anything else is left to the reader of the bounds)
		let f: syn::ItemFn = syn::parse_str("fn f<I: IntoIterator<Item = Future>>(futures: I) {}").unwrap();
		assert_eq!(unresolved_generics_reason(&f.sig.generics), "its generic parameters `I: IntoIterator<Item = Future>` cannot be resolved");
	}
}

fn resolve_generic_params(generics: &syn::Generics, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, pending_traits: &HashSet<String>, pending_structs: &HashSet<String>, allow_empty_defaults: bool) -> Option<Vec<(String, ParamSubst)>> {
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
								if let Some(resolved) = resolver.maybe_resolve_path(&tr.path) {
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
		// Parameters bounded only by secp context traits (eg BlindedMessagePath::new's T:
		// secp256k1::Signing, inline or in the where clause) need no substitution, as the
		// context arguments are skipped
		let where_bounds = where_param_bounds(generics);
		let extra_bounds = where_bounds.get(&param_name).map(|v| &v[..]).unwrap_or(&[]);
		if (!type_param.bounds.is_empty() || !extra_bounds.is_empty()) && type_param.bounds.iter().chain(extra_bounds.iter()).all(|bound| match bound {
			syn::TypeParamBound::Trait(tr) => resolver.maybe_resolve_path(&tr.path)
				.map(|resolved| is_secp_ctx_bound(&resolved)).unwrap_or(false),
			_ => false,
		}) { continue; }
		// Unbounded parameters defaulting to the unit type (eg SignOrCreationError<S = ()>,
		// the error of ChannelManager::create_bolt11_invoice) are instantiated at the default
		if type_param.bounds.is_empty() && extra_bounds.is_empty() {
			if let Some(syn::Type::Tuple(tup)) = &type_param.default {
				if tup.elems.is_empty() {
					substs.push((param_name, ParamSubst::Unit));
					continue;
				}
			}
		}
		let mut subst = None;
		for bound in type_param.bounds.iter() {
			let trait_bound = if let syn::TypeParamBound::Trait(t) = bound { t } else { continue; };
			// P: AsRef<Borrowed>, with Borrowed the borrowed form of a well-known owned type (eg
			// new_op_return's T: AsRef<PushBytes>): anything referring to a Borrowed will do, and
			// the owned type is what foreign code can pass. (AsRef is a prelude name, which the
			// resolver may not know, so it is matched as written.)
			if format!("{}", trait_bound.path.segments.last().unwrap().ident) == "AsRef" {
				if let Some(syn::Type::Path(borrowed_p)) = first_type_arg(&trait_bound.path) {
					if let Some(owned) = resolver.maybe_resolve_path(&borrowed_p.path).and_then(|borrowed| well_known_borrowed_form(&borrowed)) {
						subst = Some(ParamSubst::OwnedForm(owned.to_owned()));
					}
				}
				continue;
			}
			if format!("{}", trait_bound.path.segments.last().unwrap().ident) != "Deref" {
				if let Some(resolved) = resolver.maybe_resolve_path(&trait_bound.path) {
					// Parameters bounded by the trait a lock wrapper's parameter is bounded by
					// (or by a trait that one flattens) are filled by the wrapper's dispatch
					// enum, so that native code generic over them is instantiated for the
					// statically-dispatched native implementations (see LockWrapper). Until the
					// wrapper's own mapping is settled, so is the parameter's.
					match dispatch_subst(&resolved, uniffi, pending_traits) {
						Ok(Some(dispatch)) => {
							subst = Some(ParamSubst::Dispatch(dispatch));
							continue;
						},
						Ok(None) => {},
						Err(()) => return None,
					}
					if uniffi.lock_wrappers.values().any(|lw| lw.bound == resolved && !lw.active && !lw.void) { return None; }
					if let Some(mt) = uniffi.traits.get(&resolved).filter(|_| trait_has_handle(&resolved, uniffi)) {
						// Parameters directly bounded by a mapped trait (eg
						// Descriptor: SocketDescriptor, Signer: EcdsaChannelSigner) are
						// substituted with the trait's handle, like Deref-bound ones. Likewise,
						// a foreign-implementable trait whose only native implementor
						// is an empty struct (eg MessageHandler's CustomM) defaults to it.
						if !pending_traits.contains(&resolved) {
							// (Only type-level parameters are slots which may default: a
							// method's own parameters are values, eg send_onion_message's
							// contents, which must be passed)
							let (implementors_pending, empty) = if allow_empty_defaults && mt.foreign_implementable {
								empty_implementor(&resolved, crate_types, uniffi, pending_structs)
							} else { (false, None) };
							if implementors_pending {
								subst = None;
							} else if let Some((empty_path, suffix)) = empty {
								subst = Some(ParamSubst::DirectHandleOrEmpty(resolved, empty_path, suffix));
							} else {
								subst = Some(ParamSubst::DirectHandle(resolved));
							}
						}
					} else if is_deref_target_param(generics, &param_name) {
						// A parameter which is (only) another parameter's Deref target (eg
						// BackgroundProcessor's `S: Deref<Target = SC>, SC: WriteableScore`)
						// resolves like a Deref target bound by the same trait.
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
															if let Some(other_resolved) = resolver.maybe_resolve_path(&tr.path) {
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
									if let Some(resolved) = resolver.maybe_resolve_path(&target_p.path) {
										if trait_has_handle(&resolved, uniffi) {
											subst = Some(ParamSubst::TraitHandle(resolved));
										} else if let Some((Some(instantiation), _)) = uniffi.objects.get(&resolved) {
											// Note that we blindly assume the target's generic
											// arguments match the instantiation we mapped it
											// with. rust-lightning is consistent about this,
											// and inconsistencies fail to compile.
											// (An object held inside a lock wrapper has no Arc
											// of its own native type to share.)
											if !uniffi.held_in.contains_key(&resolved) {
												subst = Some(ParamSubst::SharedObjParam(resolved.clone(), instantiation.clone()));
											}
										}
									}
								}
							}
						},
						syn::GenericArgument::Constraint(constraint) if format!("{}", constraint.ident) == "Target" => {
							// P: Deref<Target: Trait>
							for cbound in constraint.bounds.iter() {
								if let syn::TypeParamBound::Trait(tr) = cbound {
									if let Some(resolved) = resolver.maybe_resolve_path(&tr.path) {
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
	// (Objects holding their native value behind a lock rather than in an `Arc` are those which
	// substitute no parameter, see walk_ast_uniffi: there is no `Arc` of theirs to hand out)
	if substs.iter().any(|(_, subst)| matches!(subst, ParamSubst::SharedObjParam(path, _) if value_inst_ty(path).is_some())) {
		return None;
	}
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
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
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

/// The generic objects whose `Arc` is handed to other native objects: those which substitute a
/// generic parameter (see ParamSubst::SharedObjParam) of some type, trait, impl block, method or
/// function. Every set of generics the mapping code resolves - those of exported types, traits
/// and functions, of the impl blocks of mapped types, and of the methods of mapped types,
/// traits and lifetime-bound guards - is resolved here, the same way, with the decisions on
/// which types and traits are mapped all made. (resolve_generic_params refuses to substitute
/// an object found not to be shared, so a use missed here ends up unmapped, never miscompiled.)
fn arc_shared_objects(ast_storage: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> HashSet<String> {
	let mut shared = HashSet::new();
	let none = HashSet::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		let mut note = |generics: &syn::Generics| {
			if generics.params.is_empty() { return; }
			// (Whether empty implementors may be defaulted to does not change which objects
			// are substituted, but resolve both ways rather than rely on it)
			for allow_empty_defaults in [true, false] {
				if let Some(substs) = resolve_generic_params(generics, &resolver, crate_types, uniffi, &none, &none, allow_empty_defaults) {
					for (_, subst) in substs {
						if let ParamSubst::SharedObjParam(path, _) = subst { shared.insert(path); }
					}
				}
			}
		};
		let exported = |vis: &syn::Visibility, attrs: &[syn::Attribute]| matches!(vis, syn::Visibility::Public(_)) &&
			matches!(export_status(attrs), ExportStatus::Export|ExportStatus::NotImplementable);
		for item in astmod.items.iter() {
			match item {
				syn::Item::Struct(s) if exported(&s.vis, &s.attrs) => {
					note(&s.generics);
					note(&with_inferred_bounds(&s.generics, uniffi.inferred_param_bounds.get(&format!("{}::{}", module, s.ident))));
				},
				syn::Item::Enum(e) if exported(&e.vis, &e.attrs) => note(&e.generics),
				syn::Item::Trait(t) if exported(&t.vis, &t.attrs) => {
					note(&t.generics);
					for trait_item in t.items.iter() {
						if let syn::TraitItem::Method(m) = trait_item { note(&m.sig.generics); }
					}
				},
				syn::Item::Impl(i) => {
					// Inherent impl blocks, and the deserialization impls read constructors
					// and functions are mapped from
					let relevant_trait = match &i.trait_ {
						None => true,
						Some((_, trait_path, _)) => resolver.maybe_resolve_path(trait_path).as_deref() == Some(SER_READABLE_ARGS),
					};
					if !relevant_trait { continue; }
					let self_resolved = match &*i.self_ty {
						syn::Type::Path(p) => match resolver.maybe_resolve_path(&p.path) {
							Some(self_resolved) => Some(self_resolved),
							None => continue,
						},
						syn::Type::Tuple(_) => None,
						_ => continue,
					};
					if let Some(self_resolved) = &self_resolved {
						let guard = uniffi.lifetime_structs.contains(self_resolved);
						if !guard && !uniffi.objects.contains_key(self_resolved) && !uniffi.mirror_enums.contains(self_resolved) &&
								!uniffi.unit_enums.contains_key(self_resolved) {
							continue;
						}
						if !guard {
							note(&i.generics);
							note(&with_inferred_bounds(&i.generics, uniffi.inferred_param_bounds.get(self_resolved)));
						}
					} else {
						note(&i.generics);
					}
					for impl_item in i.items.iter() {
						if let syn::ImplItem::Method(m) = impl_item {
							if exported(&m.vis, &m.attrs) { note(&m.sig.generics); }
						}
					}
				},
				syn::Item::Fn(f) if exported(&f.vis, &f.attrs) => note(&f.sig.generics),
				_ => {},
			}
		}
	}
	shared
}

/// Returns true if the given (resolved) path names a public, non-generic struct or enum of the
/// mapped crates - a concrete type, usable as the type argument of a generic struct mapped per
/// instantiation (see UniffiTypes::instantiations). It need not be exported to bindings: as a
/// type argument it only ever appears inside the native type's path.
fn is_concrete_local_type(resolved: &str, ast_storage: &FullLibraryAST) -> bool {
	let (module, ident) = split_type_path(resolved);
	let items = match ast_storage.modules.get(module) { Some(astmod) => &astmod.items, None => return false };
	items.iter().any(|item| match item {
		syn::Item::Struct(s) => s.ident == ident && matches!(s.vis, syn::Visibility::Public(_)) &&
			s.generics.params.is_empty() && export_status(&s.attrs) != ExportStatus::TestOnly,
		syn::Item::Enum(e) => e.ident == ident && matches!(e.vis, syn::Visibility::Public(_)) &&
			e.generics.params.is_empty() && export_status(&e.attrs) != ExportStatus::TestOnly,
		_ => false,
	})
}

/// Collects the concrete instantiations of the given candidate generic structs appearing in
/// the given type (eg the `PayerProofBuilder<ExplicitSigningPubkey>` in a method's `Result`
/// return): paths resolving to a candidate whose type arguments are all concrete types (see
/// is_concrete_local_type) rather than generic parameters in scope.
fn find_instantiations(ty: &syn::Type, resolver: &ImportResolver, ast_storage: &FullLibraryAST, candidates: &HashMap<String, &syn::ItemStruct>, in_scope_params: &HashSet<String>, found: &mut Vec<(String, Vec<String>)>) {
	match ty {
		syn::Type::Path(p) => {
			if p.qself.is_some() { return; }
			for seg in p.path.segments.iter() {
				if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
					for arg in args.args.iter() {
						if let syn::GenericArgument::Type(arg_ty) = arg {
							find_instantiations(arg_ty, resolver, ast_storage, candidates, in_scope_params, found);
						}
					}
				}
			}
			let resolved = match resolver.maybe_resolve_path(&p.path) { Some(r) => r, None => return };
			let candidate = match candidates.get(&resolved) { Some(s) => s, None => return };
			let args = match concrete_type_args(&p.path, resolver, &HashMap::new()) { Some(args) => args, None => return };
			if args.len() != candidate.generics.params.len() { return; }
			let arg_tys = if let syn::PathArguments::AngleBracketed(a) = &p.path.segments.last().unwrap().arguments { a } else { return; };
			let names_param = arg_tys.args.iter().any(|arg| if let syn::GenericArgument::Type(syn::Type::Path(ap)) = arg {
				ap.path.get_ident().map(|ident| in_scope_params.contains(&format!("{}", ident))).unwrap_or(false)
			} else { false });
			if names_param || !args.iter().all(|arg| is_concrete_local_type(arg, ast_storage)) { return; }
			if !found.iter().any(|(path, found_args)| *path == resolved && *found_args == args) {
				found.push((resolved, args));
			}
		},
		syn::Type::Reference(r) => find_instantiations(&r.elem, resolver, ast_storage, candidates, in_scope_params, found),
		syn::Type::Slice(s) => find_instantiations(&s.elem, resolver, ast_storage, candidates, in_scope_params, found),
		syn::Type::Array(a) => find_instantiations(&a.elem, resolver, ast_storage, candidates, in_scope_params, found),
		syn::Type::Paren(p) => find_instantiations(&p.elem, resolver, ast_storage, candidates, in_scope_params, found),
		syn::Type::Tuple(t) => {
			for elem in t.elems.iter() {
				find_instantiations(elem, resolver, ast_storage, candidates, in_scope_params, found);
			}
		},
		_ => {},
	}
}

/// The names of the type parameters the given generics declare
fn type_param_names(generics: &syn::Generics) -> impl Iterator<Item = String> + '_ {
	generics.params.iter().filter_map(|param| if let syn::GenericParam::Type(tp) = param { Some(format!("{}", tp.ident)) } else { None })
}

/// The inherent impl blocks (among a generic struct's module's items) whose methods the
/// instantiation of the struct with the given (resolved) type arguments has, each with the
/// concrete type its impl-level type parameters stand for:
///  * blocks implemented for all instantiations, `impl<S: Bound> Generic<S>`, where the
///    instantiation's arguments implement the bounds (unconditionally, as trait impls are
///    recorded by type path alone), and
///  * blocks implemented for the instantiation itself, `impl Generic<Concrete>`.
/// A block may mix the two per argument. Blocks of any other shape (further parameters, or
/// arguments which are neither) are not considered.
fn instantiation_impls<'a>(items: &'a [syn::Item], struct_path: &str, args: &[String], resolver: &ImportResolver, crate_types: &CrateTypes) -> Vec<(&'a syn::ItemImpl, Vec<(String, String)>)> {
	let mut res = Vec::new();
	'impls: for item in items.iter() {
		let i = if let syn::Item::Impl(i) = item { i } else { continue; };
		if i.trait_.is_some() || !where_clause_trivial(&i.generics) { continue; }
		let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
		if resolver.maybe_resolve_path(&self_p.path).as_deref() != Some(struct_path) { continue; }
		let self_args: Vec<&syn::Type> = match &self_p.path.segments.last().unwrap().arguments {
			syn::PathArguments::AngleBracketed(a) => a.args.iter().filter_map(|arg|
				if let syn::GenericArgument::Type(t) = arg { Some(t) } else { None }).collect(),
			_ => continue,
		};
		if self_args.len() != args.len() { continue; }
		if i.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Type(_))) { continue; }
		let mut bindings: Vec<(String, String)> = Vec::new();
		for (self_arg, concrete) in self_args.iter().zip(args.iter()) {
			let arg_p = match self_arg {
				syn::Type::Path(arg_p) if arg_p.qself.is_none() => arg_p,
				_ => continue 'impls,
			};
			let param = arg_p.path.get_ident().and_then(|ident| i.generics.params.iter().find_map(|param| match param {
				syn::GenericParam::Type(tp) if tp.ident == *ident => Some(tp),
				_ => None,
			}));
			if let Some(tp) = param {
				let name = format!("{}", tp.ident);
				if bindings.iter().any(|(bound_name, bound_to)| *bound_name == name && bound_to != concrete) { continue 'impls; }
				for bound in tp.bounds.iter() {
					let tb = if let syn::TypeParamBound::Trait(tb) = bound { tb } else { continue; };
					// (`?Sized` and the auto traits are not implemented by impl blocks)
					if matches!(tb.modifier, syn::TraitBoundModifier::Maybe(_)) ||
							["Sized", "Send", "Sync", "Unpin"].iter().any(|auto| tb.path.is_ident(auto)) {
						continue;
					}
					let impls = match crate_types.trait_impls.get(concrete) { Some(impls) => impls, None => continue 'impls };
					// (Paths of prelude traits do not resolve; match those by name)
					let by_name = tb.path.get_ident().map(|id| {
						let suffix = format!("::{}", id);
						impls.iter().any(|t| t.ends_with(&suffix))
					}).unwrap_or(false);
					let implemented = match resolver.maybe_resolve_path(&tb.path) {
						Some(bound_resolved) => impls.contains(&bound_resolved) || by_name,
						None => by_name,
					};
					if !implemented { continue 'impls; }
				}
				bindings.push((name, concrete.clone()));
			} else if resolver.maybe_resolve_path(&arg_p.path).as_deref() != Some(concrete.as_str()) ||
					arg_p.path.segments.iter().any(|seg| !seg.arguments.is_empty()) {
				continue 'impls;
			}
		}
		// (Every parameter of the block must be one of the struct's arguments)
		if type_param_names(&i.generics).any(|name| !bindings.iter().any(|(bound_name, _)| *bound_name == name)) { continue; }
		res.push((i, bindings));
	}
	res
}

/// Returns true if the given method signature returns `Self` - spelled as such, or as the
/// (resolved) path of the type the method is implemented on - or a `Result` of it.
fn sig_returns_self(sig: &syn::Signature, self_path: &str, resolver: &ImportResolver) -> bool {
	let is_self = |ty: &syn::Type| if let syn::Type::Path(p) = ty {
		p.qself.is_none() && (p.path.is_ident("Self") || resolver.maybe_resolve_path(&p.path).as_deref() == Some(self_path))
	} else { false };
	let ty = if let syn::ReturnType::Type(_, ty) = &sig.output { &**ty } else { return false; };
	if is_self(ty) { return true; }
	if let syn::Type::Path(p) = ty {
		if p.qself.is_none() && resolver.maybe_resolve_path(&p.path).as_deref() == Some("Result") {
			return first_type_arg(&p.path).map(|ok_ty| is_self(ok_ty)).unwrap_or(false);
		}
	}
	false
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
	// Generic enums which we may be able to mirror, if their parameters can be substituted
	let mut generic_enum_candidates = Vec::new();
	let mut lifetime_structs = HashSet::new();
	// Exported enums with lifetime (and no type) parameters
	let mut lifetime_enums = Vec::new();
	// Bounds generic structs leave to their inherent impl blocks (see
	// UniffiTypes::inferred_param_bounds)
	let mut inferred_param_bounds: HashMap<String, HashMap<usize, Vec<syn::TypeParamBound>>> = HashMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		for item in astmod.items.iter() {
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			let (struct_ident, bounds) = match crate::types::impl_param_bounds(i) { Some(b) => b, None => continue };
			let st = astmod.items.iter().find_map(|it| if let syn::Item::Struct(st) = it {
				if format!("{}", st.ident) == struct_ident { Some(st) } else { None } } else { None });
			let st = if let Some(st) = st { st } else { continue; };
			let entry = inferred_param_bounds.entry(format!("{}::{}", module, struct_ident)).or_insert_with(HashMap::new);
			for (idx, b) in bounds {
				let unbounded = st.generics.params.iter().filter_map(|p| if let syn::GenericParam::Type(tp) = p { Some(tp) } else { None })
					.nth(idx).map(|tp| tp.bounds.is_empty()).unwrap_or(false);
				if unbounded { entry.entry(idx).or_insert_with(|| b.into_iter().cloned().collect()); }
			}
		}
	}
	// Idents of all mapped types. uniffi exposes types in a single flat namespace, so mapped type
	// names must be unique crate-wide. This already (mostly) holds as the C bindings flatten
	// names into a single namespace as well, but we check and skip dupes defensively.
	let mut claimed_idents = HashSet::new();
	for name in well_known_custom_type_names() {
		claimed_idents.insert(name.to_string());
	}
	// The std traits non-generic types derive (manual impls are collected below). Derives on
	// generic types bound each type parameter by the trait, which the substituted adapters do
	// not generally satisfy, so only manual impls count for those.
	let mut derived_std: HashMap<String, HashSet<String>> = HashMap::new();

	for (module, astmod) in ast_storage.modules.iter() {
		for item in astmod.items.iter() {
			match item {
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {} else { continue; }
					if export_status(&s.attrs) != ExportStatus::Export { continue; }
					// Types with lifetime or const generics cannot be mapped
					let mut only_type_params = true;
					let mut has_lifetime = false;
					let mut has_type_param = false;
					for param in s.generics.params.iter() {
						match param {
							syn::GenericParam::Type(_) => has_type_param = true,
							syn::GenericParam::Lifetime(_) => { has_lifetime = true; only_type_params = false; },
							_ => only_type_params = false,
						}
					}
					if has_lifetime && !has_type_param {
						lifetime_structs.insert(format!("{}::{}", module, s.ident));
					}
					if !only_type_params { continue; }
					if !claimed_idents.insert(format!("{}", s.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, s.ident);
						continue;
					}
					if s.generics.params.is_empty() {
						let path = format!("{}::{}", module, s.ident);
						derived_std.insert(path.clone(), derive_names(&s.attrs));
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
					// (Uninhabited enums, eg the Bolt11Bech32 checksum marker, have no values to map)
					if e.variants.is_empty() { continue; }
					// Enums generic only over lifetimes (eg UnsignedGossipMessage<'a>, holding
					// references) are mirrored like plain enums, with the references cloned out
					let lifetimes_only = !e.generics.params.is_empty() &&
						e.generics.params.iter().all(|param| if let syn::GenericParam::Lifetime(_) = param { true } else { false });
					if !e.generics.params.is_empty() && !lifetimes_only {
						// Generic enums (eg GossipSync) are mirrored if their parameters can be
						// substituted like a generic struct's (decided below)
						if e.generics.params.iter().all(|param| if let syn::GenericParam::Type(_) = param { true } else { false }) &&
								!is_enum_opaque(e) && all_variants_exported(e) &&
								claimed_idents.insert(format!("{}", e.ident)) {
							generic_enum_candidates.push((module.clone(), format!("{}::{}", module, e.ident), e));
						}
						continue;
					}
					if !claimed_idents.insert(format!("{}", e.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, e.ident);
						continue;
					}
					let path = format!("{}::{}", module, e.ident);
					if !lifetimes_only {
						derived_std.insert(path.clone(), derive_names(&e.attrs));
					} else {
						lifetime_enums.push(path.clone());
					}
					if !is_enum_opaque(e) && is_unit_enum(e) {
						unit_enums.insert(path, e);
					} else {
						if !is_enum_opaque(e) && all_variants_exported(e) {
							mirror_candidates.push((module.clone(), path.clone(), e));
						}
						// Enums which cannot be mirrored (decided below) are mapped as objects,
						// so insert all of them here and remove the mirrorable ones later.
						// (Lifetime-bound enums cannot be held by value, so are mirrored or not
						// mapped at all.)
						if !lifetimes_only {
							objects.insert(path, (None, &e.ident));
						}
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
							match resolver.maybe_resolve_path(&p.path) {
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
					let (chain, has_debug, has_eq, has_hash, has_writeable) =
						match resolve_trait_chain(&path, module, t, ast_storage, crate_types) {
							Some(chain_info) => chain_info,
							None => continue,
						};
					if !claimed_idents.insert(format!("{}", t.ident)) {
						eprintln!("Skipping uniffi mapping of {}::{} as another type with the same name exists", module, t.ident);
						continue;
					}
					trait_candidates.push((module.clone(), path, t, foreign_implementable, chain, has_debug, has_eq, has_hash, has_writeable));
				},
				_ => {},
			}
		}
	}

	let mut uniffi = UniffiTypes { objects, unit_enums, mirror_enums: HashSet::new(), current_type_substs: Default::default(), borrowing_enums: HashSet::new(), traits: HashMap::new(), unit_structs, consumable: HashSet::new(), lock_wrappers: Default::default(), held_in: HashMap::new(), snapshots: Default::default(), snapshot_candidates: HashSet::new(), tuples: Default::default(), value_fields, fromstr_impls: HashMap::new(), std_impls: derived_std, byte_arrays: Default::default(), prim_arrays: Default::default(), error_types: HashSet::new(), mirror_structs: HashMap::new(), option_held: HashSet::new(), guard_derefs: HashMap::new(), results: Default::default(), from_impls: HashMap::new(), views: HashMap::new(), cow_objects: HashSet::new(), claimed_type_idents: HashSet::new(), lifetime_structs, inferred_param_bounds, generic_enums: HashMap::new(), current_param_substs: Default::default(), instantiations: HashMap::new(), as_ref_impls: HashMap::new(), try_from_impls: HashMap::new() };

	// Collect (possibly cross-module) FromStr/Display impls - eg Bolt11Invoice's live in the
	// private lightning_invoice::de/ser modules rather than the type's own module. Prelude
	// paths are unresolvable, so match the trait by name. Private modules are not walked into
	// by FullLibraryAST but their impls of exported types are still relevant, so descend into
	// them with a resolver built from their `use`s.
	fn collect_str_impls(items: &[syn::Item], module: &str, resolver: &ImportResolver, ast_storage: &FullLibraryAST, uniffi: &mut UniffiTypes) {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		for item in items.iter() {
			match item {
				syn::Item::Impl(i) => {
					let trait_p = match &i.trait_ { Some((_, trait_p, _)) => trait_p, None => continue };
					let trait_name = format!("{}", trait_p.segments.last().unwrap().ident);
					if trait_name == "From" && i.generics.params.is_empty() {
						// `impl From<X> for Y` -> a from_x constructor
						if let (syn::Type::Path(p), Some(src)) = (&*i.self_ty, first_type_arg(trait_p)) {
							if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
								// (The constructor is written in Y's module, with its imports)
								let src = if split_type_path(&resolved).0 == module { Some(src.clone()) } else { absolute_ty(src, resolver) };
								if let Some(src) = src {
									uniffi.from_impls.entry(resolved).or_insert_with(Vec::new).push((module.to_owned(), src));
								}
							}
						}
						continue;
					}
					if trait_name == "TryFrom" {
						// `impl TryFrom<X> for Y` -> a try_from_x constructor
						if let (syn::Type::Path(p), Some(src)) = (&*i.self_ty, first_type_arg(trait_p)) {
							// (Conversions from non-public types are no part of the public API)
							let public = export_status(&i.attrs) == ExportStatus::Export && !names_non_public_type(src, items, resolver, ast_storage);
							if let (Some(resolved), true) = (resolver.maybe_resolve_path(&p.path), public) {
								let try_from_impl = TryFromImpl::new(i, src, &resolved, resolver);
								uniffi.try_from_impls.entry(resolved).or_insert_with(Vec::new).push(try_from_impl);
							}
						}
						continue;
					}
					if trait_name == "AsRef" {
						// `impl AsRef<T> for X` -> an as_t accessor
						if let (syn::Type::Path(p), Some(target)) = (&*i.self_ty, first_type_arg(trait_p)) {
							if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
								let spelled = if split_type_path(&resolved).0 == module { Some(target.clone()) } else { absolute_ty(target, resolver) };
								uniffi.as_ref_impls.entry(resolved).or_insert_with(Vec::new).push((target.clone(), spelled));
							}
						}
						continue;
					}
					if trait_name == "Deref" || trait_name == "DerefMut" {
						// `impl Deref for X` -> an as_t accessor like `AsRef`'s (see DerefImpl)
						if let syn::Type::Path(p) = &*i.self_ty {
							if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
								note_deref_impl(i, trait_name == "DerefMut", resolved, module, resolver);
							}
						}
						continue;
					}
					match &trait_name as &str {
						"FromStr"|"Display"|"Debug"|"PartialEq"|"Hash" => {},
						_ => continue,
					}
					if let syn::Type::Path(p) = &*i.self_ty {
						if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
							// Recorded for any local type (objects and mirrored enums alike);
							// the writers check what they map.
							if trait_name == "FromStr" {
								let err_ty = i.items.iter().find_map(|it| match it {
									syn::ImplItem::Type(t) if format!("{}", t.ident) == "Err" => absolute_ty(&t.ty, resolver),
									_ => None,
								});
								uniffi.fromstr_impls.insert(resolved, err_ty);
							} else if !generics_bound_by_std_traits(&i.generics) {
								// (Impls requiring the type's parameters to implement the trait
								// themselves - eg ChannelMonitor's PartialEq, `where Signer:
								// PartialEq` - are not satisfied by the substituted adapters)
								uniffi.std_impls.entry(resolved).or_insert_with(HashSet::new).insert(trait_name);
							}
						}
					}
				},
				syn::Item::Mod(m) if m.content.is_some() => {
					let priv_items = &m.content.as_ref().unwrap().1;
					let use_items: Vec<&syn::Item> = priv_items.iter()
						.filter(|item| if let syn::Item::Use(_) = item { true } else { false }).collect();
					let priv_path = format!("{}::{}", module, m.ident);
					let priv_resolver = ImportResolver::from_borrowed_items(orig_crate, ast_storage, &priv_path, &use_items);
					collect_str_impls(priv_items, &priv_path, &priv_resolver, ast_storage, uniffi);
				},
				_ => {},
			}
		}
	}
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		collect_str_impls(&astmod.items, module, &resolver, ast_storage, &mut uniffi);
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
			let mut borrowing = false;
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
						Some(conv) => borrowing |= conv.contains_by_ref(),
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
					decisions.push((path, borrowing));
				}
			}
		}
		for (path, borrowing) in decisions {
			uniffi.objects.remove(&path);
			if borrowing { uniffi.borrowing_enums.insert(path.clone()); }
			uniffi.mirror_enums.insert(path);
		}
		remaining_mirrors = next_mirrors;
		if !progressed || remaining_mirrors.is_empty() { break; }
	}

	// Structs used as the error type of some exported trait's method (eg LightningError in
	// RoutingMessageHandler's, ReplayEvent in EventHandler's) are mirrored as single-variant
	// uniffi Error enums (see UniffiTypes::mirror_structs) rather than mapped as objects, as
	// uniffi callback interfaces can only raise enum errors. Requires all fields to be public
	// and mappable (like a mirrored enum's), and literal construction (no non_exhaustive).
	let mut trait_error_structs = HashSet::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let t = if let syn::Item::Trait(t) = item { t } else { continue; };
			if matches!(export_status(&t.attrs), ExportStatus::NoExport|ExportStatus::TestOnly) { continue; }
			for ti in t.items.iter() {
				if let syn::TraitItem::Method(m) = ti {
					if let Some(err) = result_err_path(&m.sig.output, &resolver) {
						trait_error_structs.insert(err);
					}
				}
			}
		}
	}
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			let path = format!("{}::{}", module, s.ident);
			if !trait_error_structs.contains(&path) { continue; }
			if !matches!(uniffi.objects.get(&path), Some((None, _))) { continue; }
			if has_attr(&s.attrs, "non_exhaustive") { continue; }
			let mappable = s.fields.iter().all(|field|
				matches!(field.vis, syn::Visibility::Public(_)) && export_status(&field.attrs) == ExportStatus::Export &&
				map_field_ty(&field.ty, &resolver, crate_types, &uniffi, true).map(|conv| !conv.ret_only() && !conv.contains_by_ref()).unwrap_or(false));
			if !mappable { continue; }
			let suffix = match &s.fields {
				syn::Fields::Named(f) if !f.named.is_empty() => None,
				syn::Fields::Unnamed(f) if !f.unnamed.is_empty() => continue,
				_ => Some(*uniffi.unit_structs.get(&path).expect("field-less structs are unit structs")),
			};
			uniffi.objects.remove(&path);
			uniffi.mirror_structs.insert(path, suffix);
		}
	}

	// Non-Clone value objects with consuming methods (eg BackgroundProcessor::stop/join) hold
	// the native value in an Option so such methods can take it (see UniffiTypes::option_held).
	// Structs rebuilt field-by-field when passed by value (see UniffiTypes::value_fields) keep
	// that mapping instead.
	// The same goes for those which some exported function or method takes by value, alone or
	// in a Vec or an Option (eg the Futures of Sleeper::new): passing the object moves the
	// native value out of its wrapper, as the native call moves it out of the caller's hands.
	let mut taken_by_value = Vec::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		// (A generic parameter may share its name with a type, eg process_events_async's Sleeper)
		let type_params = |generics: &syn::Generics| generics.params.iter().filter_map(|param|
			if let syn::GenericParam::Type(tp) = param { Some(format!("{}", tp.ident)) } else { None }).collect::<Vec<_>>();
		let mut scan_sig = |vis: &syn::Visibility, attrs: &[syn::Attribute], sig: &syn::Signature, mut params: Vec<String>| {
			if !matches!(vis, syn::Visibility::Public(_)) || export_status(attrs) != ExportStatus::Export { return; }
			params.extend(type_params(&sig.generics));
			for inp in sig.inputs.iter() {
				if receiver_of(inp).is_some() { continue; }
				if let syn::FnArg::Typed(arg) = inp { collect_owned_ty_paths(&arg.ty, &resolver, &params, &mut taken_by_value); }
			}
		};
		for item in astmod.items.iter() {
			match item {
				syn::Item::Fn(f) => scan_sig(&f.vis, &f.attrs, &f.sig, Vec::new()),
				syn::Item::Impl(i) if i.trait_.is_none() => {
					for ii in i.items.iter() {
						if let syn::ImplItem::Method(m) = ii { scan_sig(&m.vis, &m.attrs, &m.sig, type_params(&i.generics)); }
					}
				},
				_ => {},
			}
		}
	}
	let mut option_held = HashSet::new();
	for (module, astmod) in ast_storage.modules.iter() {
		for item in astmod.items.iter() {
			let st = if let syn::Item::Struct(st) = item { st } else { continue; };
			let path = format!("{}::{}", module, st.ident);
			if !taken_by_value.contains(&path) || !matches!(uniffi.objects.get(&path), Some((None, _))) { continue; }
			if uniffi.value_fields.contains_key(&path) || crate_types.is_clonable(&format!("crate::{}", path)) { continue; }
			option_held.insert(path);
		}
	}
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			if i.trait_.is_some() || !i.generics.params.is_empty() { continue; }
			let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
			let self_resolved = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
			if !matches!(uniffi.objects.get(&self_resolved), Some((None, _))) { continue; }
			if uniffi.value_fields.contains_key(&self_resolved) { continue; }
			if crate_types.is_clonable(&format!("crate::{}", self_resolved)) { continue; }
			let is_struct = astmod.items.iter().any(|it| if let syn::Item::Struct(st) = it {
				format!("{}::{}", module, st.ident) == self_resolved } else { false });
			if !is_struct { continue; }
			let consumes = i.items.iter().any(|ii| if let syn::ImplItem::Method(m) = ii {
				matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export &&
					m.sig.inputs.iter().any(|inp| receiver_of(inp) == Some((false, false)))
			} else { false });
			if consumes { option_held.insert(self_resolved); }
		}
	}
	uniffi.option_held = option_held;

	// The lifetime-bound types which trait methods may pass as snapshot Records (see
	// UniffiTypes::snapshot_candidates): those without a mapping of their own, whose name no
	// other mapped type has.
	let mut snapshot_candidates: Vec<String> = lifetime_enums.into_iter().filter(|path| !uniffi.mirror_enums.contains(path)).collect();
	let mut lifetime_struct_idents: HashMap<&str, usize> = HashMap::new();
	for path in uniffi.lifetime_structs.iter() {
		*lifetime_struct_idents.entry(path_ident(path)).or_insert(0) += 1;
	}
	for path in uniffi.lifetime_structs.iter() {
		if uniffi.std_impls.get(path).map(|traits| traits.contains("Display")).unwrap_or(false) { continue; }
		if claimed_idents.contains(path_ident(path)) || lifetime_struct_idents[path_ident(path)] != 1 { continue; }
		snapshot_candidates.push(path.clone());
	}
	uniffi.snapshot_candidates = snapshot_candidates.into_iter().collect();

	uniffi.lock_wrappers = detect_lock_wrappers(ast_storage, crate_types);

	// Finally, decide which trait candidates have fully-mappable methods and which generic
	// structs have fully-substitutable parameters. Traits, generic structs, and generic traits
	// may reference each other (eg ChainMonitor requires the Persist trait, which requires the
	// ChannelMonitor generic struct), so we iterate rounds of both until no progress is made.
	let mut remaining_traits = trait_candidates;
	let mut remaining_generics = generic_candidates;
	let mut remaining_generic_enums = generic_enum_candidates;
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
			remaining_traits.iter().map(|(_, path, _, _, _, _, _, _, _)| path.clone()).collect()
		};
		let pending_structs: HashSet<String> = if stage >= 2 {
			HashSet::new()
		} else {
			remaining_generics.iter().map(|(_, path, _)| path.clone()).collect()
		};

		let mut next_traits = Vec::new();
		for (module, path, t, foreign_implementable, chain, has_debug, has_eq, has_hash, has_writeable) in remaining_traits {
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			let substs = if t.generics.params.is_empty() {
				Some(Vec::new())
			} else {
				resolve_generic_params(&t.generics, &resolver, crate_types, &uniffi, &pending_traits, &pending_structs, true)
			};
			let mut mappable = substs.is_some();
			let mut assoc_substs = Vec::new();
			let mut assoc_owners = Vec::new();
			if mappable {
				// Associated types (of the trait or any chain member, eg CustomMessageHandler's
				// supertrait CustomMessageReader::CustomMessage) bounded by a mapped trait are
				// projected to that trait's handle (eg SignerProvider's EcdsaSigner), which is
				// what the trait's dispatch enum and its adapter bind them to. Bounding traits
				// which are not (yet) mapped defer the decision to a later round.
				'assoc_chain: for (chain_path, chain_module, chain_t) in chain.iter() {
					let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
					let chain_crate = chain_module.splitn(2, "::").next().unwrap();
					let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
					for item in chain_t.items.iter() {
						if let syn::TraitItem::Type(at) = item {
							let mut substituted = false;
							for bound in at.bounds.iter() {
								if let syn::TypeParamBound::Trait(tr) = bound {
									if let Some(resolved) = chain_resolver.maybe_resolve_path(&tr.path) {
										if trait_has_handle(&resolved, &uniffi) &&
												!uniffi.lock_wrappers.values().any(|lw| lw.bound == resolved && !lw.active && !lw.void) {
											assoc_substs.push((format!("{}", at.ident),
												format!("crate::{}", handle_path(&resolved))));
											assoc_owners.push(chain_path.clone());
											substituted = true;
										}
									}
								}
							}
							if !substituted { mappable = false; break 'assoc_chain; }
						}
					}
				}
			}
			let mut has_adapter = foreign_implementable;
			let mut trait_skip = "its generic parameters or associated types cannot be resolved to mapped types".to_owned();
			if mappable {
				// Check all methods across the flatten chain (supertraits' methods resolve in
				// their own defining module)
				'chain: for (_, chain_module, chain_t) in chain.iter() {
					let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
					let chain_crate = chain_module.splitn(2, "::").next().unwrap();
					let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
					for item in chain_t.items.iter() {
						match item {
							syn::TraitItem::Method(m) => {
								// Provided methods never decide whether a trait maps: those
								// which map are exposed like any other method and the rest stay
								// hidden, which is settled once every type is decided (see
								// decide_provided_methods).
								if m.default.is_some() {
									continue;
								} else if export_status(&m.attrs) != ExportStatus::Export {
									trait_skip = format!("its required method `{}::{}` is marked no-export", chain_t.ident, m.sig.ident);
									mappable = false; break 'chain;
								}
								match map_trait_method(&m.sig, &assoc_substs, &chain_resolver, crate_types, &uniffi) {
									Some((_, _, _, uses_param, _)) => {
										if uses_param { has_adapter = false; }
										// (The trait's dispatch enum implements the method with
										// its own generics, which must be spelled out for it)
										if uses_param && method_generics_str(&m.sig.generics, &chain_resolver).is_none() {
											trait_skip = format!("its method `{}` is generic in a way its dispatch enum's implementation of it cannot spell out: `{}`", m.sig.ident, src_str(&m.sig));
											mappable = false;
											break 'chain;
										}
									},
									None => {
										trait_skip = format!("its method `{}` cannot be mapped: `{}`", m.sig.ident, src_str(&m.sig));
										mappable = false;
										break 'chain;
									},
								}
							},
							syn::TraitItem::Type(_) => {},
							// Traits with associated consts cannot be mapped
							_ => {
								trait_skip = "it has associated consts".to_owned();
								mappable = false; break 'chain;
							},
						}
					}
				}
			}
			// uniffi's namespace is flat, and the trait's handle and dispatch enum (see handle_ident)
			// are named after it
			let derived_idents = [handle_ident(&format!("{}", t.ident)), dispatch_ident(&format!("{}", t.ident))];
			if mappable {
				if let Some(taken) = derived_idents.iter().find(|derived| claimed_idents.contains(*derived)) {
					trait_skip = format!("another type is already named `{}`, as its {} would be", taken, if *taken == derived_idents[0] { "handle" } else { "dispatch enum" });
					mappable = false;
				}
			}
			if mappable {
				for derived in derived_idents { claimed_idents.insert(derived); }
				let subst_tys = substs.unwrap().iter().map(|(_, subst)| subst.native_ty()).collect();
				uniffi.traits.insert(path, MappedTrait {
					t, subst_tys, assoc_substs, assoc_owners, has_adapter, foreign_implementable, chain,
					has_debug, has_eq, has_hash, has_writeable, hidden_provided: HashMap::new(),
				});
				progressed = true;
			} else {
				// The method may only be unmappable until some other type is decided, so retry
				// as long as later rounds make progress.
				TRAIT_SKIPS.with(|skips| { skips.borrow_mut().insert(path.clone(), trait_skip); });
				next_traits.push((module, path, t, foreign_implementable, chain, has_debug, has_eq, has_hash, has_writeable));
			}
		}
		remaining_traits = next_traits;

		// A lock wrapper (see LockWrapper) becomes a mapped object once the trait bounding its
		// parameter is mapped: from then on parameters bounded by that trait are filled by the
		// wrapper's dispatch enum, and the trait's native implementors are held inside the
		// wrapper. A wrapper whose bounding trait cannot be dispatched over is just another
		// generic struct (as are those whose trait is still unmapped when the first stage ends,
		// see below).
		let undecided_wrappers: Vec<String> = uniffi.lock_wrappers.iter()
			.filter(|(_, lw)| !lw.active && !lw.void).map(|(wrapper_path, _)| wrapper_path.clone()).collect();
		for wrapper_path in undecided_wrappers {
			let lw = uniffi.lock_wrappers.get(&wrapper_path).unwrap().clone();
			let candidate_pos = remaining_generics.iter().position(|(_, path, _)| *path == wrapper_path);
			// (The wrapper's dispatch enum and its object take the names claimed for the bounding
			// trait's dispatch enum and handle, which they are)
			let activate = match uniffi.traits.get(&lw.bound) {
				Some(_) => candidate_pos.is_some() && lw.enum_path == dispatch_path(&lw.bound) &&
					dispatchable_trait(&lw.bound, ast_storage, crate_types, &uniffi),
				// (Still a candidate: decided in a later round)
				None if remaining_traits.iter().any(|(_, path, _, _, _, _, _, _, _)| *path == lw.bound) => continue,
				None => false,
			};
			if !activate {
				uniffi.lock_wrappers.get_mut(&wrapper_path).unwrap().void = true;
				progressed = true;
				continue;
			}
			let (_, _, s) = remaining_generics.remove(candidate_pos.unwrap());
			let instantiation = format!("{}<crate::{}>", wrapper_path, lw.enum_path);
			for imp in lw.implementors.iter() {
				if uniffi.held_in.contains_key(imp) { continue; }
				match uniffi.objects.get(imp) {
					// A value object moves into the wrapper: it is held like a generic object
					// instantiated as itself. (Not objects which are held in some special way
					// already: taken by consuming methods, or built from nothing.)
					Some((None, ident)) => {
						if uniffi.option_held.contains(imp) || uniffi.unit_structs.contains_key(imp) { continue; }
						let ident = *ident;
						uniffi.objects.insert(imp.clone(), (Some(imp.clone()), ident));
					},
					Some((Some(_), _)) => unreachable!("implementors of an undecided lock wrapper's interface are not decided"),
					// (Generic implementors are decided below, and those which are not mapped at
					// all never look themselves up)
					None => {},
				}
				uniffi.held_in.insert(imp.clone(), HeldIn {
					wrapper: wrapper_path.clone(), bound: lw.bound.clone(), inner_ty: instantiation.clone(),
					read_fn: lw.read_fn.clone(), write_fn: lw.write_fn.clone(),
					ctor: format!("{}::{}", wrapper_path, lw.ctor),
					enum_path: format!("crate::{}", lw.enum_path), variant: path_ident(imp).to_owned(),
					clonable: crate_types.is_clonable(&format!("crate::{}", imp)),
				});
			}
			uniffi.objects.insert(wrapper_path.clone(), (Some(instantiation), &s.ident));
			uniffi.lock_wrappers.get_mut(&wrapper_path).unwrap().active = true;
			progressed = true;
		}

		let mut next_generics = Vec::new();
		for (module, path, s) in remaining_generics {
			// (The native implementors of a lock wrapper's interface are held inside the wrapper,
			// if it is mapped, which must be settled first)
			if uniffi.lock_wrappers.values().any(|lw| !lw.active && !lw.void && lw.implementors.contains(&path)) {
				next_generics.push((module, path, s));
				continue;
			}
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			let generics = with_inferred_bounds(&s.generics, uniffi.inferred_param_bounds.get(&path));
			match resolve_generic_params(&generics, &resolver, crate_types, &uniffi, &pending_traits, &pending_structs, true) {
				Some(substs) => {
					let mut instantiation = format!("{}<", path);
					for (idx, (_, subst)) in substs.iter().enumerate() {
						if idx != 0 { instantiation.push_str(", "); }
						instantiation.push_str(&subst.native_ty());
					}
					instantiation.push_str(">");
					// Structs which are pure aggregations of their parameters (eg
					// MessageHandler) are mapped as constructible one-shot objects, consumed
					// when passed to a native function.
					if let syn::Fields::Named(fields) = &s.fields {
						let param_names: HashSet<String> = substs.iter().map(|(name, _)| name.clone()).collect();
						let mut aggregate = !fields.named.is_empty() && substs.iter().all(|(_, subst)| subst.by_value_arg()) &&
							!uniffi.held_in.contains_key(&path);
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

		// Generic enums mirror once their parameters resolve, with parameter-typed fields
		// converted per the substitution (FieldConv::ParamObj)
		let mut next_generic_enums = Vec::new();
		for (module, path, e) in remaining_generic_enums {
			let items = &ast_storage.modules.get(&module).unwrap().items;
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, &module, items);
			match resolve_generic_params(&e.generics, &resolver, crate_types, &uniffi, &pending_traits, &pending_structs, true) {
				Some(substs) => {
					let instantiation = format!("{}<{}>", path,
						substs.iter().map(|(_, subst)| subst.native_ty()).collect::<Vec<_>>().join(", "));
					*uniffi.current_param_substs.borrow_mut() = substs.iter().cloned().collect();
					let mut mappable = true;
					'variants: for var in e.variants.iter() {
						for field in var.fields.iter() {
							if export_status(&field.attrs) != ExportStatus::Export { mappable = false; break 'variants; }
							match map_field_ty(&field.ty, &resolver, crate_types, &uniffi, true) {
								// (Reference-holding generic enums have no owned-holder form)
								Some(conv) if conv.contains_by_ref() => { mappable = false; break 'variants; },
								Some(_) => {},
								None => { mappable = false; break 'variants; },
							}
						}
					}
					uniffi.current_param_substs.borrow_mut().clear();
					if mappable {
						uniffi.mirror_enums.insert(path.clone());
						uniffi.generic_enums.insert(path, (instantiation, substs));
					} else {
						eprintln!("Skipping uniffi mapping of generic enum {} as a field is unmappable", path);
					}
					progressed = true;
				},
				None => next_generic_enums.push((module, path, e)),
			}
		}
		remaining_generic_enums = next_generic_enums;

		if !progressed {
			if stage < 2 {
				// (A lock wrapper whose bounding trait the first stage did not map is not
				// dispatched over: later stages decide everything for good)
				for lw in uniffi.lock_wrappers.values_mut() {
					if !lw.active { lw.void = true; }
				}
				stage += 1;
			} else {
				break;
			}
		}
	}
	// (Held-in entries of implementors which ended up unmapped, or of a wrapper which did, are
	// never looked up)

	decide_provided_methods(ast_storage, crate_types, &mut uniffi);

	// The native types the mapped objects, traits and generic enums are instantiated with, in
	// which the `Arc`s of generic objects handed to other native objects are found (see below)
	let mut haystacks: Vec<String> = Vec::new();
	for (_, (instantiation, _)) in uniffi.objects.iter() {
		if let Some(instantiation) = instantiation { haystacks.push(instantiation.clone()); }
	}
	for (_, mt) in uniffi.traits.iter() {
		haystacks.extend(mt.subst_tys.iter().cloned());
		haystacks.extend(mt.assoc_substs.iter().map(|(_, concrete)| concrete.clone()));
	}

	// Generic structs whose parameters could not be substituted above (typically type-state
	// markers, eg PayerProofBuilder's signing strategy) are mapped per concrete instantiation
	// instead: each `Generic<Concrete>` which appears in the signature of an exported function
	// or of a method of a mapped type (eg `prove_payer`'s return) becomes a value object of
	// its own, named after the struct and its arguments (PayerProofBuilderExplicitSigningPubkey),
	// with the methods of the impl blocks applying to it (see instantiation_impls). The
	// methods of the instantiations found are searched in turn.
	let mut instantiation_candidates: HashMap<String, &syn::ItemStruct> = HashMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			if !matches!(s.vis, syn::Visibility::Public(_)) || export_status(&s.attrs) != ExportStatus::Export { continue; }
			if s.generics.params.is_empty() || s.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Type(_))) { continue; }
			let path = format!("{}::{}", module, s.ident);
			// (Generic structs with exported aliases have their aliases mapped instead)
			if uniffi.objects.contains_key(&path) || crate_types.reverse_alias_map.contains_key(&path) { continue; }
			instantiation_candidates.insert(path, s);
		}
	}
	let mut found_instantiations: Vec<(String, Vec<String>)> = Vec::new();
	loop {
		let found_before = found_instantiations.len();
		let instantiated: HashSet<String> = found_instantiations.iter().map(|(path, _)| path.clone()).collect();
		for (module, astmod) in ast_storage.modules.iter() {
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
			let mut search_sig = |sig: &syn::Signature, outer_generics: Option<&syn::Generics>| {
				let mut in_scope: HashSet<String> = type_param_names(&sig.generics).collect();
				if let Some(outer) = outer_generics { in_scope.extend(type_param_names(outer)); }
				for inp in sig.inputs.iter() {
					if let syn::FnArg::Typed(arg) = inp {
						find_instantiations(&arg.ty, &resolver, ast_storage, &instantiation_candidates, &in_scope, &mut found_instantiations);
					}
				}
				if let syn::ReturnType::Type(_, ty) = &sig.output {
					find_instantiations(ty, &resolver, ast_storage, &instantiation_candidates, &in_scope, &mut found_instantiations);
				}
			};
			for item in astmod.items.iter() {
				match item {
					syn::Item::Fn(f) => {
						if matches!(f.vis, syn::Visibility::Public(_)) && export_status(&f.attrs) == ExportStatus::Export {
							search_sig(&f.sig, None);
						}
					},
					syn::Item::Impl(i) => {
						if i.trait_.is_some() { continue; }
						let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
						let self_resolved = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
						let reachable = uniffi.objects.contains_key(&self_resolved) || uniffi.mirror_enums.contains(&self_resolved) ||
							uniffi.unit_enums.contains_key(&self_resolved) || instantiated.contains(&self_resolved);
						if !reachable { continue; }
						for impl_item in i.items.iter() {
							if let syn::ImplItem::Method(m) = impl_item {
								if matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export {
									search_sig(&m.sig, Some(&i.generics));
								}
							}
						}
					},
					_ => {},
				}
			}
		}
		if found_instantiations.len() == found_before { break; }
	}
	// (Sorted, so that which of two instantiations wins a name they would share is stable)
	found_instantiations.sort();
	for (struct_path, args) in found_instantiations {
		let (module, struct_ident) = split_type_path(&struct_path);
		let arg_idents: Vec<&str> = args.iter().map(|arg| split_type_path(arg).1).collect();
		let name = format!("{}{}", struct_ident, arg_idents.join(""));
		// uniffi's namespace is flat, so the derived name must not be that of any other type
		if !claimed_idents.insert(name.clone()) {
			note_unmapped(module, format!("{}<{}>", struct_ident, arg_idents.join(", ")),
				format!("its object would be named `{}`, which another type is already named", name));
			continue;
		}
		let obj_path = format!("{}::{}", module, name);
		let native_ty = format!("{}<{}>", struct_path, args.join(", "));
		let items = &ast_storage.modules.get(module).unwrap().items;
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, items);
		// The object is Clone if the struct is (which, for a derived Clone, takes its
		// arguments being so). Otherwise it is held in an Option which its consuming methods,
		// if it has any, take its native value out of, as does passing it to a function taking
		// (an instantiation of) the struct by value (see UniffiTypes::option_held).
		if crate_types.is_clonable(&format!("crate::{}", struct_path)) &&
				args.iter().all(|arg| crate_types.is_clonable(&format!("crate::{}", arg))) {
			crate_types.set_clonable(format!("crate::{}", obj_path));
		} else {
			let consumes = instantiation_impls(items, &struct_path, &args, &resolver, crate_types).iter().any(|(i, _)|
				i.items.iter().any(|ii| if let syn::ImplItem::Method(m) = ii {
					matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export &&
						m.sig.inputs.iter().any(|inp| receiver_of(inp) == Some((false, false)))
				} else { false }));
			if consumes || taken_by_value.contains(&struct_path) { uniffi.option_held.insert(obj_path.clone()); }
		}
		set_value_inst_ty(&obj_path, native_ty);
		// (Object idents are borrowed from the AST, which has none for a synthesized name. The
		// handful of idents made up here live as long as the generator runs.)
		let ident: &'static syn::Ident = Box::leak(Box::new(syn::Ident::new(&name, proc_macro2::Span::call_site())));
		uniffi.objects.insert(obj_path.clone(), (None, ident));
		uniffi.instantiations.entry(struct_path).or_insert_with(Vec::new).push((args, obj_path));
	}

	// Lifetime-bound guard structs which Deref to a mapped object (eg ChainMonitor::get_monitor's
	// LockedChannelMonitor): these have that object's methods to offer as view objects (see
	// decide_views), and where one cannot be a view, methods returning it return a clone of the
	// deref'd object. Runs last, once generic objects (like ChannelMonitor) have been decided.
	let mut guard_derefs = HashMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			let trait_p = match &i.trait_ { Some((_, trait_p, _)) => trait_p, None => continue };
			if format!("{}", trait_p.segments.last().unwrap().ident) != "Deref" { continue; }
			let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
			let self_resolved = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
			if uniffi.objects.contains_key(&self_resolved) { continue; }
			let self_ident = format!("{}", self_p.path.segments.last().unwrap().ident);
			let is_guard = astmod.items.iter().any(|it| if let syn::Item::Struct(st) = it {
				format!("{}", st.ident) == self_ident && export_status(&st.attrs) == ExportStatus::Export &&
					st.generics.params.iter().any(|param| if let syn::GenericParam::Lifetime(_) = param { true } else { false })
			} else { false });
			if !is_guard { continue; }
			// Guards with exported methods of their own (eg TrustedCommitmentTransaction) are
			// never mapped as clones of their target
			let has_own_methods = astmod.items.iter().any(|it| if let syn::Item::Impl(oi) = it {
				oi.trait_.is_none() && match &*oi.self_ty {
					syn::Type::Path(sp) => format!("{}", sp.path.segments.last().unwrap().ident) == self_ident,
					_ => false,
				} && oi.items.iter().any(|ii| if let syn::ImplItem::Method(m) = ii {
					if let syn::Visibility::Public(_) = m.vis { export_status(&m.attrs) == ExportStatus::Export } else { false }
				} else { false })
			} else { false });
			if has_own_methods { continue; }
			for impl_item in i.items.iter() {
				if let syn::ImplItem::Type(t) = impl_item {
					if format!("{}", t.ident) != "Target" { continue; }
					if let syn::Type::Path(tp) = &t.ty {
						if let Some(target) = resolver.maybe_resolve_path(&tp.path) {
							if uniffi.objects.contains_key(&target) {
								guard_derefs.insert(self_resolved.clone(), target);
							}
						}
					}
				}
			}
		}
	}
	uniffi.guard_derefs = guard_derefs;

	// Only the snapshot Records which the traits that ended up mapped pass are generated (the
	// registry also saw the methods of traits which did not): map those traits' methods again.
	uniffi.snapshots.borrow_mut().clear();
	for mt in uniffi.traits.values() {
		for (chain_idx, (_, chain_module, chain_t)) in mt.chain.iter().enumerate() {
			let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
			let chain_crate = chain_module.splitn(2, "::").next().unwrap();
			let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
			for item in chain_t.items.iter() {
				if let syn::TraitItem::Method(m) = item {
					if m.default.is_some() && mt.hidden_provided.contains_key(&(chain_idx, format!("{}", m.sig.ident))) { continue; }
					let _ = map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, &uniffi);
				}
			}
		}
	}
	for path in uniffi.snapshots.borrow().iter() {
		claimed_idents.insert(path_ident(path).to_owned());
	}

	uniffi.claimed_type_idents = claimed_idents;
	decide_lifetime_objects(ast_storage, crate_types, &mut uniffi);
	decide_views(ast_storage, crate_types, &mut uniffi);

	// The types used as the error type of some Result-returning function, method, trait method
	// or FromStr impl (see UniffiTypes::error_types): mapped enums among them are declared as
	// uniffi Errors. Deserialization errors are always raised (by read constructors).
	let mut error_types = HashSet::new();
	error_types.insert(SER_DECODE_ERROR.to_owned());
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			match item {
				syn::Item::Fn(f) => {
					if let Some(err) = result_err_path(&f.sig.output, &resolver) { error_types.insert(err); }
				},
				syn::Item::Impl(i) => {
					for ii in i.items.iter() {
						if let syn::ImplItem::Method(m) = ii {
							if let Some(err) = result_err_path(&m.sig.output, &resolver) { error_types.insert(err); }
						}
					}
				},
				syn::Item::Trait(t) => {
					for ti in t.items.iter() {
						if let syn::TraitItem::Method(m) = ti {
							if let Some(err) = result_err_path(&m.sig.output, &resolver) { error_types.insert(err); }
						}
					}
				},
				_ => {},
			}
		}
	}
	for err in uniffi.fromstr_impls.values() {
		if let Some(syn::Type::Path(err)) = err {
			error_types.insert(err.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect::<Vec<_>>().join("::"));
		}
	}
	// (`TryFrom` impls may spell their error as `Self::Error` in `try_from`'s signature)
	for err in try_from_error_paths(&uniffi) { error_types.insert(err); }
	// (Types are recorded by path, which all the instantiations of a generic struct share)
	for (struct_path, instantiations) in uniffi.instantiations.iter() {
		if error_types.contains(struct_path) {
			for (_, obj_path) in instantiations.iter() { error_types.insert(obj_path.clone()); }
		}
	}
	uniffi.error_types = error_types;

	// Generic objects hold their native value in an `Arc` so that it can be handed to other
	// native objects as the substitution of their generic parameters, which rules out methods
	// requiring exclusive access to it: `&mut self` methods, and builder-style methods (those
	// consuming `self` and returning `Self`), which update the object in place. A generic
	// object with such methods whose `Arc` is never handed out - it substitutes no generic
	// parameter of any type, trait, impl block, method or function - has no need of the `Arc`,
	// and holds its native value behind a lock instead, like non-generic objects do (in an
	// `Option`, like theirs, where it is not `Clone` and has consuming methods, see
	// UniffiTypes::option_held).
	for (_, (instantiation, _)) in uniffi.generic_enums.iter() { haystacks.push(instantiation.clone()); }
	let mut arc_shared = arc_shared_objects(ast_storage, crate_types, &uniffi);
	// (The instantiations decided above spell out the substitutions they were decided with)
	for (path, (instantiation, _)) in uniffi.objects.iter() {
		if let Some(instantiation) = instantiation {
			let needle = format!("std::sync::Arc<{}>", instantiation);
			if haystacks.iter().any(|hay| hay.contains(&needle)) { arc_shared.insert(path.clone()); }
		}
	}
	// The methods requiring exclusive access of each generic object which need not be shared,
	// and the structs among those objects (whose public fields are only settable by value)
	let unshared = |path: &String, uniffi: &UniffiTypes| matches!(uniffi.objects.get(path), Some((Some(_), _))) &&
		!uniffi.held_in.contains_key(path) && !uniffi.consumable.contains(path) && !arc_shared.contains(path);
	let mut exclusive_methods = Vec::new();
	let mut settable_structs = Vec::new();
	let mut consumed = HashSet::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			if let syn::Item::Struct(s) = item {
				let path = format!("{}::{}", module, s.ident);
				if unshared(&path, &uniffi) { settable_structs.push((module, s, path)); }
				continue;
			}
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			if i.trait_.is_some() { continue; }
			let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
			let self_resolved = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
			// (Methods implemented outside of the type's own module are not mapped)
			if self_resolved != format!("{}::{}", module, self_p.path.segments.last().unwrap().ident) { continue; }
			if !unshared(&self_resolved, &uniffi) { continue; }
			for impl_item in i.items.iter() {
				let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
				if !matches!(m.vis, syn::Visibility::Public(_)) || export_status(&m.attrs) != ExportStatus::Export { continue; }
				match m.sig.inputs.iter().find_map(|inp| receiver_of(inp)) {
					Some((true, true)) => exclusive_methods.push((module, i, m, self_resolved.clone())),
					Some((false, _)) => {
						consumed.insert(self_resolved.clone());
						if sig_returns_self(&m.sig, &self_resolved, &resolver) {
							exclusive_methods.push((module, i, m, self_resolved.clone()));
						}
					},
					_ => {},
				}
			}
		}
	}
	// How the object at `path` would hold its native value by value: in an Option (if it is not
	// Clone and has consuming methods or is taken by value by some function, like the
	// non-generic objects decided above) and/or copy-on-write (if a borrow-only view borrows
	// from it, see UniffiTypes::cow_objects). None if its views rule that out: they reach the
	// value in place, so not in an Option. (An object which a view shares the value of but
	// which is not Clone has nothing to move on to when it is mutated: it is held the same
	// way, and refuses to be changed for as long as a view borrows from it, see
	// value_mut_expr.)
	let holding = |path: &String, uniffi: &UniffiTypes| -> Option<(bool, bool)> {
		let clonable = crate_types.is_clonable(&format!("crate::{}", path));
		let held = (consumed.contains(path) || taken_by_value.contains(path)) && !clonable;
		let mut views = uniffi.views.values().filter(|info| info.parents.contains(path) || info.arg_owners.contains(path)).peekable();
		if views.peek().is_none() { return Some((held, false)); }
		let cow = views.any(|info| info.kind == ViewKind::Borrow);
		if held { None } else { Some((false, cow)) }
	};
	// Only hold an object by value if that makes something mappable: one of those methods,
	// which a trial mapping of the method as a value object's decides (its other types may not
	// be mapped), or the setter of a public field. As a method may only become mappable once
	// another object is held by value (which it takes by value, say), go on for as long as
	// progress is made.
	loop {
		let mut by_value = Vec::new();
		for (module, i, m, path) in exclusive_methods.iter() {
			if value_inst_ty(path).is_some() || by_value.contains(path) { continue; }
			let (held, _) = match holding(path, &uniffi) { Some(holding) => holding, None => continue };
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
			let instantiation = match uniffi.objects.get(path) {
				Some((Some(instantiation), _)) => instantiation.clone(),
				_ => unreachable!("only generic objects were collected"),
			};
			let generics = with_inferred_bounds(&i.generics, uniffi.inferred_param_bounds.get(path));
			let param_substs: HashMap<String, ParamSubst> =
				match resolve_generic_params(&generics, &resolver, crate_types, &uniffi, &HashSet::new(), &HashSet::new(), true) {
					Some(substs) => substs.into_iter().collect(),
					None => continue,
				};
			let mappable = write_native_method(&mut Vec::new(), m, path, &instantiation, false, None, held, None, &param_substs, &resolver, crate_types, &uniffi, &HashSet::new()).is_some();
			let _ = take_skip_reason();
			if mappable { by_value.push(path.clone()); }
		}
		for (module, s, path) in settable_structs.iter() {
			if value_inst_ty(path).is_some() || by_value.contains(path) || holding(path, &uniffi).is_none() { continue; }
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
			// (Fields typed as one of the struct's parameters map per its substitution, as
			// when they are written, see write_getters)
			*uniffi.current_param_substs.borrow_mut() = struct_param_substs(&s.ident, module, ast_storage, &resolver, crate_types, &uniffi);
			let settable = s.fields.iter().any(|field| matches!(field.vis, syn::Visibility::Public(_)) &&
				export_status(&field.attrs) == ExportStatus::Export &&
				map_field_ty(&field.ty, &resolver, crate_types, &uniffi, true).map(|conv|
					!conv.ret_only() && !matches!(&conv, FieldConv::ParamObj(subst) if subst.is_unit())).unwrap_or(false));
			uniffi.current_param_substs.borrow_mut().clear();
			if settable { by_value.push(path.clone()); }
		}
		if by_value.is_empty() { break; }
		for path in by_value {
			let (held, cow) = holding(&path, &uniffi).expect("only objects which can be held by value were tried");
			let instantiation = match uniffi.objects.get(&path) {
				Some((Some(instantiation), _)) => instantiation.clone(),
				_ => unreachable!("only generic objects were collected"),
			};
			set_value_inst_ty(&path, instantiation);
			if cow { uniffi.cow_objects.insert(path.clone()); }
			if held { uniffi.option_held.insert(path); }
		}
	}

	uniffi
}

/// Clones the given type with every path in it spelled absolutely (as resolved in the module the
/// type was written in), so that it resolves identically in any other module. Returns None if
/// some path does not resolve.
fn absolute_ty(ty: &syn::Type, resolver: &ImportResolver) -> Option<syn::Type> {
	fn walk(ty: &mut syn::Type, resolver: &ImportResolver) -> bool {
		match ty {
			syn::Type::Path(p) if p.qself.is_none() => {
				let resolved = match resolver.maybe_resolve_path(&p.path) { Some(resolved) => resolved, None => return false };
				let mut abs: syn::Path = match syn::parse_str(&resolved) { Ok(abs) => abs, Err(_) => return false };
				let mut arguments = p.path.segments.last().unwrap().arguments.clone();
				if let syn::PathArguments::AngleBracketed(args) = &mut arguments {
					for arg in args.args.iter_mut() {
						if let syn::GenericArgument::Type(t) = arg {
							if !walk(t, resolver) { return false; }
						}
					}
				}
				abs.segments.last_mut().unwrap().arguments = arguments;
				p.path = abs;
				true
			},
			syn::Type::Reference(r) => walk(&mut r.elem, resolver),
			syn::Type::Slice(s) => walk(&mut s.elem, resolver),
			syn::Type::Array(a) => walk(&mut a.elem, resolver),
			syn::Type::Tuple(t) => t.elems.iter_mut().all(|elem| walk(elem, resolver)),
			_ => false,
		}
	}
	let mut ty = ty.clone();
	if walk(&mut ty, resolver) { Some(ty) } else { None }
}

/// Collects the (resolved) paths of the types which passing a value of the given type hands
/// over by value in a way arguments are mapped: the type itself, and what a Vec, an Option or
/// a tuple of it holds (nothing behind a reference). `type_params` are the names of the generic
/// type parameters in scope, which are not types of their own.
fn collect_owned_ty_paths(ty: &syn::Type, resolver: &ImportResolver, type_params: &[String], found: &mut Vec<String>) {
	match ty {
		syn::Type::Path(p) if p.qself.is_none() => {
			if p.path.get_ident().map(|ident| type_params.contains(&format!("{}", ident))).unwrap_or(false) { return; }
			let resolved = match resolver.maybe_resolve_path(&p.path) { Some(resolved) => resolved, None => return };
			if resolved == "Vec" || resolved == "Option" {
				if let Some(inner) = first_type_arg(&p.path) { collect_owned_ty_paths(inner, resolver, type_params, found); }
			} else {
				found.push(resolved);
			}
		},
		syn::Type::Tuple(t) => {
			for elem in t.elems.iter() { collect_owned_ty_paths(elem, resolver, type_params, found); }
		},
		_ => {},
	}
}

/// Returns true if the given type mentions a lifetime anywhere, ie it is or contains a
/// reference or a type with a lifetime argument.
fn ty_mentions_lifetime(ty: &syn::Type) -> bool {
	use quote::ToTokens;
	fn scan(tokens: proc_macro2::TokenStream) -> bool {
		tokens.into_iter().any(|tt| match tt {
			TokenTree::Punct(p) => p.as_char() == '\'' || p.as_char() == '&',
			TokenTree::Group(g) => scan(g.stream()),
			_ => false,
		})
	}
	scan(ty.to_token_stream())
}

/// The names of the lifetimes the given type names explicitly (excluding `'_` and `'static`)
fn ty_named_lifetimes(ty: &syn::Type) -> HashSet<String> {
	use quote::ToTokens;
	fn scan(tokens: proc_macro2::TokenStream, res: &mut HashSet<String>) {
		let mut after_tick = false;
		for tt in tokens {
			match tt {
				TokenTree::Punct(p) => after_tick = p.as_char() == '\'',
				TokenTree::Ident(i) => {
					let name = format!("{}", i);
					if after_tick && name != "_" && name != "static" { res.insert(name); }
					after_tick = false;
				},
				TokenTree::Group(g) => { scan(g.stream(), res); after_tick = false; },
				_ => after_tick = false,
			}
		}
	}
	let mut res = HashSet::new();
	scan(ty.to_token_stream(), &mut res);
	res
}

/// Returns true if the given type mentions `Self` anywhere
fn ty_mentions_self(ty: &syn::Type) -> bool {
	use quote::ToTokens;
	fn scan(tokens: proc_macro2::TokenStream) -> bool {
		tokens.into_iter().any(|tt| match tt {
			TokenTree::Ident(i) => i == "Self",
			TokenTree::Group(g) => scan(g.stream()),
			_ => false,
		})
	}
	scan(ty.to_token_stream())
}

/// Returns true if the generated code fills an argument of the given type from `'static` data,
/// whatever lifetime the argument is declared with: a reference to a secp256k1 context, which
/// is never taken from the caller - the process-global context is passed (see
/// ArgConv::SkipSecp).
fn static_supplied_arg(ty: &syn::Type, resolver: &ImportResolver) -> bool {
	match ty {
		syn::Type::Reference(r) if r.mutability.is_none() => match &*r.elem {
			syn::Type::Path(p) if p.qself.is_none() =>
				resolver.maybe_resolve_path(&p.path).map(|resolved| is_secp_ctx_path(&resolved)).unwrap_or(false),
			_ => false,
		},
		syn::Type::Paren(p) => static_supplied_arg(&p.elem, resolver),
		syn::Type::Group(g) => static_supplied_arg(&g.elem, resolver),
		_ => false,
	}
}

/// The names of the lifetime parameters the given signature declares itself (as opposed to
/// those of the impl block it is in)
fn sig_lifetimes(sig: &syn::Signature) -> HashSet<String> {
	sig.generics.lifetimes().map(|def| format!("{}", def.lifetime.ident)).collect()
}

/// Returns true if the given signature relates lifetimes to each other (`'a: 'b`): what a
/// lifetime may be then depends on another, which the rules on where the lifetimes of a
/// lifetime-bound struct come from (see guard_lifetime_sources and outliving_arg) do not track.
fn sig_bounds_lifetimes(sig: &syn::Signature) -> bool {
	sig.generics.lifetimes().any(|def| !def.bounds.is_empty()) ||
		sig.generics.where_clause.as_ref().map(|wc| wc.predicates.iter()
			.any(|pred| matches!(pred, syn::WherePredicate::Lifetime(_)))).unwrap_or(false)
}

/// For a function called on (or constructing) a value of a lifetime-bound struct whose
/// lifetimes are fixed by the time of the call - a constructor, or a method taking `&mut self`
/// or `self` - finds an argument which would have to live as long as that value borrows for:
/// one whose type names a lifetime the function does not declare itself (so one of the impl
/// block's, ie the struct's), or `Self`. Only arguments the generated code fills from `'static`
/// data (see static_supplied_arg) can do so, as every other argument is a temporary of the
/// generated function. Returns the name and type of the first argument which cannot.
///
/// (Methods taking `&self` need no such check: a struct which only holds shared references is
/// covariant in its lifetimes, so the call may shorten them to the temporaries' for its
/// duration. Through a mutable reference, or for a value which is kept, they cannot be.)
///
/// `self_is_static` is set for a struct held as an object at `'static` (see
/// decide_lifetime_objects), of which any other value the caller has is `'static` as well:
/// arguments typed `Self` are then fine.
fn outliving_arg(sig: &syn::Signature, self_is_static: bool, resolver: &ImportResolver, owner_arg: &dyn Fn(&syn::Type) -> bool) -> Option<(String, String)> {
	let declared = sig_lifetimes(sig);
	for inp in sig.inputs.iter() {
		if receiver_of(inp).is_some() { continue; }
		let arg = if let syn::FnArg::Typed(arg) = inp { arg } else { continue; };
		let outer = ty_named_lifetimes(&arg.ty).iter().any(|lt| !declared.contains(lt));
		if (outer || (!self_is_static && ty_mentions_self(&arg.ty))) && !static_supplied_arg(&arg.ty, resolver) && !owner_arg(&arg.ty) {
			let name = if let syn::Pat::Ident(id) = &*arg.pat { format!("{}", id.ident) } else { "_".to_owned() };
			return Some((name, src_str(&arg.ty)));
		}
	}
	None
}

/// Where a lifetime which a function returns a lifetime-bound struct with comes from (see
/// guard_lifetime_sources)
#[derive(Clone, Copy, PartialEq, Eq)]
enum LifetimeSource {
	/// From nothing which could not be had for `'static`: the lifetime is `'static`, is not
	/// constrained by any argument (so the caller picks it), or is only named by arguments which
	/// the generated code fills from `'static` data (see static_supplied_arg).
	Static,
	/// It is the lifetime of the function's `&self`: the struct borrows from the receiver.
	Receiver,
	/// It is the lifetime of an argument which the struct can borrow from like it can from the
	/// receiver (and of nothing else): a reference to a mapped object whose value a view can
	/// share, see view_owner_arg.
	Argument,
}

/// Works out, from a function's signature alone, where each lifetime comes from which the
/// function returns a lifetime-bound struct with. `ret_use` is the path naming the struct in
/// the return type (None if it is spelled `Self`), and `lifetimes` the number of lifetime
/// parameters the struct has. `owner_arg` says whether an argument of a given type is one the
/// struct may borrow from (see view_owner_arg; never, for a struct which is not a view); the
/// names of the arguments it does (or may) borrow from are added to `borrowed`. Fails with the
/// reason if some lifetime is (or may be) that of anything but `&self`, such an argument or
/// `'static` data: that of another argument, or one fixed by the type the function is
/// implemented on.
fn guard_lifetime_sources(sig: &syn::Signature, ret_use: Option<&syn::Path>, lifetimes: usize, resolver: &ImportResolver, owner_arg: &dyn Fn(&syn::Type) -> bool, borrowed: &mut Vec<String>) -> Result<Vec<LifetimeSource>, String> {
	if sig_bounds_lifetimes(sig) {
		return Err("with a lifetime which the method bounds by another".to_owned());
	}
	let declared = sig_lifetimes(sig);
	// The receiver, if any: whether it is a reference, and the lifetimes its type names
	let mut receiver: Option<(bool, HashSet<String>)> = None;
	let mut args: Vec<(String, &syn::Type)> = Vec::new();
	for inp in sig.inputs.iter() {
		if let Some((by_ref, _)) = receiver_of(inp) {
			let named = match inp {
				syn::FnArg::Receiver(recv) => recv.reference.as_ref().and_then(|(_, lt)| lt.as_ref())
					.map(|lt| format!("{}", lt.ident)).into_iter().collect::<HashSet<String>>(),
				syn::FnArg::Typed(arg) => ty_named_lifetimes(&arg.ty),
			};
			receiver = Some((by_ref, named));
		} else if let syn::FnArg::Typed(arg) = inp {
			let name = if let syn::Pat::Ident(id) = &*arg.pat { format!("{}", id.ident) } else { "_".to_owned() };
			args.push((name, &*arg.ty));
		}
	}
	let arg_reason = |lt: &str, arg: &str| format!("whose lifetime {} is that of argument `{}`, while only the object whose method returns it, mapped objects passed to that method by reference which a view can share the value of, and `'static` data can be borrowed from", lt, arg);
	let ret_use = match ret_use {
		Some(ret_use) => ret_use,
		None => {
			// `Self`: the lifetimes are the impl block's, which a function without a receiver
			// leaves to its caller except where an argument names them
			if receiver.is_some() {
				return Err("with the lifetimes of the value the method is called on".to_owned());
			}
			let mut from_arg = false;
			for (arg, ty) in args.iter() {
				let outer = ty_named_lifetimes(ty).iter().any(|lt| !declared.contains(lt));
				if !(outer || ty_mentions_self(ty)) || static_supplied_arg(ty, resolver) { continue; }
				if !owner_arg(ty) {
					return Err(arg_reason("(one of the struct's own)", arg));
				}
				if !borrowed.contains(arg) { borrowed.push(arg.clone()); }
				from_arg = true;
			}
			return Ok(vec![if from_arg { LifetimeSource::Argument } else { LifetimeSource::Static }; lifetimes]);
		},
	};
	let mut names: Vec<String> = match &ret_use.segments.last().unwrap().arguments {
		syn::PathArguments::AngleBracketed(use_args) => use_args.args.iter().filter_map(|arg|
			if let syn::GenericArgument::Lifetime(lt) = arg { Some(format!("{}", lt.ident)) } else { None }).collect(),
		_ => Vec::new(),
	};
	if names.is_empty() { names = vec!["_".to_owned(); lifetimes]; }
	if names.len() != lifetimes {
		return Err("without spelling out each of its lifetimes".to_owned());
	}
	let mut res = Vec::new();
	for name in names.iter() {
		if name == "static" {
			res.push(LifetimeSource::Static);
		} else if name == "_" {
			// An elided lifetime is that of `&self`, or else of the one argument which has one
			match &receiver {
				Some((true, _)) => res.push(LifetimeSource::Receiver),
				Some((false, _)) => return Err("with an elided lifetime, of a method taking `self` by value".to_owned()),
				None => {
					let mut borrowed = args.iter().filter(|(_, ty)| ty_mentions_lifetime(ty));
					match (borrowed.next(), borrowed.next()) {
						(Some((_, ty)), None) if static_supplied_arg(ty, resolver) => res.push(LifetimeSource::Static),
						(Some((arg, _)), _) => return Err(arg_reason("(elided)", arg)),
						(None, _) => return Err("with an elided lifetime which nothing binds".to_owned()),
					}
				},
			}
		} else {
			// (An argument sharing the lifetime may be what is borrowed from, whatever else is)
			let mut named_by_arg = false;
			let mut from_arg = false;
			for (arg, ty) in args.iter().filter(|(_, ty)| ty_named_lifetimes(ty).contains(name)) {
				named_by_arg = true;
				if static_supplied_arg(ty, resolver) { continue; }
				if !owner_arg(ty) {
					return Err(arg_reason(&format!("`'{}`", name), arg));
				}
				if !borrowed.contains(arg) { borrowed.push(arg.clone()); }
				from_arg = true;
			}
			if receiver.as_ref().map(|(_, named)| named.contains(name)).unwrap_or(false) {
				res.push(LifetimeSource::Receiver);
			} else if from_arg {
				res.push(LifetimeSource::Argument);
			} else {
				// Named by nothing the function is given: the caller's to pick, unless it is a
				// parameter of the type a method is called on
				if !named_by_arg && !declared.contains(name) && receiver.is_some() {
					return Err(format!("whose lifetime `'{}` is a parameter of the type the method is implemented on", name));
				}
				res.push(LifetimeSource::Static);
			}
		}
	}
	Ok(res)
}

/// Returns true if the struct of the given name has a `Clone` impl (a derive's expansion or a
/// manual one) among the given items of its module
fn struct_impls_clone(items: &[syn::Item], ident: &syn::Ident) -> bool {
	items.iter().any(|item| if let syn::Item::Impl(i) = item {
		i.trait_.as_ref().map(|(_, trait_p, _)| trait_p.segments.last().unwrap().ident == "Clone").unwrap_or(false) &&
			match &*i.self_ty {
				syn::Type::Path(self_p) => self_p.qself.is_none() && self_p.path.segments.last().unwrap().ident == *ident,
				_ => false,
			}
	} else { false })
}

/// Classifies an exported struct with lifetime parameters as a guard by its fields alone (see
/// ViewKind): returns whether some field is a lock guard (true) or all its lifetime-carrying
/// fields are plain references (false), or why it is neither.
fn classify_guard_fields(s: &syn::ItemStruct, resolver: &ImportResolver) -> Result<bool, String> {
	// A plain shared reference to something which does not itself borrow, possibly in an
	// `Option`: all a field of such a type does with its lifetime is to hold a reference valid
	// for it, so the struct is covariant in the lifetime (which the generated code has the
	// compiler confirm, see the generated lib.rs' GuardLifetime::shorten).
	fn plain_ref(ty: &syn::Type, resolver: &ImportResolver) -> bool {
		match ty {
			syn::Type::Reference(r) => r.mutability.is_none() && !ty_mentions_lifetime(&r.elem),
			syn::Type::Paren(p) => plain_ref(&p.elem, resolver),
			syn::Type::Group(g) => plain_ref(&g.elem, resolver),
			syn::Type::Path(p) if p.qself.is_none() =>
				resolver.maybe_resolve_path(&p.path).as_deref() == Some("Option") &&
					first_type_arg(&p.path).map(|inner| plain_ref(inner, resolver)).unwrap_or(false),
			_ => false,
		}
	}
	let lifetimes = s.generics.params.iter().filter(|param| matches!(param, syn::GenericParam::Lifetime(_))).count();
	let mut holds_lock = false;
	let mut borrows = false;
	for (idx, field) in s.fields.iter().enumerate() {
		if !ty_mentions_lifetime(&field.ty) { continue; }
		if plain_ref(&field.ty, resolver) {
			borrows = true;
			continue;
		}
		if let syn::Type::Path(p) = &field.ty {
			if p.qself.is_none() && resolver.maybe_resolve_path(&p.path).map(|resolved| well_known_lock_guard(&resolved)).unwrap_or(false) {
				holds_lock = true;
				continue;
			}
		}
		let name = field.ident.as_ref().map(|ident| format!("{}", ident)).unwrap_or_else(|| format!("{}", idx));
		return Err(format!("it borrows from another object through its field `{}: {}`, which is neither a plain reference (or an `Option` of one) nor a lock guard", name, src_str(&field.ty)));
	}
	if !holds_lock && !borrows {
		return Err("it has a lifetime parameter which none of its fields uses in a reference or a lock guard".to_owned());
	}
	if holds_lock && lifetimes != 1 {
		return Err("it holds a lock and has several lifetime parameters".to_owned());
	}
	Ok(holds_lock)
}

/// Collects the (resolved) paths accepted by `is_candidate` which appear anywhere in the given
/// type.
fn collect_ty_paths(ty: &syn::Type, resolver: &ImportResolver, is_candidate: &dyn Fn(&str) -> bool, found: &mut Vec<String>) {
	match ty {
		syn::Type::Path(p) if p.qself.is_none() => {
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
				if is_candidate(&resolved) { found.push(resolved); }
			}
			for seg in p.path.segments.iter() {
				if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
					for arg in args.args.iter() {
						if let syn::GenericArgument::Type(t) = arg {
							collect_ty_paths(t, resolver, is_candidate, found);
						}
					}
				}
			}
		},
		syn::Type::Reference(r) => collect_ty_paths(&r.elem, resolver, is_candidate, found),
		syn::Type::Slice(s) => collect_ty_paths(&s.elem, resolver, is_candidate, found),
		syn::Type::Array(a) => collect_ty_paths(&a.elem, resolver, is_candidate, found),
		syn::Type::Paren(p) => collect_ty_paths(&p.elem, resolver, is_candidate, found),
		syn::Type::Group(g) => collect_ty_paths(&g.elem, resolver, is_candidate, found),
		syn::Type::Tuple(t) => {
			for elem in t.elems.iter() { collect_ty_paths(elem, resolver, is_candidate, found); }
		},
		_ => {},
	}
}

/// Prints a native type with full paths (valid in any module of the generated crate), with
/// the given generic parameters substituted (eg `KVStoreSyncWrapper<KS>` as
/// `lightning::util::persist::KVStoreSyncWrapper<crate::..::KVStoreSyncAdapter>`). Only handles
/// (possibly generic) path types.
fn substituted_native_ty(ty: &syn::Type, resolver: &ImportResolver, param_substs: &HashMap<String, ParamSubst>) -> Option<String> {
	let p = if let syn::Type::Path(p) = ty { p } else { return None; };
	if p.qself.is_some() { return None; }
	if let Some(ident) = p.path.get_ident() {
		if let Some(subst) = param_substs.get(&format!("{}", ident)) { return Some(subst.native_ty()); }
	}
	let resolved = resolver.maybe_resolve_path(&p.path)?;
	match &p.path.segments.last()?.arguments {
		syn::PathArguments::None => Some(resolved),
		syn::PathArguments::AngleBracketed(args) => {
			let mut native_args = Vec::new();
			for arg in args.args.iter() {
				match arg {
					syn::GenericArgument::Type(arg_ty) => native_args.push(substituted_native_ty(arg_ty, resolver, param_substs)?),
					_ => return None,
				}
			}
			Some(format!("{}<{}>", resolved, native_args.join(", ")))
		},
		syn::PathArguments::Parenthesized(_) => None,
	}
}

/// Finds where the given type names the struct at guard_path, returning the path naming it
/// (with its generic arguments) and whether it is named behind a shared reference (`&Struct<..>`).
fn find_guard_use<'t>(ty: &'t syn::Type, resolver: &ImportResolver, guard_path: &str) -> Option<(&'t syn::Path, bool)> {
	match ty {
		syn::Type::Path(p) if p.qself.is_none() => {
			if resolver.maybe_resolve_path(&p.path).as_deref() == Some(guard_path) {
				return Some((&p.path, false));
			}
			for seg in p.path.segments.iter() {
				if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
					for arg in args.args.iter() {
						if let syn::GenericArgument::Type(t) = arg {
							if let Some(found) = find_guard_use(t, resolver, guard_path) { return Some(found); }
						}
					}
				}
			}
			None
		},
		syn::Type::Reference(r) => match find_guard_use(&r.elem, resolver, guard_path) {
			Some((path, false)) if r.mutability.is_none() && matches!(&*r.elem, syn::Type::Path(_)) => Some((path, true)),
			other => other,
		},
		syn::Type::Paren(p) => find_guard_use(&p.elem, resolver, guard_path),
		syn::Type::Group(g) => find_guard_use(&g.elem, resolver, guard_path),
		syn::Type::Tuple(t) => t.elems.iter().find_map(|elem| find_guard_use(elem, resolver, guard_path)),
		_ => None,
	}
}

/// Maps the type parameters of an inherent impl block on a view of a generic struct (see
/// ViewInfo::type_args) to the view's substitutions: the impl's self type must name each of
/// the struct's type parameters as one of the impl's own (ie the impl is not written against
/// a specialization of another instantiation than the view's: a block written for a concrete
/// type argument - `impl<'a, T: Signing> OfferBuilder<'a, DerivedMetadata, T>` - applies if that
/// is the view's argument, and otherwise fails with the block's self type as spelled, its
/// functions not existing on the view's native type). Parameters the view's producers
/// instantiate with a type which is not a substitution of its own (see ViewInfo::type_substs)
/// are left out, so that arguments of such a type are not mapped.
fn view_impl_substs(i: &syn::ItemImpl, view: &ViewInfo, resolver: &ImportResolver) -> Result<HashMap<String, ParamSubst>, Option<String>> {
	let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { return Err(None); };
	let type_args: Vec<&syn::Type> = match &self_p.path.segments.last().ok_or(None)?.arguments {
		syn::PathArguments::AngleBracketed(args) => args.args.iter()
			.filter_map(|arg| if let syn::GenericArgument::Type(ty) = arg { Some(ty) } else { None }).collect(),
		_ => return Err(None),
	};
	if type_args.len() != view.type_substs.len() { return Err(None); }
	let mut res = HashMap::new();
	for (idx, (arg, subst)) in type_args.iter().zip(view.type_substs.iter()).enumerate() {
		let param = if let syn::Type::Path(arg_p) = arg {
			arg_p.path.get_ident().filter(|ident| i.generics.params.iter().any(|param|
				if let syn::GenericParam::Type(tp) = param { tp.ident == **ident } else { false }))
		} else { None };
		match param {
			Some(ident) => { if let Some(subst) = subst { res.insert(format!("{}", ident), subst.clone()); } },
			// A block written against a concrete argument applies to the view if that is what
			// the view's producers instantiate the parameter with
			None => if substituted_native_ty(arg, resolver, &HashMap::new()).as_ref() != Some(&view.type_args[idx]) {
				return Err(Some(src_str(&*i.self_ty)));
			},
		}
	}
	Ok(res)
}

/// Checks whether an inherent impl block is written against a specialization of its (generic)
/// self type - ie some type argument is a concrete type rather than one of the impl's own
/// parameters, eg `impl<ES, NS, CM, KS, T> LiquidityManagerSync<ES, NS, CM, KS,
/// DefaultTimeProvider, T>` - which differs from the instantiation the object is mapped at (in
/// which case the impl's functions do not exist on the object's native type). Returns the
/// impl's self type as spelled in source if so.
fn impl_specialization_mismatch(i: &syn::ItemImpl, instantiation: &str, resolver: &ImportResolver) -> Option<String> {
	let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { return None; };
	let self_args: Vec<&syn::Type> = match &self_p.path.segments.last()?.arguments {
		syn::PathArguments::AngleBracketed(args) => args.args.iter()
			.filter_map(|arg| if let syn::GenericArgument::Type(ty) = arg { Some(ty) } else { None }).collect(),
		_ => return None,
	};
	let inst_ty: syn::Type = syn::parse_str(instantiation).ok()?;
	let inst_args: Vec<syn::Type> = if let syn::Type::Path(p) = &inst_ty {
		match &p.path.segments.last()?.arguments {
			syn::PathArguments::AngleBracketed(args) => args.args.iter()
				.filter_map(|arg| if let syn::GenericArgument::Type(ty) = arg { Some(ty.clone()) } else { None }).collect(),
			_ => return None,
		}
	} else { return None; };
	for (idx, arg) in self_args.iter().enumerate() {
		if let syn::Type::Path(arg_p) = arg {
			if let Some(id) = arg_p.path.get_ident() {
				if i.generics.params.iter().any(|param| if let syn::GenericParam::Type(tp) = param { tp.ident == *id } else { false }) {
					continue;
				}
			}
			// (A concrete argument naming exactly what the object substitutes is fine)
			let resolved = resolver.maybe_resolve_path(&arg_p.path);
			let inst_arg = inst_args.get(idx).map(|ty| src_str(ty).replace(" ", ""));
			if resolved.is_some() && inst_arg.is_some() && resolved == inst_arg { continue; }
		}
		return Some(src_str(&*i.self_ty));
	}
	None
}

/// The inherent impl blocks of mapped objects whose methods are mapped (those in the object's
/// own module whose generics resolve like the object's own), with the object's path, its
/// module's resolver inputs, and the parameter substitutions in scope.
fn mapped_inherent_impls<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Vec<(String, &'a String, &'a syn::ItemImpl, HashMap<String, ParamSubst>)> {
	let mut res = Vec::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			if i.trait_.is_some() { continue; }
			let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
			let resolved = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
			if !uniffi.objects.contains_key(&resolved) { continue; }
			if resolved != format!("{}::{}", module, self_p.path.segments.last().unwrap().ident) { continue; }
			// (Impl blocks for another specialization than the object's are not mapped)
			if let Some((Some(instantiation), _)) = uniffi.objects.get(&resolved) {
				if impl_specialization_mismatch(i, instantiation, &resolver).is_some() { continue; }
			}
			let param_substs = if i.generics.params.iter().all(|param| matches!(param, syn::GenericParam::Lifetime(_))) {
				HashMap::new()
			} else {
				let generics = with_inferred_bounds(&i.generics, uniffi.inferred_param_bounds.get(&resolved));
				match resolve_generic_params(&generics, &resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
					Some(substs) => substs.into_iter().collect(),
					None => continue,
				}
			};
			res.push((resolved, module, i, param_substs));
		}
	}
	res
}

/// Decides which lifetime-bound structs are mapped as ordinary objects, holding the native
/// struct by value with every lifetime parameter set to `'static` (the object's native type, see
/// value_inst_ty, is `Struct<'static>`). Runs once all other objects are decided, before the
/// remaining lifetime-bound structs are considered as views (see decide_views).
///
/// A struct qualifies if no value of it which the generated code could ever come by borrows
/// from anything but `'static` data: every exported function returning it - its own
/// associated functions, the methods of mapped types and free functions - must get each of its
/// lifetimes from nothing but that (see guard_lifetime_sources: the lifetime is unconstrained,
/// or only named by arguments which are filled from `'static` data, like the global secp256k1
/// context). A single method returning it with the lifetime of its `&self` makes the struct a
/// view instead, which keeps what it borrows from alive.
///
/// Nothing here is taken on trust by the generated code: an object's native type is spelled
/// with `'static`, so the compiler checks every value put into one. The analysis only
/// predicts that the code written for the struct - by the general mapping of objects, which
/// maps a type wherever it appears - will compile, so it is conservative about where the
/// struct appears: being a field of another type, or part of a trait method's signature
/// (where values would be built from borrows the generated code has no hold on), leaves it to
/// the views, which are only ever built by the functions written for the purpose.
fn decide_lifetime_objects<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, uniffi: &mut UniffiTypes<'a>) {
	// The structs borrowing through nothing but (options of) plain references, which are
	// covariant in their lifetimes (see classify_guard_fields): a `Struct<'static>` then passes
	// wherever a function takes the struct at another lifetime.
	let mut candidates: std::collections::BTreeMap<String, (&'a syn::ItemStruct, usize)> = std::collections::BTreeMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			let path = format!("{}::{}", module, s.ident);
			if !uniffi.lifetime_structs.contains(&path) || uniffi.snapshots.borrow().contains(&path) { continue; }
			if uniffi.std_impls.get(&path).map(|traits| traits.contains("Display")).unwrap_or(false) { continue; }
			if classify_guard_fields(s, &resolver) != Ok(false) { continue; }
			let lifetimes = s.generics.params.iter().filter(|param| matches!(param, syn::GenericParam::Lifetime(_))).count();
			candidates.insert(path, (s, lifetimes));
		}
	}
	if candidates.is_empty() { return; }

	// Candidates some use of which rules them out, and those something constructs
	let mut disqualified: HashSet<String> = HashSet::new();
	let mut constructed: HashSet<String> = HashSet::new();
	// (Candidates mentioned where a value of one could not be relied on to be `'static`)
	let mut mentioned: Vec<String> = Vec::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		let named_in = |ty: &syn::Type| -> Vec<String> {
			let mut found = Vec::new();
			collect_ty_paths(ty, &resolver, &|path| candidates.contains_key(path), &mut found);
			found.sort();
			found.dedup();
			found
		};
		let exported = |vis: &syn::Visibility, attrs: &[syn::Attribute]| matches!(vis, syn::Visibility::Public(_)) &&
			matches!(export_status(attrs), ExportStatus::Export|ExportStatus::NotImplementable);
		// A function returning a candidate must give it `'static` lifetimes alone. `impl_self` is
		// the type the function is a method or an associated function of, if any.
		let mut check_sig = |sig: &syn::Signature, impl_self: Option<&String>| {
			let ret_ty = if let syn::ReturnType::Type(_, ty) = &sig.output { &**ty } else { return; };
			let own = impl_self.filter(|impl_self| candidates.contains_key(*impl_self));
			let has_receiver = sig.inputs.iter().any(|inp| receiver_of(inp).is_some());
			let named = named_in(ret_ty);
			if let Some(own) = own {
				if ty_mentions_self(ret_ty) && !named.contains(own) {
					// `Self`: a method hands on the lifetimes of the value it is called on,
					// while an associated function gets them from its arguments
					if !has_receiver {
						match guard_lifetime_sources(sig, None, candidates[own].1, &resolver, &|_| false, &mut Vec::new()) {
							Ok(_) => { constructed.insert(own.clone()); },
							Err(_) => { disqualified.insert(own.clone()); },
						}
					}
				}
			}
			for path in named {
				let use_path = find_guard_use(ret_ty, &resolver, &path).map(|(use_path, _)| use_path);
				match guard_lifetime_sources(sig, use_path, candidates[&path].1, &resolver, &|_| false, &mut Vec::new()) {
					Ok(sources) if sources.iter().all(|source| *source == LifetimeSource::Static) => { constructed.insert(path); },
					_ => { disqualified.insert(path); },
				}
			}
		};
		for item in astmod.items.iter() {
			match item {
				syn::Item::Fn(f) if exported(&f.vis, &f.attrs) => check_sig(&f.sig, None),
				syn::Item::Impl(i) if i.trait_.is_none() => {
					let self_resolved = match &*i.self_ty {
						syn::Type::Path(p) => match resolver.maybe_resolve_path(&p.path) { Some(r) => r, None => continue },
						_ => continue,
					};
					// (Only the methods of mapped types, and the candidates' own, are ever written)
					if !candidates.contains_key(&self_resolved) && !uniffi.objects.contains_key(&self_resolved) &&
							!uniffi.mirror_enums.contains(&self_resolved) && !uniffi.unit_enums.contains_key(&self_resolved) {
						continue;
					}
					for impl_item in i.items.iter() {
						if let syn::ImplItem::Method(m) = impl_item {
							if exported(&m.vis, &m.attrs) { check_sig(&m.sig, Some(&self_resolved)); }
						}
					}
				},
				syn::Item::Trait(t) if exported(&t.vis, &t.attrs) => {
					for trait_item in t.items.iter() {
						let m = if let syn::TraitItem::Method(m) = trait_item { m } else { continue; };
						for inp in m.sig.inputs.iter() {
							if let syn::FnArg::Typed(arg) = inp { mentioned.extend(named_in(&arg.ty)); }
						}
						if let syn::ReturnType::Type(_, ty) = &m.sig.output { mentioned.extend(named_in(ty)); }
					}
				},
				syn::Item::Struct(s) if exported(&s.vis, &s.attrs) => {
					for field in s.fields.iter() { mentioned.extend(named_in(&field.ty)); }
				},
				syn::Item::Enum(e) if exported(&e.vis, &e.attrs) => {
					for variant in e.variants.iter() {
						for field in variant.fields.iter() { mentioned.extend(named_in(&field.ty)); }
					}
				},
				_ => {},
			}
		}
	}
	disqualified.extend(mentioned);

	for (path, (s, lifetimes)) in candidates.iter() {
		if disqualified.contains(path) || !constructed.contains(path) { continue; }
		// (uniffi's namespace is flat; a struct whose name is taken is reported as such when
		// it is considered as a view)
		if uniffi.claimed_type_idents.contains(&format!("{}", s.ident)) { continue; }
		uniffi.claimed_type_idents.insert(format!("{}", s.ident));
		let (module, _) = split_type_path(path);
		let items = &ast_storage.modules.get(module).unwrap().items;
		// Like any other object held by value, the object is Clone if the struct is, and is
		// otherwise held in an Option which its consuming methods, if it has any, take it out of
		// (see UniffiTypes::option_held)
		if struct_impls_clone(items, &s.ident) {
			crate_types.set_clonable(format!("crate::{}", path));
		} else {
			let consumes = items.iter().any(|item| if let syn::Item::Impl(i) = item {
				i.trait_.is_none() && match &*i.self_ty {
					syn::Type::Path(self_p) => self_p.path.segments.last().map(|seg| seg.ident == s.ident).unwrap_or(false),
					_ => false,
				} && i.items.iter().any(|ii| if let syn::ImplItem::Method(m) = ii {
					matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export &&
						m.sig.inputs.iter().any(|inp| receiver_of(inp) == Some((false, false)))
				} else { false })
			} else { false });
			if consumes { uniffi.option_held.insert(path.clone()); }
		}
		// (A struct standing for one instantiation of a generic struct is that instantiation)
		let native_ty = match ast_storage.monomorphs.get(path) {
			Some((struct_path, args)) => format!("{}<{}, {}>", struct_path, vec!["'static"; *lifetimes].join(", "), args.join(", ")),
			None => format!("{}<{}>", path, vec!["'static"; *lifetimes].join(", ")),
		};
		set_value_inst_ty(path, native_ty.clone());
		// (Its native type as spelled - `Self` in its own methods, say - is this object)
		if let Some((struct_path, args)) = ast_storage.monomorphs.get(path) {
			uniffi.instantiations.entry(struct_path.clone()).or_insert_with(Vec::new).push((args.clone(), path.clone()));
		}
		uniffi.objects.insert(path.clone(), (Some(native_ty), &s.ident));
	}
}

/// Why a view cannot borrow from the mapped object at the given path, if it cannot: the object
/// must hold its native value where a view can reach it in place, and, for a view which holds
/// its guard (rather than re-acquiring a lock on every call, as `holds_lock` says), in an `Arc`
/// the view can share - which a value object only does copy-on-write, so it must be `Clone`
/// (or be copyable field by field, see copyable_by_fields).
fn unshareable_view_parent(parent: &str, holds_lock: bool, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<String> {
	let parent_ident = path_ident(parent);
	if uniffi.held_in.contains_key(parent) || uniffi.consumable.contains(parent) || uniffi.option_held.contains(parent) {
		return Some(format!("the `{}` it borrows from is held in a way a view cannot share (behind a lock of its own, or until consumed)", parent_ident));
	}
	if holds_lock { return None; }
	let shared = matches!(uniffi.objects.get(parent), Some((Some(_), _)));
	if !shared && !crate_types.is_clonable(&format!("crate::{}", parent)) && !copyable_by_fields(parent, crate_types, uniffi) {
		return Some(format!("the `{}` it borrows from is not `Clone` (nor a struct of public, `Clone` fields), so it could not be modified while a view borrows from it", parent_ident));
	}
	// (Field-less structs are constructed from nothing wherever one is needed, see
	// UniffiTypes::unit_structs, rather than held copy-on-write)
	if !shared && uniffi.unit_structs.contains_key(parent) {
		return Some(format!("the `{}` it borrows from has no fields to borrow", parent_ident));
	}
	None
}

/// Decides which lifetime-bound guard structs are exported as view objects (see
/// UniffiTypes::views), and with them which value objects are held copy-on-write (see
/// UniffiTypes::cow_objects). Runs once all objects are decided.
///
/// A guard struct becomes a view if its fields classify it (see classify_guard_fields), it has
/// methods for a view to offer, and something mappable produces it: a method of a mapped object
/// whose native value a view can share (see analyze_view_producer; of a single such object for
/// a view which names its parent's type), or, for a view which holds its guard, one of the
/// struct's own associated functions (see write_view_ctor). Everything else is recorded with
/// the reason, for the unmapped API report.
fn decide_views<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, uniffi: &mut UniffiTypes<'a>) {
	let skip_view = |path: &str, reason: String| {
		VIEW_SKIPS.with(|skips| { skips.borrow_mut().insert(path.to_owned(), reason); });
	};
	// The structs which are guards by their shape, and whether they hold a lock. Besides the
	// structs generic over a lifetime alone, these are structs which have type parameters as
	// well (eg LSPS2ServiceHandlerSync<'a, CM, K, T>), and generic structs without a lifetime
	// which are not mapped in their own right (eg LSPS2ClientHandler<ES, K>, whose `K: KVStore`
	// does not resolve): a method handing out a reference to one of the latter hands out a
	// guard all the same, the reference itself (see ViewInfo::by_ref). Either is exported at
	// the one instantiation its producers return (see ViewInfo::type_args).
	let mut candidates: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
	let mut generic_candidates: HashMap<String, usize> = HashMap::new();
	let mut by_ref_candidates: HashSet<String> = HashSet::new();
	let mut methodless: HashSet<String> = HashSet::new();
	// Each candidate's number of lifetime parameters, whether it is Clone, and whether some
	// exported method takes it by value (see ViewInfo)
	let mut guard_shapes: HashMap<String, (usize, bool, bool, bool)> = HashMap::new();
	// Each candidate's own exported associated functions returning it (`Self`, or a `Result`
	// of it), with their module
	let mut own_ctors: HashMap<String, Vec<(&'a String, &'a syn::ImplItemMethod)>> = HashMap::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let s = if let syn::Item::Struct(s) = item { s } else { continue; };
			let path = format!("{}::{}", module, s.ident);
			if s.generics.params.iter().any(|param| matches!(param, syn::GenericParam::Const(_))) { continue; }
			let type_params = s.generics.params.iter().filter(|param| matches!(param, syn::GenericParam::Type(_))).count();
			let by_ref = !s.generics.params.iter().any(|param| matches!(param, syn::GenericParam::Lifetime(_)));
			if type_params == 0 {
				if !uniffi.lifetime_structs.contains(&path) { continue; }
				// (Structs which never borrow from anything but `'static` data are objects in
				// their own right, see decide_lifetime_objects)
				if uniffi.objects.contains_key(&path) { continue; }
				if uniffi.snapshots.borrow().contains(&path) {
					skip_view(&path, "it is passed to trait implementations as a Record of what its accessors return, the name of which a view object would share".to_owned());
					continue;
				}
				// (Lifetime-bound structs with a Display impl are returned as their string form
				// instead, see FieldConv::DisplayStr)
				if uniffi.std_impls.get(&path).map(|traits| traits.contains("Display")).unwrap_or(false) { continue; }
			} else {
				if !matches!(s.vis, syn::Visibility::Public(_)) || export_status(&s.attrs) != ExportStatus::Export { continue; }
				// (Generic structs mapped as objects, per instantiation or through their
				// aliases are returned as those)
				if by_ref && (uniffi.objects.contains_key(&path) || uniffi.instantiations.contains_key(&path) ||
						crate_types.reverse_alias_map.contains_key(&path)) {
					continue;
				}
			}
			let holds_lock = if by_ref { false } else {
				match classify_guard_fields(s, &resolver) {
					Ok(holds_lock) => holds_lock,
					Err(reason) => { skip_view(&path, reason); continue; },
				}
			};
			if type_params != 0 { generic_candidates.insert(path.clone(), type_params); }
			if by_ref { by_ref_candidates.insert(path.clone()); }
			// The struct's exported methods, by how they take it. A view which holds its guard
			// (see ViewKind::Borrow) lends it out to all of them; one which stands for a
			// reference, or which re-acquires its guard on every call, only has the `&self`
			// methods to offer.
			let has_method = |wanted: &dyn Fn((bool, bool)) -> bool| astmod.items.iter().any(|it| if let syn::Item::Impl(i) = it {
				i.trait_.is_none() && match &*i.self_ty {
					syn::Type::Path(self_p) => self_p.path.segments.last().map(|seg| seg.ident == s.ident).unwrap_or(false),
					_ => false,
				} && i.items.iter().any(|ii| if let syn::ImplItem::Method(m) = ii {
					matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export &&
						m.sig.inputs.iter().any(|inp| receiver_of(inp).map(|recv| wanted(recv)).unwrap_or(false))
				} else { false })
			} else { false });
			// ... unless it derefs to a mapped object (see UniffiTypes::guard_derefs), whose `&self`
			// methods the guard then lends out
			let shared_only = by_ref || holds_lock;
			if !has_method(&|(by_ref, mutable)| by_ref && !mutable) && (shared_only || !has_method(&|_| true)) &&
					!uniffi.guard_derefs.contains_key(&path) {
				// (A generic struct is only a guard at all if some method hands out a
				// reference to it, which is found out below)
				if by_ref {
					methodless.insert(path.clone());
				} else if shared_only {
					skip_view(&path, "it holds a lock, and has no `&self` methods for a view of it (which takes the lock for each call) to offer".to_owned());
					continue;
				} else {
					skip_view(&path, "it borrows from another object, and has no methods for a view of it to offer".to_owned());
					continue;
				}
			}
			let lifetimes = s.generics.params.iter().filter(|param| matches!(param, syn::GenericParam::Lifetime(_))).count();
			guard_shapes.insert(path.clone(), (lifetimes, struct_impls_clone(&astmod.items, &s.ident),
				has_method(&|(by_ref, _)| !by_ref), has_method(&|(by_ref, mutable)| !by_ref || mutable)));
			for it in astmod.items.iter() {
				let i = if let syn::Item::Impl(i) = it { i } else { continue; };
				let own = i.trait_.is_none() && match &*i.self_ty {
					syn::Type::Path(self_p) => self_p.path.segments.last().map(|seg| seg.ident == s.ident).unwrap_or(false),
					_ => false,
				};
				if !own { continue; }
				for ii in i.items.iter() {
					let m = if let syn::ImplItem::Method(m) = ii { m } else { continue; };
					if !matches!(m.vis, syn::Visibility::Public(_)) || export_status(&m.attrs) != ExportStatus::Export { continue; }
					if m.sig.inputs.iter().any(|inp| receiver_of(inp).is_some()) || !sig_returns_self(&m.sig, &path, &resolver) { continue; }
					own_ctors.entry(path.clone()).or_insert_with(Vec::new).push((module, m));
				}
			}
			candidates.insert(path, holds_lock);
		}
	}

	// The methods of mapped objects returning each candidate (in any position of their return
	// type), as (object path, module, method, parameter substitutions in scope)
	let impls = mapped_inherent_impls(ast_storage, crate_types, uniffi);
	let mut producers: HashMap<String, Vec<(&String, &'a String, &'a syn::ImplItemMethod, &HashMap<String, ParamSubst>)>> = HashMap::new();
	for (parent, module, i, param_substs) in impls.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
		for impl_item in i.items.iter() {
			let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
			if let syn::Visibility::Public(_) = m.vis {} else { continue; }
			if export_status(&m.attrs) != ExportStatus::Export { continue; }
			let ret_ty = if let syn::ReturnType::Type(_, ty) = &m.sig.output { &**ty } else { continue; };
			let mut found = Vec::new();
			collect_ty_paths(ret_ty, &resolver, &|path| candidates.contains_key(path), &mut found);
			found.dedup();
			for guard_path in found {
				// (Only a method handing out a reference to a struct without a lifetime of its
				// own makes that struct a guard)
				if by_ref_candidates.contains(&guard_path) &&
						!matches!(find_guard_use(ret_ty, &resolver, &guard_path), Some((_, true))) {
					continue;
				}
				producers.entry(guard_path).or_insert_with(Vec::new).push((parent, *module, m, param_substs));
			}
		}
	}

	for (guard_path, holds_lock) in candidates.iter() {
		let guard_ident = path_ident(guard_path);
		let by_ref = by_ref_candidates.contains(guard_path);
		let no_producers = Vec::new();
		let guard_producers = producers.get(guard_path).unwrap_or(&no_producers);
		// A view which holds its guard may also be built by the struct's own associated
		// functions (see write_view_ctor), in which case it need not borrow from any object
		let constructible = !by_ref && !*holds_lock && !generic_candidates.contains_key(guard_path) && own_ctors.contains_key(guard_path);
		if guard_producers.is_empty() && !constructible {
			if !by_ref {
				skip_view(guard_path, "it borrows from another object, and no method of a mapped object returns it".to_owned());
			}
			continue;
		}
		if methodless.contains(guard_path) {
			skip_view(guard_path, format!("`{}` hands out references to it, and it has no `&self` methods for a view of it to offer", path_ident(guard_producers[0].0)));
			continue;
		}
		// The objects whose methods return the guard, each of which the views its methods return
		// borrow from. A view which holds its guard holds whichever object that guard borrows
		// from, so its producers may be of several types (eg the invoice builders, returned by
		// plain and by verified invoice requests alike); the other kinds name their one parent's
		// type.
		let mut parents: Vec<&String> = guard_producers.iter().map(|(parent, _, _, _)| *parent).collect();
		parents.sort();
		parents.dedup();
		if parents.len() > 1 && (by_ref || *holds_lock || generic_candidates.contains_key(guard_path)) {
			let parent_idents: Vec<&str> = parents.iter().map(|parent| path_ident(parent)).collect();
			skip_view(guard_path, format!("methods of several objects return it (`{}`), while a view which {} borrows from a single type of object", parent_idents.join("`, `"),
				if by_ref { "stands for a reference" } else if *holds_lock { "holds a lock" } else { "has type parameters" }));
			continue;
		}
		let kind = if *holds_lock {
			let parent = parents[0];
			let parent_ident = path_ident(parent);
			if let Some(reason) = unshareable_view_parent(parent, true, crate_types, uniffi) {
				skip_view(guard_path, reason);
				continue;
			}
			// A lock-holding guard is re-acquired within each call by running the method which
			// produced it again, so there must be exactly one such method (what it may take and
			// return is checked with the rest of it, see lock_producer)
			if guard_producers.len() != 1 {
				let names: Vec<String> = guard_producers.iter().map(|(_, _, m, _)| format!("{}::{}", parent_ident, m.sig.ident)).collect();
				skip_view(guard_path, format!("it holds a lock, which is only re-acquired per call when a single method returns the guard (`{}` return it)", names.join("`, `")));
				continue;
			}
			ViewKind::Lock(format!("{}", guard_producers[0].2.sig.ident))
		} else {
			// (The methods of an object whose value a view cannot share are not mapped as its
			// producers, see analyze_view_producer)
			let mut refused = Vec::new();
			parents.retain(|parent| match unshareable_view_parent(parent, false, crate_types, uniffi) {
				Some(reason) => { refused.push(reason); false },
				None => true,
			});
			if parents.is_empty() && !constructible {
				skip_view(guard_path, refused.join("; "));
				continue;
			}
			ViewKind::Borrow
		};
		let parent_ident = parents.first().map(|parent| path_ident(parent)).unwrap_or("");
		// A view which holds its guard may also borrow from what a producing method is passed by
		// a reference carrying one of the guard's lifetimes, if that is a mapped object whose
		// value a view can share (see view_owner_arg): the view keeps it alive like its parent.
		let mut arg_owners: Vec<String> = Vec::new();
		if kind == ViewKind::Borrow && !by_ref {
			// (So may one built by an associated function of its own, whose `Self` has the
			// lifetimes of the impl block: those the function does not declare itself)
			let fns = guard_producers.iter().map(|(_, module, m, _)| (*module, *m, false))
				.chain(own_ctors.get(guard_path).map(|ctors| &ctors[..]).unwrap_or(&[]).iter().map(|(module, m)| (*module, *m, true)));
			for (module, m, ctor) in fns {
				let orig_crate = module.splitn(2, "::").next().unwrap();
				let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(module).unwrap().items);
				let ret_ty = if let syn::ReturnType::Type(_, ty) = &m.sig.output { &**ty } else { continue; };
				let mut guard_lifetimes: HashSet<String> = match find_guard_use(ret_ty, &resolver, guard_path) {
					Some((use_path, _)) => match &use_path.segments.last().unwrap().arguments {
						syn::PathArguments::AngleBracketed(use_args) => use_args.args.iter().filter_map(|arg|
							if let syn::GenericArgument::Lifetime(lt) = arg { Some(format!("{}", lt.ident)) } else { None }).collect(),
						_ => HashSet::new(),
					},
					None if ctor => HashSet::new(),
					None => continue,
				};
				if ctor {
					let declared = sig_lifetimes(&m.sig);
					for inp in m.sig.inputs.iter() {
						if let syn::FnArg::Typed(arg) = inp {
							guard_lifetimes.extend(ty_named_lifetimes(&arg.ty).into_iter().filter(|lt| !declared.contains(lt)));
						}
					}
				}
				for inp in m.sig.inputs.iter() {
					let arg = match inp { syn::FnArg::Typed(arg) if receiver_of(inp).is_none() => arg, _ => continue };
					let (lifetime, elem) = match &*arg.ty {
						syn::Type::Reference(r) if r.mutability.is_none() => match (&r.lifetime, &*r.elem) {
							(Some(lifetime), syn::Type::Path(elem)) if elem.qself.is_none() => (format!("{}", lifetime.ident), elem),
							_ => continue,
						},
						_ => continue,
					};
					if !guard_lifetimes.contains(&lifetime) { continue; }
					let owner = match resolver.maybe_resolve_path(&elem.path) { Some(owner) => owner, None => continue };
					if !uniffi.objects.contains_key(&owner) || unshareable_view_parent(&owner, false, crate_types, uniffi).is_some() { continue; }
					if !arg_owners.contains(&owner) { arg_owners.push(owner); }
				}
			}
			arg_owners.sort();
		}
		// A generic guard is exported at the instantiation its producers return, which the
		// native type of the guard the view holds is spelled with
		let mut type_args: Option<(Vec<String>, Vec<Option<ParamSubst>>)> = None;
		let mut instantiation_skip = None;
		if let Some(type_params) = generic_candidates.get(guard_path) {
			for (_, module, m, param_substs) in guard_producers.iter() {
				let orig_crate = module.splitn(2, "::").next().unwrap();
				let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
				let ret_ty = if let syn::ReturnType::Type(_, ty) = &m.sig.output { &**ty } else { continue; };
				let use_path = match find_guard_use(ret_ty, &resolver, guard_path) {
					Some((use_path, _)) => use_path,
					None => continue,
				};
				let use_args: Vec<&syn::Type> = match &use_path.segments.last().unwrap().arguments {
					syn::PathArguments::AngleBracketed(args) => args.args.iter()
						.filter_map(|arg| if let syn::GenericArgument::Type(ty) = arg { Some(ty) } else { None }).collect(),
					_ => Vec::new(),
				};
				let mut native_args = Vec::new();
				let mut substs = Vec::new();
				for arg in use_args.iter() {
					let param_subst = if let syn::Type::Path(arg_p) = arg {
						arg_p.path.get_ident().and_then(|ident| param_substs.get(&format!("{}", ident)))
					} else { None };
					match param_subst {
						Some(subst) => {
							native_args.push(subst.native_ty());
							substs.push(Some(subst.clone()));
						},
						None => match substituted_native_ty(arg, &resolver, param_substs) {
							Some(native) => {
								native_args.push(native);
								substs.push(None);
							},
							None => {
								instantiation_skip = Some(format!("`{}::{}` returns it with the type argument `{}`, which cannot be spelled with the types `{}` is mapped with", parent_ident, m.sig.ident, src_str(*arg), parent_ident));
								break;
							},
						},
					}
				}
				if instantiation_skip.is_some() { break; }
				if native_args.len() != *type_params {
					instantiation_skip = Some(format!("`{}::{}` does not spell out its type arguments", parent_ident, m.sig.ident));
					break;
				}
				match &type_args {
					Some((existing, _)) if *existing != native_args => {
						instantiation_skip = Some(format!("the methods of `{}` returning it return different instantiations of it (`<{}>` and `<{}>`), while a view is of a single native type", parent_ident, existing.join(", "), native_args.join(", ")));
						break;
					},
					Some(_) => {},
					None => type_args = Some((native_args, substs)),
				}
			}
		}
		if let Some(reason) = instantiation_skip {
			skip_view(guard_path, reason);
			continue;
		}
		// (A generic struct without a lifetime claimed its name when it was considered as an
		// object, unless another type had it already)
		let name_taken = if by_ref {
			uniffi.objects.keys().chain(uniffi.mirror_enums.iter()).chain(uniffi.unit_enums.keys())
				.chain(uniffi.traits.keys()).chain(uniffi.views.keys())
				.any(|other| other != guard_path && path_ident(other) == guard_ident)
		} else {
			!uniffi.claimed_type_idents.insert(guard_ident.to_owned())
		};
		if name_taken {
			skip_view(guard_path, "another type of the same name is already mapped".to_owned());
			continue;
		}
		let (type_args, type_substs) = type_args.unwrap_or_default();
		let (lifetimes, clonable, consumed, mutable) = guard_shapes.get(guard_path).copied().unwrap_or((0, false, false, false));
		uniffi.views.insert(guard_path.clone(), ViewInfo {
			kind, parent: parents.first().map(|parent| (*parent).clone()).unwrap_or_default(),
			parents: parents.iter().map(|parent| (*parent).clone()).collect(), arg_owners,
			lifetimes, clonable, consumed, mutable, by_ref, type_args, type_substs, lock: LockProducer::default(),
			native: ast_storage.monomorphs.get(guard_path).cloned(),
		});
	}

	// A view which nothing mapped produces would be dead weight, as would holding an object
	// copy-on-write for a view none of its methods ends up returning: drop the parents without
	// a mappable producer, and the views left with neither a parent nor a mappable constructor,
	// until nothing changes (methods may take other views as arguments, so one removal can lead
	// to another).
	loop {
		uniffi.cow_objects = uniffi.views.values().filter(|info| info.kind == ViewKind::Borrow)
			.flat_map(|info| info.parents.iter().chain(info.arg_owners.iter()))
			.filter(|parent| matches!(uniffi.objects.get(*parent), Some((None, _))))
			.cloned().collect();
		let mut dead = Vec::new();
		let mut pruned = Vec::new();
		for guard_path in candidates.keys() {
			let info = match uniffi.views.get(guard_path) { Some(info) => info, None => continue };
			let mut reasons = Vec::new();
			let mut live_parents: Vec<String> = Vec::new();
			let mut live_arg_owners: Vec<String> = Vec::new();
			for (parent, module, m, param_substs) in producers.get(guard_path).map(|producers| &producers[..]).unwrap_or(&[]).iter() {
				let orig_crate = module.splitn(2, "::").next().unwrap();
				let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
				let self_native_ty = match uniffi.objects.get(*parent) {
					Some((Some(instantiation), _)) => instantiation.clone(),
					_ => (*parent).clone(),
				};
				if let Some(producer) = analyze_view_producer(m, parent, &self_native_ty, param_substs, &resolver, crate_types, uniffi) {
					if !live_parents.contains(*parent) { live_parents.push((*parent).clone()); }
					for (_, owner, _, _) in producer.owners.iter() {
						if !live_arg_owners.contains(owner) { live_arg_owners.push(owner.clone()); }
					}
				} else {
					reasons.push(format!("`{}::{}` {}", path_ident(parent), m.sig.ident, take_skip_reason()));
				}
			}
			let mut constructed = false;
			// (The associated functions of a generic struct may be those of another instantiation
			// than its view's, so such a view is never kept for its constructors alone - though
			// what each one which maps borrows from is held for it, which may thus include an
			// object only another instantiation's function is passed)
			for (module, m) in own_ctors.get(guard_path).map(|ctors| &ctors[..]).unwrap_or(&[]).iter() {
				let orig_crate = module.splitn(2, "::").next().unwrap();
				let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
				if write_view_ctor(&mut Vec::new(), m, guard_path, &resolver, crate_types, uniffi, &HashSet::new(), &mut live_arg_owners).is_some() {
					if info.type_args.is_empty() { constructed = true; }
				} else {
					reasons.push(format!("`{}::{}` {}", path_ident(guard_path), m.sig.ident, take_skip_reason()));
				}
			}
			if live_parents.is_empty() && !constructed {
				dead.push((guard_path.clone(), reasons));
			} else if live_parents.len() != info.parents.len() || live_arg_owners.len() != info.arg_owners.len() {
				live_parents.sort();
				live_arg_owners.sort();
				pruned.push((guard_path.clone(), live_parents, live_arg_owners));
			}
		}
		if dead.is_empty() && pruned.is_empty() { break; }
		for (guard_path, reasons) in dead {
			uniffi.views.remove(&guard_path);
			skip_view(&guard_path, format!("none of the methods returning it can be mapped: {}", reasons.join("; ")));
		}
		for (guard_path, live_parents, live_arg_owners) in pruned {
			let info = uniffi.views.get_mut(&guard_path).expect("only views are pruned");
			info.parent = live_parents.first().cloned().unwrap_or_default();
			info.parents = live_parents;
			info.arg_owners = live_arg_owners;
		}
	}

	// How each lock-holding view re-acquires its guard (see LockProducer), from its one producer
	let mut lock_producers = Vec::new();
	for (guard_path, info) in uniffi.views.iter() {
		if !matches!(info.kind, ViewKind::Lock(_)) { continue; }
		let (parent, module, m, param_substs) = &producers.get(guard_path).expect("views have producers")[0];
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &ast_storage.modules.get(*module).unwrap().items);
		let self_native_ty = match uniffi.objects.get(*parent) {
			Some((Some(instantiation), _)) => instantiation.clone(),
			_ => (*parent).clone(),
		};
		let producer = analyze_view_producer(m, parent, &self_native_ty, param_substs, &resolver, crate_types, uniffi)
			.expect("views without a mappable producer were dropped");
		let lock = lock_producer(&producer.args, &producer.shape, crate_types).expect("lock-holding views' producers were checked");
		lock_producers.push((guard_path.clone(), lock));
	}
	for (guard_path, lock) in lock_producers {
		uniffi.views.get_mut(&guard_path).expect("just iterated").lock = lock;
	}
}

/// Decides how a lock-holding view re-acquires its guard (see LockProducer) given the mapped
/// arguments and return shape of the method producing it, or why it cannot: the view must be
/// able to keep each argument and to pass it again on every call, and must find the guard in
/// what the method returns.
fn lock_producer(args: &[(String, ArgConv)], shape: &ViewShape, crate_types: &CrateTypes) -> Result<LockProducer, String> {
	let mut lock = LockProducer::default();
	for (arg_name, conv) in args.iter() {
		let idx = lock.args.len();
		match conv {
			ArgConv::SkipSecp(_) => lock.call_args.push(conv.conv_expr(arg_name)),
			ArgConv::Owned(field_conv) if field_conv.native_is_clone(crate_types) => {
				lock.args.push((field_conv.native_ty(), false));
				lock.call_args.push(format!("Clone::clone(&{{obj}}.lock_args.{})", idx));
			},
			ArgConv::Ref(field_conv) if field_conv.native_is_clone(crate_types) => {
				lock.args.push((field_conv.native_ty(), true));
				lock.call_args.push(format!("&{{obj}}.lock_args.{}", idx));
			},
			_ => return Err(format!("argument `{}` is not a (`Clone`) value which the view could keep and pass again each time it re-acquires the lock", arg_name)),
		}
	}
	let mut shape = shape;
	loop {
		match shape {
			ViewShape::Leaf(_) => break,
			ViewShape::Opt(inner) => { lock.unwraps.push(false); shape = &**inner; },
			ViewShape::Res(inner, _) => { lock.unwraps.push(true); shape = &**inner; },
			ViewShape::Tuple(_, _, _, _) => return Err("it is returned in a tuple, out of which the view could not re-acquire it".to_owned()),
		}
	}
	Ok(lock)
}

/// Where the view sits in the return type of a method producing it (see analyze_view_producer):
/// producers return their guard bare, or inside an `Option`, a (top-level) `Result`, or a tuple
/// with other mappable elements, in any combination.
#[derive(Clone)]
enum ViewShape {
	/// The guard itself. Contains its path.
	Leaf(String),
	/// An `Option` of a shape
	Opt(Box<ViewShape>),
	/// A `Result` of a shape, with the mapping of its error
	Res(Box<ViewShape>, ErrRet),
	/// A tuple with a shape as one element (at the given index), mapped as a synthesized Record
	/// (see UniffiTypes::tuples) of the given name. The other elements are converted to owned
	/// values (references among them are cloned out) before the producer's borrow ends.
	Tuple(Vec<Option<FieldConv>>, usize, Box<ViewShape>, String),
}

impl ViewShape {
	/// The path of the guard produced
	fn view_path(&self) -> &str {
		match self {
			ViewShape::Leaf(path) => path,
			ViewShape::Opt(inner)|ViewShape::Res(inner, _)|ViewShape::Tuple(_, _, inner, _) => inner.view_path(),
		}
	}
	/// The uniffi type returned (for a Result, the type of its Ok value: errors are raised)
	fn uniffi_ty(&self) -> String {
		match self {
			ViewShape::Leaf(path) => format!("std::sync::Arc<crate::{}>", path),
			ViewShape::Opt(inner) => format!("Option<{}>", inner.uniffi_ty()),
			ViewShape::Res(inner, _) => inner.uniffi_ty(),
			ViewShape::Tuple(_, _, _, name) => format!("crate::tuples::{}", name),
		}
	}
	/// A short type-derived token naming the shape (see FieldConv::name_token)
	fn name_token(&self) -> String {
		match self {
			ViewShape::Leaf(path) => path_ident(path).to_owned(),
			ViewShape::Opt(inner) => format!("Option{}", inner.name_token()),
			ViewShape::Res(inner, _) => inner.name_token(),
			ViewShape::Tuple(_, _, _, name) => name.clone(),
		}
	}
	/// Registers the Records of the shape's tuples (see UniffiTypes::tuples). Only done once the
	/// producer is actually written, so that no Record refers to a view which ends up unmapped.
	fn register_tuples(&self, uniffi: &UniffiTypes) {
		match self {
			ViewShape::Leaf(_) => {},
			ViewShape::Opt(inner)|ViewShape::Res(inner, _) => inner.register_tuples(uniffi),
			ViewShape::Tuple(others, _, inner, name) => {
				inner.register_tuples(uniffi);
				uniffi.tuples.borrow_mut().entry(name.clone()).or_insert_with(||
					others.iter().map(|other| match other {
						Some(conv) => conv.uniffi_ty(),
						None => inner.uniffi_ty(),
					}).collect());
			},
		}
	}
	/// An expression splitting the producer's native return value `expr` into
	/// `Result<(guard, extras), failure>`: the native guard, the owned conversions of whatever
	/// was returned alongside it, or (where the producer returned no guard) what it returned
	/// instead. This runs inside OwnedGuard::try_new's closure: nothing but the guard itself
	/// leaves it still borrowing.
	fn split_expr(&self, expr: &str) -> String {
		match self {
			ViewShape::Leaf(_) => format!("Ok::<_, core::convert::Infallible>(({}, ()))", expr),
			ViewShape::Opt(inner) =>
				format!("match {} {{ Some(view_val) => {}.map_err(Some), None => Err(None) }}", expr, inner.split_expr("view_val")),
			ViewShape::Res(inner, err) =>
				format!("match {} {{ Ok(view_val) => {}.map_err(Ok), {} => Err(Err({})) }}", expr, inner.split_expr("view_val"), err.pat(), err.conv_expr("e")),
			ViewShape::Tuple(others, view_idx, inner, _) => {
				let pat: Vec<String> = (0..others.len()).map(|idx| format!("view_elem_{}", tuple_field_name(idx))).collect();
				let rest: Vec<String> = others.iter().enumerate().filter_map(|(idx, other)|
					other.as_ref().map(|conv| conv.to_owned_expr(&format!("view_elem_{}", tuple_field_name(idx)))) ).collect();
				let rest = if rest.is_empty() { "()".to_owned() } else { format!("({},)", rest.join(", ")) };
				format!("{{ let ({}{}) = {}; let view_rest = {}; match {} {{ Ok((view_guard, view_extra)) => Ok((view_guard, (view_rest, view_extra))), Err(view_fail) => Err((view_rest, view_fail)) }} }}",
					pat.join(", "), if pat.len() == 1 { "," } else { "" }, expr, rest, inner.split_expr(&format!("view_elem_{}", tuple_field_name(*view_idx))))
			},
		}
	}
	/// An expression rebuilding the mapped return value from `expr`, the result of split_expr
	/// with the guard replaced by its view object. For a Result shape this evaluates to a
	/// `Result` raising the mapped error.
	fn join_expr(&self, expr: &str) -> String {
		match self {
			ViewShape::Leaf(_) => format!("match {} {{ Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {{}} }}", expr),
			ViewShape::Opt(inner) =>
				format!("match {} {{ Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }}.map(|view_res| {})",
					expr, inner.join_expr("view_res")),
			ViewShape::Res(inner, _) =>
				format!("match {} {{ Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }}.map(|view_res| {})",
					expr, inner.join_expr("view_res")),
			ViewShape::Tuple(others, _, inner, name) => {
				let mut fields = String::new();
				let mut rest_idx = 0;
				for (idx, other) in others.iter().enumerate() {
					if other.is_some() {
						fields.push_str(&format!("{}: view_rest.{}, ", tuple_field_name(idx), rest_idx));
						rest_idx += 1;
					} else {
						fields.push_str(&format!("{}: view_inner, ", tuple_field_name(idx)));
					}
				}
				format!("{{ let (view_rest, view_res) = match {} {{ Ok((view_obj, (view_rest, view_extra))) => (view_rest, Ok((view_obj, view_extra))), Err((view_rest, view_fail)) => (view_rest, Err(view_fail)) }}; let view_inner = {}; crate::tuples::{} {{ {}}} }}",
					expr, inner.join_expr("view_res"), name, fields)
			},
		}
	}
}

/// Maps the return type of a method producing a view into the shape the view sits in, or None
/// (with the reason, see skip) if the type holds no view or holds one in an unsupported way.
fn map_view_ret_shape(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, top: bool) -> Option<ViewShape> {
	let unsupported = || skip(format!("return type `{}` holds a lifetime-bound guard in a position other than directly, in an `Option`, in a `Result`, or in a tuple", src_str(ty)));
	match ty {
		syn::Type::Paren(p) => map_view_ret_shape(&p.elem, resolver, crate_types, uniffi, top),
		syn::Type::Group(g) => map_view_ret_shape(&g.elem, resolver, crate_types, uniffi, top),
		syn::Type::Path(p) if p.qself.is_none() => {
			let resolved = match resolver.maybe_resolve_path(&p.path) { Some(resolved) => resolved, None => return unsupported() };
			if let Some(info) = uniffi.views.get(&resolved) {
				if info.by_ref {
					return skip(format!("return type `{}` holds a `{}` by value, while its view stands for the references `{}` hands out", src_str(ty), path_ident(&resolved), path_ident(&info.parent)));
				}
				return Some(ViewShape::Leaf(resolved));
			}
			match &resolved as &str {
				"Option" => {
					let inner = match first_type_arg(&p.path) { Some(inner) => inner, None => return unsupported() };
					Some(ViewShape::Opt(Box::new(map_view_ret_shape(inner, resolver, crate_types, uniffi, false)?)))
				},
				"Result" if top => {
					let (ok_ty, err_ty) = match (nth_type_arg(&p.path, 0), nth_type_arg(&p.path, 1)) {
						(Some(ok_ty), Some(err_ty)) => (ok_ty, err_ty),
						_ => return unsupported(),
					};
					let inner = map_view_ret_shape(ok_ty, resolver, crate_types, uniffi, false)?;
					let err = match map_err_ty(err_ty, resolver, crate_types, uniffi) {
						Some(err) => err,
						None => return skip(format!("error type `{}` has no mapping", src_str(err_ty))),
					};
					Some(ViewShape::Res(Box::new(inner), err))
				},
				_ => unsupported(),
			}
		},
		syn::Type::Tuple(tup) if !tup.elems.is_empty() => {
			let mut others = Vec::new();
			let mut view = None;
			for (idx, elem) in tup.elems.iter().enumerate() {
				let mut found = Vec::new();
				collect_ty_paths(elem, resolver, &|path| uniffi.views.contains_key(path), &mut found);
				if !found.is_empty() {
					if view.is_some() {
						return skip(format!("return type `{}` holds several lifetime-bound guards", src_str(ty)));
					}
					view = Some((idx, map_view_ret_shape(elem, resolver, crate_types, uniffi, false)?));
					others.push(None);
					continue;
				}
				let conv = match elem {
					syn::Type::Reference(r) if r.mutability.is_none() =>
						map_field_ty(&r.elem, resolver, crate_types, uniffi, true).map(|conv| FieldConv::ByRef(Box::new(conv))),
					elem => map_field_ty(elem, resolver, crate_types, uniffi, false),
				};
				match conv {
					Some(conv) => others.push(Some(conv)),
					None => return skip(format!("tuple element `{}` of the return type has no mapping", src_str(elem))),
				}
			}
			let (view_idx, inner) = match view { Some(view) => view, None => return unsupported() };
			let mut name = "Tuple".to_owned();
			for other in others.iter() {
				match other {
					Some(conv) => name.push_str(&conv.name_token()),
					None => name.push_str(&inner.name_token()),
				}
			}
			Some(ViewShape::Tuple(others, view_idx, Box::new(inner), name))
		},
		// A reference to a struct whose view stands for just such references (see
		// ViewInfo::by_ref)
		syn::Type::Reference(r) if r.mutability.is_none() => {
			if let syn::Type::Path(p) = &*r.elem {
				if let Some(resolved) = resolver.maybe_resolve_path(&p.path).filter(|_| p.qself.is_none()) {
					if uniffi.views.get(&resolved).map(|info| info.by_ref).unwrap_or(false) {
						return Some(ViewShape::Leaf(resolved));
					}
				}
			}
			unsupported()
		},
		_ => unsupported(),
	}
}

/// A mappable method producing a view (see analyze_view_producer)
struct ViewProducer {
	/// The (native, and exported) name of the method
	name: String,
	args: Vec<(String, ArgConv)>,
	shape: ViewShape,
	/// The arguments which the guard may borrow from, and which the view thus keeps alive next
	/// to its parent (see view_owner_arg): each one's index among `args`, the path of the
	/// object passed, its native type, and whether its object holds the native value in a plain
	/// `Arc` (rather than copy-on-write, behind its lock).
	owners: Vec<(usize, String, String, bool)>,
}

/// The statements which share the native value of each object a view borrows from through an
/// argument (see ViewProducer::owners) as `view_owner_{n}`, numbered from `first`. Each is a
/// statement of its own, so that no object's lock is held while the next one's is taken: the
/// same object may be passed for several arguments.
fn view_owner_stmts(owners: &[(usize, String, String, bool)], args: &[(String, ArgConv)], first: usize) -> String {
	let mut res = String::new();
	for (idx, (arg_idx, _, _, arg_shared)) in owners.iter().enumerate() {
		if *arg_shared {
			res.push_str(&format!("\t\tlet view_owner_{} = std::sync::Arc::clone(&{}.inner);\n", first + idx, args[*arg_idx].0));
		} else {
			res.push_str(&format!("\t\tlet view_owner_{} = std::sync::Arc::clone(&*{}.inner.read().unwrap());\n", first + idx, args[*arg_idx].0));
		}
	}
	res
}

/// If a view of the struct `info` describes can borrow from an argument of the given type like
/// it does from the object whose method produces it, returns the path of the object passed, its
/// native type and whether that is held in a plain `Arc`: the argument must be a shared
/// reference to a mapped object which is one of the view's `arg_owners`, ie one whose value a
/// view can share (see unshareable_view_parent), and which is held accordingly.
fn view_owner_arg(ty: &syn::Type, info: &ViewInfo, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, param_substs: &HashMap<String, ParamSubst>) -> Option<(String, String, bool)> {
	if !matches!(ty, syn::Type::Reference(r) if r.mutability.is_none()) { return None; }
	let (path, native_ty, shared) = match map_arg_ty(ty, resolver, crate_types, uniffi, param_substs)? {
		ArgConv::Ref(conv @ FieldConv::Obj(_, true)) => match &conv {
			FieldConv::Obj(path, _) => (path.clone(), conv.native_ty(), false),
			_ => unreachable!(),
		},
		ArgConv::Ref(FieldConv::SharedObj(path, instantiation, None)) => (path, instantiation, true),
		_ => return None,
	};
	if info.arg_owners.contains(&path) { Some((path, native_ty, shared)) } else { None }
}

/// Returns true if the given method's return type holds a view (see UniffiTypes::views)
/// anywhere.
fn returns_view(m: &syn::ImplItemMethod, resolver: &ImportResolver, uniffi: &UniffiTypes) -> bool {
	let mut found = Vec::new();
	if let syn::ReturnType::Type(_, ty) = &m.sig.output {
		collect_ty_paths(ty, resolver, &|path| uniffi.views.contains_key(path), &mut found);
	}
	!found.is_empty()
}

/// Checks whether the given inherent method of the mapped object at native_path can be mapped
/// as a producer of the view its return type holds (see UniffiTypes::views), returning how, or
/// None (with the reason, see skip).
///
/// A producer takes `&self` (which the view borrows from) plus any mappable arguments, among
/// them other views, and returns its guard in one of the shapes of ViewShape.
fn analyze_view_producer(m: &syn::ImplItemMethod, native_path: &str, self_native_ty: &str, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<ViewProducer> {
	if let syn::Visibility::Public(_) = m.vis {} else { return skip("is not public".to_owned()); }
	if export_status(&m.attrs) != ExportStatus::Export { return skip("is not exported".to_owned()); }
	if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() || m.sig.variadic.is_some() {
		return skip(not_callable_reason(&m.sig));
	}
	let mut merged_substs;
	let param_substs = match secp_only_generics(&m.sig.generics, resolver) {
		Some(_) if where_clause_trivial(&m.sig.generics) => param_substs,
		_ => {
			match resolve_generic_params(&m.sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), false) {
				Some(substs) => {
					merged_substs = param_substs.clone();
					for (name, subst) in substs { merged_substs.insert(name, subst); }
					&merged_substs
				},
				None => return skip(unresolved_generics_reason(&m.sig.generics)),
			}
		},
	};
	let ret_ty = match &m.sig.output {
		syn::ReturnType::Type(_, ty) => &**ty,
		syn::ReturnType::Default => return skip("returns nothing".to_owned()),
	};
	let shape = map_view_ret_shape(ret_ty, resolver, crate_types, uniffi, true)?;
	let info = uniffi.views.get(shape.view_path()).expect("shapes hold mapped views");
	let view_ident = path_ident(shape.view_path());
	if !info.parents.iter().any(|parent| parent == native_path) {
		// (Either the object's value cannot be shared with a view, or its other methods
		// returning the guard could not be mapped either)
		return skip(match unshareable_view_parent(native_path, matches!(info.kind, ViewKind::Lock(_)), crate_types, uniffi) {
			Some(reason) => format!("returns a `{}`, and {}", view_ident, reason),
			None if info.parents.is_empty() => format!("returns a `{}`, which is only mapped as constructed by its own associated functions", view_ident),
			None => format!("returns a `{}`, which is mapped as a view of `{}`", view_ident,
				info.parents.iter().map(|parent| path_ident(parent)).collect::<Vec<_>>().join("`/`")),
		});
	}

	// The guard may only borrow from the receiver or from `'static` data. For a struct with
	// lifetime parameters each of them is traced through the signature (see
	// guard_lifetime_sources); a reference standing as the guard itself (see ViewInfo::by_ref)
	// has its lifetime either elided (and thus the receiver's) or naming the receiver's and no
	// argument's.
	let mut borrowed_args = Vec::new();
	if !info.by_ref {
		let use_path = find_guard_use(ret_ty, resolver, shape.view_path()).map(|(use_path, _)| use_path);
		let owner_arg = |ty: &syn::Type| info.kind == ViewKind::Borrow &&
			view_owner_arg(ty, info, resolver, crate_types, uniffi, param_substs).is_some();
		if let Err(reason) = guard_lifetime_sources(&m.sig, use_path, info.lifetimes, resolver, &owner_arg, &mut borrowed_args) {
			return skip(format!("returns a `{}` {}", view_ident, reason));
		}
	}
	let mut owners = Vec::new();
	let ret_lifetimes = if info.by_ref { ty_named_lifetimes(ret_ty) } else { HashSet::new() };
	let mut have_receiver = false;
	let mut args = Vec::new();
	for inp in m.sig.inputs.iter() {
		if let Some((by_ref, mutable)) = receiver_of(inp) {
			if !by_ref || mutable {
				return skip(format!("returns a `{}` borrowing from `{}self`, while views share the object they borrow from", view_ident, if by_ref { "&mut " } else { "" }));
			}
			let recv_lifetimes = match inp {
				syn::FnArg::Receiver(recv) => recv.reference.as_ref().and_then(|(_, lt)| lt.as_ref())
					.map(|lt| format!("{}", lt.ident)).into_iter().collect::<HashSet<String>>(),
				syn::FnArg::Typed(arg) => ty_named_lifetimes(&arg.ty),
			};
			if !ret_lifetimes.is_subset(&recv_lifetimes) {
				return skip(format!("returns a `{}` whose lifetime is not that of `&self`", view_ident));
			}
			have_receiver = true;
			continue;
		}
		match inp {
			syn::FnArg::Receiver(_) => unreachable!(),
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return skip("an argument is a pattern".to_owned()); };
				if !ret_lifetimes.is_disjoint(&ty_named_lifetimes(&arg.ty)) {
					return skip(format!("returns a `{}` which may borrow from argument `{}`, while views borrow from the object alone", view_ident, arg_name));
				}
				let arg_ty = subst_self(&arg.ty, self_native_ty);
				if borrowed_args.contains(&arg_name) {
					let (owner, native_ty, shared) = view_owner_arg(&arg.ty, info, resolver, crate_types, uniffi, param_substs)
						.expect("only arguments a view can borrow from are traced as borrowed");
					owners.push((args.len(), owner, native_ty, shared));
				}
				match map_arg_ty(&arg_ty, resolver, crate_types, uniffi, param_substs) {
					Some(conv) => args.push((arg_name, conv)),
					None => return skip(format!("argument `{}: {}` has no mapping", arg_name, src_str(&arg.ty))),
				}
			},
		}
	}
	if !have_receiver {
		return skip(format!("returns a `{}` without taking `&self` for it to borrow from", view_ident));
	}
	if let ViewKind::Lock(_) = &info.kind {
		// (decide_views only maps lock-holding guards with a single producer)
		if let Err(reason) = lock_producer(&args, &shape, crate_types) {
			return skip(format!("returns the lock-holding `{}`, which is re-acquired within each call on its view by running the method again: {}", view_ident, reason));
		}
	}
	Some(ViewProducer { name: format!("{}", m.sig.ident), args, shape, owners })
}

/// Describes how a (field) type is converted from the native type to a uniffi-exportable one.
#[derive(Clone)]
enum FieldConv {
	/// A primitive which can simply be copied (u8, u16, u32, u64, i8..i64, f32, f64, bool)
	Prim(String),
	/// A usize, which we map to u64 for FFI purposes
	UsizeAsU64,
	/// A String, cloned across the FFI boundary
	Str,
	/// A fixed-length byte array ([u8; N]), mapped as the length-checked `Bytes{N}` custom type
	/// (see UniffiTypes::byte_arrays), so that wrong-length values are rejected at the FFI
	/// boundary (like any other custom type) rather than inside mapped code
	ByteArr(String),
	/// A Vec<u8>
	Bytes,
	/// A well-known non-rust-lightning enum (eg io::ErrorKind) or enum-like type (io::Error)
	/// mirrored by a uniffi enum defined in the generated lib.rs (see
	/// well_known_tabulated_enum). Contains the native path and the uniffi enum's name.
	TabulatedEnum(String, String),
	/// A struct mirrored as a single-variant uniffi Error enum (see
	/// UniffiTypes::mirror_structs)
	MirrorStruct(String),
	/// A non-Clone value object with consuming methods (see UniffiTypes::option_held), whose
	/// wrapper holds the native value in an Option. Passed by value to native code by taking
	/// the value out of the wrapper.
	TakeableObj(String),
	/// A well-known type which is registered with uniffi as a "custom type" (passed over the FFI
	/// as a byte Vec, see the generated bitcoin_types.rs), used in its native form here.
	CloneNative(String),
	/// Another mapped object type (which is clonable), passed as an Arc'd wrapper object. The
	/// bool indicates the wrapper holds its native value copy-on-write (see
	/// UniffiTypes::cow_objects).
	Obj(String, bool),
	/// A mirrored unit enum
	UnitEnum(String),
	/// A mirrored enum with fields. The bool indicates whether the native enum holds references
	/// (see UniffiTypes::borrowing_enums), in which case it is only built via an owned holder.
	MirrorEnum(String, bool),
	/// A mapped object wrapping a generic native type (held via Arc so it can be shared). The
	/// second string is the concrete instantiation of the native type; the last field is set if
	/// the object holds it inside a lock wrapper (see UniffiTypes::held_in).
	SharedObj(String, String, Option<HeldIn>),
	/// An Option of a convertible type
	Opt(Box<FieldConv>),
	/// A Vec of a convertible type
	List(Box<FieldConv>),
	/// A BTreeMap with a primitive (integer, bool or String) key type and a convertible value
	/// type, mapped as a uniffi HashMap
	Map(Box<FieldConv>, Box<FieldConv>),
	/// A native tuple of convertible types, mapped as a synthesized uniffi Record (see
	/// UniffiTypes::tuples) with the elements as fields lettered a, b, c... The string is the
	/// record's name.
	Tuple(Vec<FieldConv>, String),
	/// An (unmappable, lifetime-bound) exported struct with a Display impl (eg the offers
	/// API's PrintableString), mapped as its String form. Only appears in return positions.
	DisplayStr(String),
	/// A reference to a mappable type as a tuple element (eg the &Transaction in
	/// TransactionData's `(usize, &Transaction)`), converted like the referent. Values are
	/// only built for such tuples via call-scoped temporaries (see ArgConv::RefSliceRef).
	ByRef(Box<FieldConv>),
	/// A lifetime-bound guard which Derefs to a mapped object (see UniffiTypes::guard_derefs)
	/// and is not exported as a view object, mapped by cloning the deref'd object out. The
	/// string is the guard's path. Only appears in return positions.
	DerefClone(String, Box<FieldConv>),
	/// A native Result<T, E> with mappable T and E, mapped as a synthesized uniffi enum (see
	/// UniffiTypes::results) with `Ok { value }` and `Err { error }` variants. The string is the
	/// enum's name.
	Result(Box<FieldConv>, Box<FieldConv>, String),
	/// A Vec of references (`Vec<&T>`, eg Bolt11Invoice::private_routes), cloned out. Only
	/// appears in return positions.
	ListRef(Box<FieldConv>),
	/// An `Option<()>` (eg the require_confirmed_inputs message fields), mapped as a bool
	OptUnit,
	/// A `&'static str` (eg Record::file), mapped as a String. Values coming in from foreign code
	/// are interned to get a static str (see the generated lib.rs's intern_static_str).
	StaticStr,
	/// A fixed-length array of a (non-u8) primitive (`[T; N]`), mapped like ByteArr as a
	/// length-checked `{T}Array{N}` custom type (see UniffiTypes::prim_arrays)
	PrimArr(String, String),
	/// The native struct of a mapped trait's handle (see handle_ident; the projection of an
	/// associated type bounded by the trait, eg CustomMessageReader::CustomMessage: Type),
	/// mapped as the handle's object. The string is the trait's path.
	TraitObj(String),
	/// A field typed as a generic parameter of a mirrored generic enum (eg GossipSync's P2P(P)),
	/// converted per the parameter's substitution
	ParamObj(ParamSubst),
	/// A value which can never exist (core::convert::Infallible, eg IgnoringMessageHandler's
	/// CustomMessage), only appearing where an object's native trait impl binds an associated
	/// type to it: conversions from it are unreachable, and values can never be converted to it.
	Never,
	/// A mapped (value) object which an object's native trait impl binds an associated type
	/// to (eg LiquidityManagerSync's CustomMessage = RawLSPSMessage), where the trait's dispatch
	/// enum binds it to the handle of the associated type's bounding trait (see TraitObj):
	/// native values are handed out as the bounding trait's handle, holding the mapped object
	/// as its variant of that trait's dispatch enum, and handles passed in yield the native
	/// value of the object they hold if they hold one of that variant (and the bool, whether
	/// the native type is Clone, is set) - or else are converted to the native type by
	/// serializing whatever they hold and reading the native type back. Contains the bounding
	/// trait's path and the object's conversion.
	ObjAsTrait(String, Box<FieldConv>, bool),
}

/// The letter-name of the idx'th tuple record field (or enum tuple-variant field)
fn tuple_field_name(idx: usize) -> char {
	('a' as u8 + idx as u8) as char
}

/// The name of the custom type mapping a fixed-length array of a non-u8 primitive (`[T; N]`),
/// eg U16Array4 (see FieldConv::PrimArr)
fn prim_array_name(prim: &str, len: &str) -> String {
	let mut c = prim.chars();
	format!("{}Array{}", c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default(), len)
}

impl FieldConv {
	/// The uniffi-exportable Rust type we map to
	fn uniffi_ty(&self) -> String {
		match self {
			FieldConv::Prim(p) => p.clone(),
			FieldConv::UsizeAsU64 => "u64".to_owned(),
			FieldConv::Str => "String".to_owned(),
			FieldConv::ByteArr(len) => format!("crate::custom_types::Bytes{}", len),
			FieldConv::Bytes => "Vec<u8>".to_owned(),
			FieldConv::CloneNative(path) => path.clone(),
			FieldConv::Obj(path, _)|FieldConv::TakeableObj(path) => format!("std::sync::Arc<crate::{}>", path),
			FieldConv::UnitEnum(path) => format!("crate::{}", path),
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path) => format!("crate::{}", path),
			FieldConv::TabulatedEnum(_, name) => format!("crate::{}", name),
			FieldConv::SharedObj(path, _, _) => format!("std::sync::Arc<crate::{}>", path),
			FieldConv::Opt(inner) => format!("Option<{}>", inner.uniffi_ty()),
			FieldConv::List(inner) => format!("Vec<{}>", inner.uniffi_ty()),
			FieldConv::Map(k, v) => format!("std::collections::HashMap<{}, {}>", k.uniffi_ty(), v.uniffi_ty()),
			FieldConv::Tuple(_, name) => format!("crate::tuples::{}", name),
			FieldConv::DisplayStr(_) => "String".to_owned(),
			FieldConv::ByRef(inner) => inner.uniffi_ty(),
			FieldConv::DerefClone(_, inner) => inner.uniffi_ty(),
			FieldConv::Result(_, _, name) => format!("crate::tuples::{}", name),
			FieldConv::ListRef(inner) => format!("Vec<{}>", inner.uniffi_ty()),
			FieldConv::OptUnit => "bool".to_owned(),
			FieldConv::StaticStr => "String".to_owned(),
			FieldConv::PrimArr(prim, len) => format!("crate::custom_types::{}", prim_array_name(prim, len)),
			FieldConv::TraitObj(trait_path) => format!("std::sync::Arc<crate::{}>", handle_path(trait_path)),
			FieldConv::Never => "core::convert::Infallible".to_owned(),
			FieldConv::ObjAsTrait(trait_path, _, _) => format!("std::sync::Arc<crate::{}>", handle_path(trait_path)),
			FieldConv::ParamObj(subst) => subst.arg_uniffi_ty(),
		}
	}
	/// Returns true if this conversion (or a subconversion) is a ByRef
	fn contains_by_ref(&self) -> bool {
		match self {
			FieldConv::ByRef(_) => true,
			FieldConv::Opt(inner)|FieldConv::List(inner)|FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner) => inner.contains_by_ref(),
			FieldConv::Map(k, v) => k.contains_by_ref() || v.contains_by_ref(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.contains_by_ref()),
			FieldConv::Result(ok, err, _) => ok.contains_by_ref() || err.contains_by_ref(),
			_ => false,
		}
	}
	/// Returns true if this conversion (or a subconversion) is a TraitObj of the given trait
	fn contains_trait_obj_of(&self, trait_path: &str) -> bool {
		match self {
			FieldConv::TraitObj(p) => p == trait_path,
			FieldConv::Opt(inner)|FieldConv::List(inner)|FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner)|FieldConv::ByRef(inner) => inner.contains_trait_obj_of(trait_path),
			FieldConv::Map(k, v) => k.contains_trait_obj_of(trait_path) || v.contains_trait_obj_of(trait_path),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.contains_trait_obj_of(trait_path)),
			FieldConv::Result(ok, err, _) => ok.contains_trait_obj_of(trait_path) || err.contains_trait_obj_of(trait_path),
			_ => false,
		}
	}
	/// Returns true if this conversion involves a Never (uninhabited) type, whose conversions
	/// are unreachable
	fn contains_never(&self) -> bool {
		match self {
			FieldConv::Never => true,
			FieldConv::Opt(inner)|FieldConv::List(inner)|FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner)|FieldConv::ByRef(inner) => inner.contains_never(),
			FieldConv::Map(k, v) => k.contains_never() || v.contains_never(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.contains_never()),
			FieldConv::Result(ok, err, _) => ok.contains_never() || err.contains_never(),
			_ => false,
		}
	}
	/// Returns a copy with TraitObj conversions of the given trait replaced by `replacement`
	/// (an object's own binding of the projected associated type, see impl_assoc_conv)
	fn subst_trait_obj(&self, trait_path: &str, replacement: &FieldConv) -> FieldConv {
		match self {
			FieldConv::TraitObj(p) if p == trait_path => replacement.clone(),
			FieldConv::Opt(inner) => FieldConv::Opt(Box::new(inner.subst_trait_obj(trait_path, replacement))),
			FieldConv::List(inner) => FieldConv::List(Box::new(inner.subst_trait_obj(trait_path, replacement))),
			FieldConv::Map(k, v) => FieldConv::Map(Box::new(k.subst_trait_obj(trait_path, replacement)), Box::new(v.subst_trait_obj(trait_path, replacement))),
			FieldConv::ListRef(inner) => FieldConv::ListRef(Box::new(inner.subst_trait_obj(trait_path, replacement))),
			FieldConv::ByRef(inner) => FieldConv::ByRef(Box::new(inner.subst_trait_obj(trait_path, replacement))),
			FieldConv::Tuple(elems, name) => FieldConv::Tuple(elems.iter().map(|e| e.subst_trait_obj(trait_path, replacement)).collect(), name.clone()),
			FieldConv::Result(ok, err, name) => FieldConv::Result(Box::new(ok.subst_trait_obj(trait_path, replacement)), Box::new(err.subst_trait_obj(trait_path, replacement)), name.clone()),
			other => other.clone(),
		}
	}
	/// Whether a value of the mapped type holds a mapped object - alone, or inside an Option, a
	/// list, a map, a tuple Record, a Result or a mirrored enum's fields. Such an object is
	/// always a new wrapper around a clone of the native value it was converted from (and a
	/// native value converted back from it is a clone of what the wrapper holds): a copy with
	/// state of its own, where every other mapped value is a plain value in foreign languages.
	/// Trait objects and the objects substituted for generic parameters do not count - those
	/// are handles to the very thing the native value holds.
	fn holds_object(&self) -> bool {
		match self {
			FieldConv::Obj(_, _)|FieldConv::TakeableObj(_)|FieldConv::SharedObj(_, _, _) => true,
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path) =>
				OBJECT_HOLDING_MIRRORS.with(|mirrors| mirrors.borrow().contains(path)),
			FieldConv::Opt(inner)|FieldConv::List(inner)|FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner)|FieldConv::ByRef(inner) => inner.holds_object(),
			FieldConv::Map(k, v) => k.holds_object() || v.holds_object(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.holds_object()),
			FieldConv::Result(ok, err, _) => ok.holds_object() || err.holds_object(),
			_ => false,
		}
	}
	/// Whether a value of the mapped type holds a trait's handle - some implementation of the
	/// trait, which whatever stores the value keeps alive (see writeln_kept_alive_docs).
	fn holds_trait_handle(&self) -> bool {
		match self {
			FieldConv::TraitObj(_) => true,
			FieldConv::ParamObj(subst) => subst.is_trait_handle(),
			FieldConv::Opt(inner)|FieldConv::List(inner)|FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner)|FieldConv::ByRef(inner) => inner.holds_trait_handle(),
			FieldConv::Map(k, v) => k.holds_trait_handle() || v.holds_trait_handle(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.holds_trait_handle()),
			FieldConv::Result(ok, err, _) => ok.holds_trait_handle() || err.holds_trait_handle(),
			_ => false,
		}
	}
	/// Whether a value of the mapped type holds a mapped object (see holds_object) which was
	/// cloned out of a reference the native value held: the elements of a `Vec<&T>`, reference
	/// elements of a tuple, or the target of a guard.
	fn holds_borrowed_object(&self) -> bool {
		match self {
			FieldConv::ListRef(inner)|FieldConv::DerefClone(_, inner)|FieldConv::ByRef(inner) => inner.holds_object(),
			FieldConv::Opt(inner)|FieldConv::List(inner) => inner.holds_borrowed_object(),
			FieldConv::Map(k, v) => k.holds_borrowed_object() || v.holds_borrowed_object(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.holds_borrowed_object()),
			FieldConv::Result(ok, err, _) => ok.holds_borrowed_object() || err.holds_borrowed_object(),
			_ => false,
		}
	}
	/// Whether the native type is known to be `Clone` (and converting to it leaves the mapped
	/// value it was converted from intact), so that a native value can be kept and passed by
	/// value any number of times (see LockProducer). Conservative: false where that is not
	/// known from the conversion alone.
	fn native_is_clone(&self, crate_types: &CrateTypes) -> bool {
		match self {
			FieldConv::Prim(_)|FieldConv::UsizeAsU64|FieldConv::Str|FieldConv::ByteArr(_)|FieldConv::Bytes|
			FieldConv::CloneNative(_)|FieldConv::PrimArr(_, _)|FieldConv::OptUnit|FieldConv::StaticStr => true,
			FieldConv::Obj(path, _)|FieldConv::SharedObj(path, _, None)|FieldConv::UnitEnum(path)|FieldConv::MirrorEnum(path, false) =>
				crate_types.is_clonable(&format!("crate::{}", path)),
			FieldConv::Opt(inner)|FieldConv::List(inner) => inner.native_is_clone(crate_types),
			FieldConv::Map(k, v) => k.native_is_clone(crate_types) && v.native_is_clone(crate_types),
			FieldConv::Tuple(elems, _) => elems.iter().all(|e| e.native_is_clone(crate_types)),
			_ => false,
		}
	}
	/// Returns true if this conversion only maps in return positions (native to uniffi)
	fn ret_only(&self) -> bool {
		match self {
			FieldConv::DisplayStr(_)|FieldConv::DerefClone(_, _) => true,
			// (Reference-holding enums are only built from uniffi values where an owned
			// holder can be kept alive, see UniffiTypes::borrowing_enums)
			FieldConv::MirrorEnum(_, true) => true,
			FieldConv::ByRef(inner) => inner.ret_only(),
			FieldConv::Opt(inner)|FieldConv::List(inner) => inner.ret_only(),
			FieldConv::Map(k, v) => k.ret_only() || v.ret_only(),
			FieldConv::Tuple(elems, _) => elems.iter().any(|e| e.ret_only()),
			FieldConv::Result(ok, err, _) => ok.ret_only() || err.ret_only(),
			FieldConv::ListRef(_) => true,
			_ => false,
		}
	}
	/// An expression converting `expr` (which evaluates to a reference to the native type) into
	/// the mapped type returned by uniffi_ty.
	fn conv_expr(&self, expr: &str) -> String {
		match self {
			FieldConv::Prim(_) => format!("*{}", expr),
			FieldConv::UsizeAsU64 => format!("(*{}) as u64", expr),
			FieldConv::Str => format!("{}.clone()", expr),
			FieldConv::ByteArr(len) => format!("crate::custom_types::Bytes{}(*{})", len, expr),
			FieldConv::Bytes => format!("{}.clone()", expr),
			FieldConv::CloneNative(_) => format!("Clone::clone({})", expr),
			FieldConv::Obj(path, cow) => format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", path, value_inner_expr(*cow, &format!("Clone::clone({})", expr))),
			// (Only reachable for clonable types, which option-held objects never are)
			FieldConv::TakeableObj(path) => format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new(Some(Clone::clone({}))) }})", path, expr),
			FieldConv::UnitEnum(path) => format!("crate::{}::from_native({})", path, expr),
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path) => format!("crate::{}::from_native({})", path, expr),
			FieldConv::TabulatedEnum(_, name) => format!("crate::{}::from_native({})", name, expr),
			FieldConv::SharedObj(path, _, held_in) => {
				if let Some(held_in) = held_in {
					format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", path, held_in.wrap(&format!("Clone::clone({})", expr)))
				} else {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new(Clone::clone({})) }})", path, expr)
				}
			},
			FieldConv::Opt(inner) => format!("{}.as_ref().map(|inner_val| {})", expr, inner.conv_expr("inner_val")),
			FieldConv::List(inner) => format!("{}.iter().map(|inner_val| {}).collect()", expr, inner.conv_expr("inner_val")),
			FieldConv::Map(k, v) => format!("{}.iter().map(|(map_key, map_val)| ({}, {})).collect()", expr, k.conv_expr("map_key"), v.conv_expr("map_val")),
			FieldConv::Tuple(elems, name) => {
				let mut fields = String::new();
				for (idx, elem) in elems.iter().enumerate() {
					fields.push_str(&format!("{}: {}, ", tuple_field_name(idx),
						elem.conv_expr(&format!("(&({}).{})", expr, idx))));
				}
				format!("crate::tuples::{} {{ {}}}", name, fields)
			},
			FieldConv::DisplayStr(_) => format!("format!(\"{{}}\", {})", expr),
			FieldConv::ByRef(inner) => inner.conv_expr(&format!("(*{})", expr)),
			FieldConv::DerefClone(_, inner) => inner.conv_expr(&format!("(&**{})", expr)),
			FieldConv::Result(ok, err, name) =>
				format!("match {} {{ Ok(ok_val) => crate::tuples::{}::Ok {{ value: {} }}, Err(err_val) => crate::tuples::{}::Err {{ error: {} }} }}",
					expr, name, ok.conv_expr("ok_val"), name, err.conv_expr("err_val")),
			FieldConv::ListRef(inner) => format!("{}.iter().map(|inner_val| {}).collect()", expr, inner.conv_expr("(*inner_val)")),
			FieldConv::OptUnit => format!("{}.is_some()", expr),
			FieldConv::StaticStr => format!("(*{}).to_owned()", expr),
			FieldConv::PrimArr(prim, len) => format!("crate::custom_types::{}(*{})", prim_array_name(prim, len), expr),
			// (A copy of the handle: the implementation it holds is shared, not copied)
			FieldConv::TraitObj(_) => format!("std::sync::Arc::new(Clone::clone({}))", expr),
			FieldConv::Never => format!("match *{} {{}}", expr),
			FieldConv::ObjAsTrait(trait_path, obj, _) => format!("std::sync::Arc::new(crate::{} {{ inner: crate::{}::{}({}) }})",
				handle_path(trait_path), dispatch_path(trait_path), obj.name_token(), obj.conv_expr(expr)),
			FieldConv::ParamObj(subst) => subst.field_ref_conv(expr),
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
			FieldConv::Obj(path, _)|FieldConv::TakeableObj(path) => value_inst_ty(path).unwrap_or_else(|| path.clone()),
			FieldConv::UnitEnum(path) => path.clone(),
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path) => path.clone(),
			FieldConv::TabulatedEnum(native, _) => native.clone(),
			FieldConv::SharedObj(_, instantiation, _) => instantiation.clone(),
			FieldConv::Opt(inner) => format!("Option<{}>", inner.native_ty()),
			FieldConv::List(inner) => format!("Vec<{}>", inner.native_ty()),
			FieldConv::Map(k, v) => format!("std::collections::BTreeMap<{}, {}>", k.native_ty(), v.native_ty()),
			FieldConv::Tuple(elems, _) =>
				format!("({})", elems.iter().map(|e| e.native_ty()).collect::<Vec<_>>().join(", ")),
			FieldConv::DisplayStr(path) => path.clone(),
			FieldConv::ByRef(inner) => format!("&{}", inner.native_ty()),
			FieldConv::DerefClone(path, _) => path.clone(),
			FieldConv::Result(ok, err, _) => format!("Result<{}, {}>", ok.native_ty(), err.native_ty()),
			FieldConv::ListRef(inner) => format!("Vec<&{}>", inner.native_ty()),
			FieldConv::OptUnit => "Option<()>".to_owned(),
			FieldConv::StaticStr => "&'static str".to_owned(),
			FieldConv::PrimArr(prim, len) => format!("[{}; {}]", prim, len),
			FieldConv::TraitObj(trait_path) => format!("crate::{}", handle_path(trait_path)),
			FieldConv::Never => "core::convert::Infallible".to_owned(),
			FieldConv::ObjAsTrait(_, obj, _) => obj.native_ty(),
			FieldConv::ParamObj(subst) => subst.native_ty(),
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
			FieldConv::ByteArr(len) => format!("crate::custom_types::Bytes{}({})", len, expr),
			FieldConv::Bytes => expr.to_owned(),
			FieldConv::CloneNative(_) => expr.to_owned(),
			FieldConv::Obj(path, cow) => format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", path, value_inner_expr(*cow, expr)),
			FieldConv::TakeableObj(path) => format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new(Some({})) }})", path, expr),
			FieldConv::UnitEnum(path) => format!("crate::{}::from_native(&{})", path, expr),
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path) => format!("crate::{}::from_native(&{})", path, expr),
			FieldConv::TabulatedEnum(_, name) => format!("crate::{}::from_native(&{})", name, expr),
			FieldConv::SharedObj(path, _, held_in) => {
				if let Some(held_in) = held_in {
					format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", path, held_in.wrap(expr))
				} else {
					format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::new({}) }})", path, expr)
				}
			},
			FieldConv::Opt(inner) => format!("{}.map(|inner_ret| {})", expr, inner.to_owned_expr("inner_ret")),
			FieldConv::List(inner) => format!("{}.into_iter().map(|inner_ret| {}).collect()", expr, inner.to_owned_expr("inner_ret")),
			FieldConv::Map(k, v) => format!("{}.into_iter().map(|(map_key, map_val)| ({}, {})).collect()", expr, k.to_owned_expr("map_key"), v.to_owned_expr("map_val")),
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
			FieldConv::DisplayStr(_) => format!("format!(\"{{}}\", {})", expr),
			FieldConv::ByRef(inner) => inner.conv_expr(expr),
			FieldConv::DerefClone(_, inner) => inner.conv_expr(&format!("(&*{})", expr)),
			FieldConv::Result(ok, err, name) =>
				format!("match {} {{ Ok(ok_val) => crate::tuples::{}::Ok {{ value: {} }}, Err(err_val) => crate::tuples::{}::Err {{ error: {} }} }}",
					expr, name, ok.to_owned_expr("ok_val"), name, err.to_owned_expr("err_val")),
			FieldConv::ListRef(inner) => format!("{}.into_iter().map(|inner_ret| {}).collect()", expr, inner.conv_expr("inner_ret")),
			FieldConv::OptUnit => format!("{}.is_some()", expr),
			FieldConv::StaticStr => format!("{}.to_owned()", expr),
			FieldConv::PrimArr(prim, len) => format!("crate::custom_types::{}({})", prim_array_name(prim, len), expr),
			FieldConv::TraitObj(_) => format!("std::sync::Arc::new({})", expr),
			FieldConv::Never => format!("match {} {{}}", expr),
			FieldConv::ObjAsTrait(trait_path, obj, _) => format!("std::sync::Arc::new(crate::{} {{ inner: crate::{}::{}({}) }})",
				handle_path(trait_path), dispatch_path(trait_path), obj.name_token(), obj.to_owned_expr(expr)),
			FieldConv::ParamObj(subst) => subst.field_owned_conv(expr),
		}
	}
	/// An expression converting `expr` (which evaluates to an owned instance of the mapped type
	/// returned by uniffi_ty) back into the native type. Conversions never fail: values which
	/// could be invalid (eg fixed-length arrays) are mapped as custom types which uniffi
	/// validates when lifting them at the FFI boundary.
	fn from_conv_expr(&self, expr: &str) -> String {
		match self {
			FieldConv::Prim(_) => expr.to_owned(),
			FieldConv::UsizeAsU64 => format!("{} as usize", expr),
			FieldConv::Str => expr.to_owned(),
			FieldConv::ByteArr(_) => format!("{}.0", expr),
			FieldConv::Bytes => expr.to_owned(),
			FieldConv::CloneNative(_) => expr.to_owned(),
			FieldConv::Obj(_, cow) => format!("{{ let inner_lock = {}.inner.read().unwrap(); Clone::clone({}inner_lock) }}", expr, value_deref(*cow)),
			// (Passing an option-held object by value moves the native value out of the wrapper)
			FieldConv::TakeableObj(path) => format!("{}.inner.write().unwrap().take().expect(\"{} was consumed by an earlier call and can no longer be used\")", expr, path.rsplitn(2, "::").next().unwrap()),
			FieldConv::UnitEnum(_) => format!("{}.into_native()", expr),
			FieldConv::MirrorEnum(_, _)|FieldConv::MirrorStruct(_) => format!("{}.into_native()", expr),
			// (std::io::Error converts from the lightning::io::Error into_native builds)
			FieldConv::TabulatedEnum(native, _) => format!("<{}>::from({}.into_native())", native, expr),
			FieldConv::SharedObj(_, _, held_in) => {
				if let Some(held_in) = held_in {
					held_in.owned(expr)
				} else {
					format!("Clone::clone(&*{}.inner)", expr)
				}
			},
			FieldConv::Opt(inner) => format!("{}.map(|inner_arg| {})", expr, inner.from_conv_expr("inner_arg")),
			FieldConv::List(inner) => format!("{}.into_iter().map(|inner_arg| {}).collect()", expr, inner.from_conv_expr("inner_arg")),
			FieldConv::Map(k, v) =>
				format!("{}.into_iter().map(|(map_key, map_val)| ({}, {})).collect()", expr, k.from_conv_expr("map_key"), v.from_conv_expr("map_val")),
			FieldConv::Tuple(elems, _) => {
				let mut tup = String::new();
				for (idx, elem) in elems.iter().enumerate() {
					if idx != 0 { tup.push_str(", "); }
					tup.push_str(&elem.from_conv_expr(&format!("tuple_conv_val.{}", tuple_field_name(idx))));
				}
				format!("{{ let tuple_conv_val = {}; ({}) }}", expr, tup)
			},
			FieldConv::DisplayStr(_)|FieldConv::DerefClone(_, _) =>
				format!("{{ let _ = {}; unreachable!(\"return-only conversions never map arguments\") }}", expr),
			// (The owned value, from which a reference is taken by the slice-building code)
			FieldConv::ByRef(inner) => inner.from_conv_expr(expr),
			FieldConv::Result(ok, err, name) =>
				format!("match {} {{ crate::tuples::{}::Ok {{ value }} => Ok({}), crate::tuples::{}::Err {{ error }} => Err({}) }}",
					expr, name, ok.from_conv_expr("value"), name, err.from_conv_expr("error")),
			FieldConv::ListRef(_) =>
				format!("{{ let _ = {}; unreachable!(\"return-only conversions never map arguments\") }}", expr),
			FieldConv::StaticStr => format!("crate::intern_static_str({})", expr),
			FieldConv::OptUnit => format!("if {} {{ Some(()) }} else {{ None }}", expr),
			FieldConv::PrimArr(_, _) => format!("{}.0", expr),
			// (The handle's native struct is what native code takes: a copy of it shares the
			// implementation the handle object holds)
			FieldConv::TraitObj(_) => format!("Clone::clone(&*{})", expr),
			FieldConv::Never => format!("{{ let _ = {}; unreachable!(\"the native implementation accepts no such values\") }}", expr),
			// (An implementation which does not serialize as the native type is not one the
			// native implementation produced or can accept - a bug in the calling code, which
			// panics like any other mistyped foreign value)
			FieldConv::ObjAsTrait(trait_path, obj, clonable) => {
				let read_back = format!("<{} as {}>::read_from_fixed_length_buffer(&mut &{}::encode(&**handle_val)[..]).expect(\"the passed {} is not the {} the native implementation takes\")",
					obj.native_ty(), SER_LENGTH_READABLE, SER_WRITEABLE, path_ident(trait_path), path_ident(&obj.native_ty()));
				if *clonable {
					format!("{{ let handle_val = {}; #[allow(unreachable_patterns)] match &handle_val.inner {{ crate::{}::{}(held_obj) => {}, _ => {} }} }}",
						expr, dispatch_path(trait_path), obj.name_token(), obj.from_conv_expr("held_obj"), read_back)
				} else {
					format!("{{ let handle_val = {}; {} }}", expr, read_back)
				}
			},
			FieldConv::ParamObj(subst) => subst.arg_conv_expr(expr),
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
			FieldConv::Obj(path, _)|FieldConv::SharedObj(path, _, _)|FieldConv::UnitEnum(path)|
			FieldConv::MirrorEnum(path, _)|FieldConv::MirrorStruct(path)|FieldConv::TakeableObj(path) =>
				path.rsplitn(2, "::").next().unwrap().to_owned(),
			FieldConv::TabulatedEnum(_, name) => name.clone(),
			FieldConv::Opt(inner) => format!("Option{}", inner.name_token()),
			FieldConv::List(inner) => format!("Vec{}", inner.name_token()),
			FieldConv::Map(k, v) => format!("Map{}{}", k.name_token(), v.name_token()),
			FieldConv::Tuple(_, name) => name.clone(),
			FieldConv::DisplayStr(_) => "String".to_owned(),
			FieldConv::ByRef(inner)|FieldConv::DerefClone(_, inner) => inner.name_token(),
			FieldConv::Result(_, _, name) => name.clone(),
			FieldConv::ListRef(inner) => format!("Vec{}", inner.name_token()),
			FieldConv::OptUnit => "OptionUnit".to_owned(),
			FieldConv::StaticStr => "String".to_owned(),
			FieldConv::PrimArr(prim, len) => prim_array_name(prim, len),
			FieldConv::TraitObj(trait_path) => trait_path.rsplitn(2, "::").next().unwrap().to_owned(),
			FieldConv::Never => "Never".to_owned(),
			FieldConv::ObjAsTrait(trait_path, _, _) => trait_path.rsplitn(2, "::").next().unwrap().to_owned(),
			FieldConv::ParamObj(subst) => subst.name_token(),
		}
	}
}

/// Extracts the idx'th generic type argument of the last path segment, if any (eg the E in
/// Result<T, E> for idx 1).
fn nth_type_arg(path: &syn::Path, idx: usize) -> Option<&syn::Type> {
	if let syn::PathArguments::AngleBracketed(args) = &path.segments.last()?.arguments {
		args.args.iter().filter_map(|arg| if let syn::GenericArgument::Type(t) = arg { Some(t) } else { None }).nth(idx)
	} else { None }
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

/// Maps a (resolved) path naming a well-known or mapped type into its FieldConv, if the type
/// is mapped (type aliases, which require a resolver to follow, are handled by map_field_ty).
fn map_resolved_simple(resolved: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes, require_clonable_objs: bool) -> Option<FieldConv> {
	let resolved = resolved.to_owned();
	if let Some((canonical_path, _)) = well_known_custom_type_at(&resolved, crate_types) {
		Some(FieldConv::CloneNative(canonical_path.to_owned()))
	} else if let Some((name, native)) = well_known_tabulated_enum(&resolved) {
		Some(FieldConv::TabulatedEnum(native.to_owned(), name.to_owned()))
	} else if uniffi.unit_enums.contains_key(&resolved) {
		Some(FieldConv::UnitEnum(resolved))
	} else if uniffi.mirror_enums.contains(&resolved) {
		let borrowing = uniffi.borrowing_enums.contains(&resolved);
		Some(FieldConv::MirrorEnum(resolved, borrowing))
	} else if uniffi.mirror_structs.contains_key(&resolved) {
		Some(FieldConv::MirrorStruct(resolved))
	} else if uniffi.option_held.contains(&resolved) {
		// (Never clonable - values are only built from owned natives, and taken out of the
		// wrapper when passed by value)
		if require_clonable_objs { return None; }
		Some(FieldConv::TakeableObj(resolved))
	} else if let Some((shared_instantiation, _)) = uniffi.objects.get(&resolved) {
		if uniffi.consumable.contains(&resolved) { return None; }
		if require_clonable_objs && !crate_types.is_clonable(&format!("crate::{}", resolved)) {
			return None;
		}
		// (Generic objects holding their instantiation by value are value objects)
		if let Some(instantiation) = shared_instantiation.as_ref().filter(|_| value_inst_ty(&resolved).is_none()) {
			let held_in = uniffi.held_in.get(&resolved).cloned();
			Some(FieldConv::SharedObj(resolved, instantiation.clone(), held_in))
		} else {
			let cow = uniffi.cow_objects.contains(&resolved);
			Some(FieldConv::Obj(resolved, cow))
		}
	} else if uniffi.lifetime_structs.contains(&resolved) && uniffi.std_impls.get(&resolved).map(|t| t.contains("Display")).unwrap_or(false) {
		Some(FieldConv::DisplayStr(resolved))
	} else if let Some(target) = uniffi.guard_derefs.get(&resolved).filter(|_| !uniffi.views.contains_key(&resolved)) {
		// (A guard exported as a view object is returned as that, see write_view_producer)
		// The guard's deref target is cloned out, so it must be clonable
		if !crate_types.is_clonable(&format!("crate::{}", target)) { return None; }
		let (shared_instantiation, _) = uniffi.objects.get(target)?;
		let inner = if let Some(instantiation) = shared_instantiation.as_ref().filter(|_| value_inst_ty(target).is_none()) {
			FieldConv::SharedObj(target.clone(), instantiation.clone(), uniffi.held_in.get(target).cloned())
		} else {
			FieldConv::Obj(target.clone(), uniffi.cow_objects.contains(target))
		};
		Some(FieldConv::DerefClone(resolved, Box::new(inner)))
	} else { None }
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
			// A mapped trait's handle (substituted for a projected associated type, see
			// subst_assoc) maps as the handle's object
			if p.path.segments.first().map(|seg| format!("{}", seg.ident) == "crate").unwrap_or(false) {
				let joined = p.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect::<Vec<_>>().join("::");
				if let Some(trait_path) = handle_trait(&joined, uniffi) {
					return Some(FieldConv::TraitObj(trait_path));
				}
				// (Other crate:: paths come from macro-expanded upstream code and resolve normally)
			}
			// Fields of a generic enum typed as one of its parameters (see UniffiTypes::generic_enums)
			if let Some(ident) = p.path.get_ident() {
				if let Some(subst) = uniffi.current_param_substs.borrow().get(&format!("{}", ident)) {
					// (A lock wrapper's dispatch enum is only ever borrowed from the wrapper)
					if let ParamSubst::Dispatch(_) = subst { return None; }
					return Some(FieldConv::ParamObj(subst.clone()));
				}
				// Fields of an aliased generic struct typed as one of its parameters (see
				// UniffiTypes::current_type_substs)
				let subst_ty = uniffi.current_type_substs.borrow().get(&format!("{}", ident)).cloned();
				if let Some(ty) = subst_ty {
					return map_field_ty(&ty, resolver, crate_types, uniffi, require_clonable_objs);
				}
			}
			let resolved = resolver.maybe_resolve_path(&p.path)?;
			// (An instantiation of a generic struct mapped per instantiation is its own object)
			let resolved = uniffi.instantiation_obj(&p.path, &resolved, resolver).unwrap_or(resolved);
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
				"String"|"alloc::string::String"|"std::string::String" => Some(FieldConv::Str),
				"Vec" => {
					let inner = first_type_arg(&p.path)?;
					if let syn::Type::Reference(r) = inner {
						if r.mutability.is_some() { return None; }
						return map_field_ty(&r.elem, resolver, crate_types, uniffi, true).map(|c| FieldConv::ListRef(Box::new(c)));
					}
					if let syn::Type::Path(inner_p) = inner {
						if inner_p.qself.is_none() {
							if let Some(inner_resolved) = resolver.maybe_resolve_path(&inner_p.path) {
								if inner_resolved == "u8" { return Some(FieldConv::Bytes); }
							}
						}
					}
					map_field_ty(inner, resolver, crate_types, uniffi, require_clonable_objs).map(|c| FieldConv::List(Box::new(c)))
				},
				"Option" => {
					let inner = first_type_arg(&p.path)?;
					if let syn::Type::Tuple(tup) = inner {
						if tup.elems.is_empty() { return Some(FieldConv::OptUnit); }
					}
					map_field_ty(inner, resolver, crate_types, uniffi, require_clonable_objs).map(|c| FieldConv::Opt(Box::new(c)))
				},
				// BTreeMaps (which the resolver canonicalizes, like Vec) map as uniffi HashMaps,
				// whose keys must be integers, bools or Strings
				"BTreeMap" => {
					let key = map_field_ty(nth_type_arg(&p.path, 0)?, resolver, crate_types, uniffi, require_clonable_objs)?;
					match &key {
						FieldConv::Prim(prim) if prim != "u128" && !prim.starts_with("f") && !prim.starts_with("std::") => {},
						FieldConv::UsizeAsU64|FieldConv::Str => {},
						_ => return None,
					}
					let val = map_field_ty(nth_type_arg(&p.path, 1)?, resolver, crate_types, uniffi, require_clonable_objs)?;
					Some(FieldConv::Map(Box::new(key), Box::new(val)))
				},
				// Results in fields/arguments (eg UtxoResult::Sync's Result<TxOut, UtxoLookupError>)
				// map as synthesized uniffi enums (function returns are mapped separately, see
				// map_err_ty)
				"Result" => {
					let ok = map_field_ty(nth_type_arg(&p.path, 0)?, resolver, crate_types, uniffi, require_clonable_objs)?;
					let err = map_field_ty(nth_type_arg(&p.path, 1)?, resolver, crate_types, uniffi, require_clonable_objs)?;
					let name = format!("Result{}{}", ok.name_token(), err.name_token());
					uniffi.results.borrow_mut().entry(name.clone())
						.or_insert_with(|| (ok.uniffi_ty(), err.uniffi_ty()));
					Some(FieldConv::Result(Box::new(ok), Box::new(err), name))
				},
				_ => {
					if let Some(conv) = map_resolved_simple(&resolved, crate_types, uniffi, require_clonable_objs) {
						Some(conv)
					} else if let Some(aliased) = crate_types.type_aliases.get(&resolved) {
						// Non-path type aliases (eg TransactionOutputs = (Txid, Vec<(u32, TxOut)>))
						// map as their (already fully-resolved) target type
						map_field_ty(aliased, resolver, crate_types, uniffi, require_clonable_objs)
					} else { None }
				},
			}
		},
		syn::Type::Array(arr) => {
			if let syn::Type::Path(elem_p) = &*arr.elem {
				if elem_p.qself.is_none() {
					if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path) {
						// Lengths are resolved to literals (well-known constants via the
						// well_known_array_len_const table), as the array type is printed
						// outside the context where the length was defined.
						let len = const_array_len(&arr.len, resolver).map(|len| len.to_string());
						if let Some(len) = len {
							let len = &len;
							match &elem_resolved as &str {
								"u8" => {
									uniffi.byte_arrays.borrow_mut().insert(len.to_owned());
									return Some(FieldConv::ByteArr(len.to_owned()));
								},
								"u16"|"u32"|"u64"|"i8"|"i16"|"i32"|"i64"|"f32"|"f64"|"bool" => {
									uniffi.prim_arrays.borrow_mut().insert((elem_resolved.clone(), len.to_owned()));
									return Some(FieldConv::PrimArr(elem_resolved.clone(), len.to_owned()));
								},
								_ => {},
							}
						}
					}
				}
			}
			None
		},
		// &'static str fields (eg Record::file) are readable as Strings; other references (fields
		// of lifetime-bound enums such as UnsignedGossipMessage<'a>, tuple elements, Option<&T>
		// returns) are cloned out of the referent
		syn::Type::Reference(r) if r.mutability.is_none() => {
			let is_static = r.lifetime.as_ref().map(|lt| format!("{}", lt.ident) == "static").unwrap_or(false);
			if let syn::Type::Path(p) = &*r.elem {
				if is_static && p.qself.is_none() && resolver.maybe_resolve_path(&p.path).as_deref() == Some("str") {
					return Some(FieldConv::StaticStr);
				}
				if !is_static && p.qself.is_none() {
					return map_field_ty(&r.elem, resolver, crate_types, uniffi, true).map(|c| FieldConv::ByRef(Box::new(c)));
				}
			}
			None
		},
		// (Non-empty) tuples are mapped as synthesized uniffi Records with lettered fields,
		// named after their element types (the C bindings similarly generate C2Tuple_* structs)
		syn::Type::Tuple(tup) if !tup.elems.is_empty() => {
			let mut elems = Vec::with_capacity(tup.elems.len());
			for elem in tup.elems.iter() {
				elems.push(match elem {
					// Reference elements (eg (usize, &Transaction)) convert like their referent
					syn::Type::Reference(r) if r.mutability.is_none() =>
						FieldConv::ByRef(Box::new(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?)),
					elem => map_field_ty(elem, resolver, crate_types, uniffi, require_clonable_objs)?,
				});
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
	/// The parameter is a Deref to a mapped trait, substituted with the trait's handle (see
	/// handle_ident): the struct holding the trait's dispatch enum, which derefs to that enum.
	/// Arguments are taken as the handle's object. Contains the (resolved) path of the mapped
	/// trait.
	TraitHandle(String),
	/// The parameter is a Deref to (a concrete instantiation of) another mapped generic type,
	/// substituted with an Arc of what the object's wrapper holds (the native instantiation,
	/// or a MultiThreadedLockableScore of it for lock-shared scorers). Contains the (resolved)
	/// path of the mapped object and the Arc'd type.
	SharedObjParam(String, String),
	/// The parameter is bounded directly by a mapped trait (eg Descriptor: SocketDescriptor,
	/// Signer: EcdsaChannelSigner), substituted with the trait's handle like a Deref-bound one
	/// (the handle implements the native trait itself, too). Contains the (resolved) path of the
	/// mapped trait.
	DirectHandle(String),
	/// The parameter is a Deref to a trait whose only mapped implementor is an empty struct
	/// (eg IgnoringMessageHandler), substituted with an Arc of a freshly-constructed one.
	/// Contains the implementor's path and its construction suffix.
	EmptyArc(String, String),
	/// Like TraitHandle, for a foreign-implementable trait whose only native implementor is
	/// an empty struct (eg the CustomMessageHandler slot, natively IgnoringMessageHandler):
	/// taken as an Option-al handle, defaulting to the empty implementor's variant of the
	/// trait's dispatch enum, holding a freshly-constructed instance. Contains the trait's
	/// path, the empty implementor's path, and its construction suffix.
	TraitHandleOrEmpty(String, String, String),
	/// Like DirectHandle, for a foreign-implementable trait whose only native implementor is
	/// an empty struct (see TraitHandleOrEmpty): taken as an Option-al handle,
	/// defaulting to the empty implementor. Contains the trait's path, the empty implementor's
	/// path, and its construction suffix.
	DirectHandleOrEmpty(String, String, String),
	/// The parameter is unbounded and defaults to the unit type (eg SignOrCreationError's
	/// `S = ()`), at which the type is instantiated: fields of the parameter's type carry
	/// nothing and are dropped from mirrors (see writeln_uniffi_mirror_enum).
	Unit,
	/// The parameter is bounded by `AsRef` of the borrowed form of a well-known owned type (eg
	/// ShutdownScript::new_op_return's `T: AsRef<PushBytes>`), at which it is instantiated:
	/// the owned type is what refers to its borrowed form. Contains the owned type's path (see
	/// well_known_borrowed_form).
	OwnedForm(String),
	/// The parameter is bounded directly by the trait bounding a lock wrapper's parameter, or by
	/// a trait that one flattens (eg `T: Score`, or find_route's `S: ScoreLookUp`), and is
	/// substituted with the wrapper's dispatch enum (see LockWrapper). Values of it are
	/// borrowed from the wrapper's object (`&S` arguments take the wrapper's read lock, `&mut S`
	/// ones its write lock); only the wrapper's own constructor takes one by value, built from
	/// a (possibly foreign) implementation of the bounding trait.
	Dispatch(DispatchSubst),
}

/// The details of a ParamSubst::Dispatch
#[derive(Clone)]
pub struct DispatchSubst {
	/// The dispatch enum's path (crate::-prefixed)
	enum_path: String,
	/// The path of the lock wrapper, whose mapped object lends the enum out
	wrapper: String,
	read_fn: String,
	write_fn: String,
	/// The mapped trait whose (possibly foreign) implementations a by-value argument is built
	/// from, where the parameter is bounded by the wrapper's own bounding trait and that trait
	/// is foreign-implementable
	foreign: Option<String>,
}

impl ParamSubst {
	/// The concrete native type substituted for the generic parameter
	fn native_ty(&self) -> String {
		match self {
			ParamSubst::Dispatch(dispatch) => dispatch.enum_path.clone(),
			// (Handles both implement the native trait and deref to something which does - their
			// dispatch enum - so are substituted by value for Deref-bound and directly-bound
			// parameters alike, keeping instantiations consistent between the two bounding
			// styles - eg NetworkGraph<L: Logger> inside G: Deref<Target = NetworkGraph<L>> with
			// L: Deref)
			ParamSubst::TraitHandle(trait_path)|ParamSubst::TraitHandleOrEmpty(trait_path, _, _)|
			ParamSubst::DirectHandle(trait_path)|ParamSubst::DirectHandleOrEmpty(trait_path, _, _) =>
				format!("crate::{}", handle_path(trait_path)),
			ParamSubst::SharedObjParam(_, instantiation) =>
				format!("std::sync::Arc<{}>", instantiation),
			ParamSubst::EmptyArc(path, _) => format!("std::sync::Arc<{}>", path),
			ParamSubst::Unit => "()".to_owned(),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).native_ty(),
		}
	}
	/// Whether the parameter is the unit type (whose fields are dropped from mirrors)
	fn is_unit(&self) -> bool {
		matches!(self, ParamSubst::Unit)
	}
	/// Whether the parameter is filled with a trait's handle: some implementation of the trait,
	/// which a value of the parameter's type keeps alive
	fn is_trait_handle(&self) -> bool {
		matches!(self, ParamSubst::TraitHandle(_)|ParamSubst::DirectHandle(_)|
			ParamSubst::TraitHandleOrEmpty(_, _, _)|ParamSubst::DirectHandleOrEmpty(_, _, _))
	}
}

/// The path (within the generated crate, without the leading crate::) of the adapter struct
/// which implements the native trait at the given path for uniffi trait implementations.
fn adapter_path(trait_path: &str) -> String {
	let (module, name) = split_type_path(trait_path);
	format!("{}::{}Adapter", module, name)
}

// The naming scheme of what stands for "some implementation" of a mapped trait is defined by
// the following three functions and nowhere else: the trait `Trait` (whose name the interface
// foreign code implements keeps) has the handle object `AnyTrait`, which mapped objects
// implementing the trait natively return from their `as_trait()` method, and the dispatch enum
// `TraitImpl` (which never crosses the FFI).

/// The name of the handle of the mapped trait with the given name: the concrete uniffi object
/// which is what crosses the FFI wherever "some implementation" of the trait is passed or
/// returned, and whose native struct fills the generic parameters bounded by the trait.
fn handle_ident(trait_ident: &str) -> String {
	format!("Any{}", trait_ident)
}
/// The name of the dispatch enum of the mapped trait with the given name (see
/// writeln_trait_dispatch): one variant per mapped native implementor, plus one for (possibly
/// foreign) implementations of the uniffi trait.
fn dispatch_ident(trait_ident: &str) -> String {
	format!("{}Impl", trait_ident)
}
/// The name of the method (of objects) or the suffix of the function (for mirrored enums) which
/// returns a native implementor of the mapped trait with the given name as the trait's handle
fn view_fn_name(trait_ident: &str) -> String {
	format!("as_{}", snake_case(trait_ident))
}

/// The path (within the generated crate, without the leading crate::) of the handle of the
/// mapped trait at the given path (see handle_ident)
fn handle_path(trait_path: &str) -> String {
	let (module, name) = split_type_path(trait_path);
	format!("{}::{}", module, handle_ident(name))
}
/// The path (within the generated crate, without the leading crate::) of the dispatch enum of
/// the mapped trait at the given path (see dispatch_ident)
fn dispatch_path(trait_path: &str) -> String {
	let (module, name) = split_type_path(trait_path);
	format!("{}::{}", module, dispatch_ident(name))
}

/// Whether the mapped trait at the given path has a dispatch enum and a handle of its own (see
/// writeln_trait_dispatch), which every mapped trait has but the one bounding the parameter of
/// a lock wrapper (see LockWrapper): that trait's dispatch enum is the one living inside the
/// wrapper, holding the native values themselves, and its handle is the wrapper's own object.
fn trait_has_handle(trait_path: &str, uniffi: &UniffiTypes) -> bool {
	uniffi.traits.contains_key(trait_path) && !uniffi.lock_wrappers.values().any(|lw| lw.bound == trait_path && !lw.void)
}

/// If the given `crate::`-prefixed path is that of a mapped trait's handle (see handle_path),
/// returns the trait's path
fn handle_trait(crate_path: &str, uniffi: &UniffiTypes) -> Option<String> {
	uniffi.traits.keys().find(|trait_path| trait_has_handle(trait_path, uniffi) &&
		crate_path == format!("crate::{}", handle_path(trait_path))).cloned()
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
	/// (the global context is passed instead - cloned, if the context is taken by value, which
	/// the bool indicates)
	SkipSecp(bool),
	/// The native function takes a (possibly mutable) reference to a generic parameter,
	/// converted per its substitution and passed via a call-scoped temporary. The bool
	/// indicates a mutable reference.
	RefParam(ParamSubst, bool),
	/// The native function takes a consumable aggregate (eg MessageHandler) by value, moving
	/// the native object out of the wrapper (which panics if used again). Contains the type's
	/// path, ident, and native instantiation.
	Consume(String, String, String),
	/// The native function takes a non-Clone value object by value, which is rebuilt
	/// field-by-field from the wrapper (eg OptionalOfferPaymentParams). Contains the type's
	/// path and its field names (which are all public, see UniffiTypes::value_fields).
	OwnedRebuild(String, Vec<String>),
	/// The native function takes a Vec (true) or an Option (false) of such non-Clone value
	/// objects by value (eg `opening_fee_params_generated`'s `Vec<LSPS2RawOpeningFeeParams>`),
	/// each rebuilt like OwnedRebuild - as objects which are moved out of their wrappers
	/// instead (see UniffiTypes::option_held) are taken alone or in a Vec or an Option.
	OwnedRebuildIn(String, Vec<String>, bool),
	/// The native function takes a reference to an Option of a generic parameter (eg
	/// NetworkGraph::update_channel_from_announcement's utxo lookup), converted per the
	/// parameter's substitution and passed via a call-scoped temporary.
	RefOptParam(ParamSubst),
	/// The native function takes a Vec of references to a shared (Arc-held) mapped object (eg
	/// ChannelManagerReadArgs::new's channel_monitors), borrowed from the passed wrappers.
	VecRef(FieldConv),
	/// The native function takes a slice of references (`&[&T]`, eg
	/// ChainMonitor::get_claimable_balances' ignored channels), built from call-scoped
	/// temporaries holding the converted values.
	RefSliceRef(FieldConv),
	/// The native function takes an Option of a reference (`Option<&T>`, eg
	/// `send_payment_for_bolt12_invoice`'s context), taken as an Option-al owned value which
	/// is converted into a call-scoped temporary the reference borrows
	OptRef(FieldConv),
	/// The native function takes a reference to a lifetime-bound guard exported as a view
	/// object (see UniffiTypes::views), taken as that view, whose native guard is bound to a
	/// call-scoped local (see prelude_stmt). Contains the guard's path and how it is reached.
	View(String, ViewRecv),
	/// The native function takes a byte buffer which it modifies in place (`&mut [u8]`, or
	/// `Option<&mut [u8]>` if the bool is set, eg the metadata which
	/// `get_payment_preimage_decrypt_metadata` decrypts): the bytes are taken by value, bound to
	/// a mutable call-scoped local (see prelude_stmt), and returned to the caller alongside the
	/// function's own return value (see map_inout_ret). Only mapped where that is done.
	InOutBytes(bool),
	/// The native function takes an Option of a slice of the type (of references to the type,
	/// if the bool is set - `Option<&[&T]>`, eg find_route's first hops), taken as an Option-al
	/// Vec from which the slice is built via call-scoped temporaries
	OptRefSlice(FieldConv, bool),
}

impl ParamSubst {
	/// The uniffi-exportable Rust type an argument of this parameter type is taken as
	fn arg_uniffi_ty(&self) -> String {
		match self {
			ParamSubst::TraitHandle(trait_path)|ParamSubst::DirectHandle(trait_path) =>
				format!("std::sync::Arc<crate::{}>", handle_path(trait_path)),
			ParamSubst::TraitHandleOrEmpty(trait_path, _, _)|ParamSubst::DirectHandleOrEmpty(trait_path, _, _) =>
				format!("Option<std::sync::Arc<crate::{}>>", handle_path(trait_path)),
			ParamSubst::SharedObjParam(path, _)|ParamSubst::EmptyArc(path, _) =>
				format!("std::sync::Arc<crate::{}>", path),
			ParamSubst::Unit => unreachable!("unit-typed fields are never exposed"),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).uniffi_ty(),
			ParamSubst::Dispatch(dispatch) => format!("std::sync::Arc<dyn crate::{}>",
				dispatch.foreign.as_ref().expect("only dispatch enums with a foreign variant are taken by value")),
		}
	}
	/// Whether an argument of this parameter's type can be taken by value (see
	/// ParamSubst::Dispatch for the one kind which cannot always)
	fn by_value_arg(&self) -> bool {
		match self {
			ParamSubst::Dispatch(dispatch) => dispatch.foreign.is_some(),
			_ => true,
		}
	}
	/// An expression converting a reference to a native value of this parameter type (`expr`)
	/// into the uniffi type arg_uniffi_ty (for native fields of mirrored generic enums)
	fn field_ref_conv(&self, expr: &str) -> String {
		match self {
			// (A copy of the handle: the implementation it holds is shared, not copied)
			ParamSubst::TraitHandle(_)|ParamSubst::DirectHandle(_) => format!("std::sync::Arc::new(Clone::clone({}))", expr),
			ParamSubst::TraitHandleOrEmpty(_, _, _)|ParamSubst::DirectHandleOrEmpty(_, _, _) => format!("Some(std::sync::Arc::new(Clone::clone({})))", expr),
			ParamSubst::SharedObjParam(path, _) => format!("std::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::clone({}) }})", path, expr),
			// (A fresh instance of the stateless empty struct stands in for the passed one)
			ParamSubst::EmptyArc(path, suffix) =>
				format!("{{ let _ = {}; std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new({}{}) }}) }}", expr, path, path, suffix),
			ParamSubst::Unit => unreachable!("unit-typed fields are never exposed"),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).conv_expr(expr),
			ParamSubst::Dispatch(_) => unreachable!("dispatch enums never appear in fields (see map_field_ty)"),
		}
	}
	/// Like field_ref_conv, for an owned native value
	fn field_owned_conv(&self, expr: &str) -> String {
		match self {
			ParamSubst::TraitHandle(_)|ParamSubst::DirectHandle(_) => format!("std::sync::Arc::new({})", expr),
			ParamSubst::TraitHandleOrEmpty(_, _, _)|ParamSubst::DirectHandleOrEmpty(_, _, _) => format!("Some(std::sync::Arc::new({}))", expr),
			ParamSubst::SharedObjParam(path, _) => format!("std::sync::Arc::new(crate::{} {{ inner: {} }})", path, expr),
			ParamSubst::EmptyArc(path, suffix) =>
				format!("{{ let _ = {}; std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new({}{}) }}) }}", expr, path, path, suffix),
			ParamSubst::Unit => unreachable!("unit-typed fields are never exposed"),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).to_owned_expr(expr),
			ParamSubst::Dispatch(_) => unreachable!("dispatch enums never appear in fields (see map_field_ty)"),
		}
	}
	/// A short type-derived token naming this parameter type (see FieldConv::name_token)
	fn name_token(&self) -> String {
		match self {
			ParamSubst::Dispatch(dispatch) => path_ident(&dispatch.enum_path).to_owned(),
			ParamSubst::TraitHandle(path)|ParamSubst::DirectHandle(path)|ParamSubst::TraitHandleOrEmpty(path, _, _)|
			ParamSubst::DirectHandleOrEmpty(path, _, _)|ParamSubst::SharedObjParam(path, _)|ParamSubst::EmptyArc(path, _) =>
				path.rsplitn(2, "::").next().unwrap().to_owned(),
			ParamSubst::Unit => "Unit".to_owned(),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).name_token(),
		}
	}
	/// An expression converting the owned uniffi argument `arg` into the native parameter type
	fn arg_conv_expr(&self, arg: &str) -> String {
		match self {
			ParamSubst::SharedObjParam(_, _) => format!("std::sync::Arc::clone(&{}.inner)", arg),
			// (The handle's native struct is what fills the parameter: a copy of it shares the
			// implementation the passed handle object holds)
			ParamSubst::TraitHandle(_)|ParamSubst::DirectHandle(_) => format!("Clone::clone(&*{})", arg),
			// (The default is the empty struct's variant of the trait's dispatch enum, see
			// trait_variant, holding a fresh mapped object of it: being a value object without
			// consuming methods, see empty_implementor, that holds the native struct in a plain
			// RwLock.)
			ParamSubst::TraitHandleOrEmpty(trait_path, empty_path, suffix)|ParamSubst::DirectHandleOrEmpty(trait_path, empty_path, suffix) =>
				format!("{}.map(|handle| Clone::clone(&*handle)).unwrap_or_else(|| crate::{} {{ inner: crate::{}::{}(std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new({}{}) }})) }})",
					arg, handle_path(trait_path), dispatch_path(trait_path), path_ident(empty_path), empty_path, empty_path, suffix),
			ParamSubst::EmptyArc(path, suffix) =>
				format!("{{ let _ = {}; std::sync::Arc::new({}{}) }}", arg, path, suffix),
			ParamSubst::Unit => unreachable!("unit-typed fields are never exposed"),
			ParamSubst::OwnedForm(owned) => owned_form_conv(owned).from_conv_expr(arg),
			// (Only the enum's foreign variant can be built from a uniffi value)
			ParamSubst::Dispatch(dispatch) => format!("{}::Foreign(crate::{} {{ inner: {} }})", dispatch.enum_path,
				adapter_path(dispatch.foreign.as_ref().expect("only dispatch enums with a foreign variant are taken by value")), arg),
		}
	}
	/// The uniffi-exportable Rust type an argument which is a reference to this parameter's
	/// type is taken as
	fn ref_arg_uniffi_ty(&self) -> String {
		match self {
			// (The wrapper's object, which lends the enum out)
			ParamSubst::Dispatch(dispatch) => format!("std::sync::Arc<crate::{}>", dispatch.wrapper),
			_ => self.arg_uniffi_ty(),
		}
	}
	/// An expression converting the owned uniffi argument `arg` (of type ref_arg_uniffi_ty) into
	/// a (mutable, if set) reference to the native parameter type, valid until the end of the
	/// enclosing statement
	fn ref_arg_conv_expr(&self, arg: &str, mutable: bool) -> String {
		match self {
			ParamSubst::Dispatch(dispatch) if mutable => format!("&mut *{}(&*{}.inner)", dispatch.write_fn, arg),
			ParamSubst::Dispatch(dispatch) => format!("&*{}(&*{}.inner)", dispatch.read_fn, arg),
			_ => format!("&{}({})", if mutable { "mut " } else { "" }, self.arg_conv_expr(arg)),
		}
	}
}

impl ArgConv {
	/// Whether the native function is handed a trait's handle to keep: one passed by value
	/// (alone or inside what is passed), which is what a function must be given to store it.
	fn passes_trait_handle(&self) -> bool {
		match self {
			ArgConv::Owned(conv) => conv.holds_trait_handle(),
			ArgConv::Param(subst)|ArgConv::OptParam(subst) => subst.is_trait_handle(),
			_ => false,
		}
	}
	/// The uniffi-exportable Rust type of the argument
	fn uniffi_ty(&self) -> String {
		match self {
			ArgConv::Owned(conv)|ArgConv::Ref(conv) => conv.uniffi_ty(),
			ArgConv::OptRef(conv) => format!("Option<{}>", conv.uniffi_ty()),
			ArgConv::RefSlice(conv) => format!("Vec<{}>", conv.uniffi_ty()),
			ArgConv::Param(subst) => subst.arg_uniffi_ty(),
			ArgConv::OptParam(subst) => format!("Option<{}>", subst.arg_uniffi_ty()),
			ArgConv::RefParam(subst, _) => subst.ref_arg_uniffi_ty(),
			ArgConv::OptRefSlice(conv, _) => format!("Option<Vec<{}>>", conv.uniffi_ty()),
			ArgConv::Consume(path, _, _) => format!("std::sync::Arc<crate::{}>", path),
			ArgConv::OwnedRebuild(path, _) => format!("std::sync::Arc<crate::{}>", path),
			ArgConv::OwnedRebuildIn(path, _, vec) => format!("{}<std::sync::Arc<crate::{}>>", if *vec { "Vec" } else { "Option" }, path),
			ArgConv::RefOptParam(subst) => format!("Option<{}>", subst.arg_uniffi_ty()),
			ArgConv::VecRef(conv)|ArgConv::RefSliceRef(conv) => format!("Vec<{}>", conv.uniffi_ty()),
			ArgConv::View(path, _) => format!("std::sync::Arc<crate::{}>", path),
			ArgConv::InOutBytes(false) => "Vec<u8>".to_owned(),
			ArgConv::InOutBytes(true) => "Option<Vec<u8>>".to_owned(),
			ArgConv::SkipSecp(_) => unreachable!("skipped arguments have no uniffi type"),
		}
	}
	/// The native Rust type of the argument, for arguments the native function takes by value
	/// (None for reference arguments, which never appear in owned-value positions).
	fn owned_native_ty(&self) -> Option<String> {
		match self {
			ArgConv::Owned(conv) => Some(conv.native_ty()),
			ArgConv::Ref(_)|ArgConv::RefSlice(_)|ArgConv::OptRef(_)|ArgConv::OptRefSlice(_, _) => None,
			ArgConv::Param(subst) => Some(subst.native_ty()),
			ArgConv::OptParam(subst) => Some(format!("Option<{}>", subst.native_ty())),
			ArgConv::RefParam(_, _)|ArgConv::RefOptParam(_)|ArgConv::SkipSecp(_)|ArgConv::VecRef(_)|ArgConv::RefSliceRef(_)|ArgConv::View(_, _)|ArgConv::InOutBytes(_) => None,
			ArgConv::Consume(_, _, instantiation) => Some(instantiation.clone()),
			ArgConv::OwnedRebuild(path, _) => Some(path.clone()),
			ArgConv::OwnedRebuildIn(path, _, vec) => Some(format!("{}<{}>", if *vec { "Vec" } else { "Option" }, path)),
		}
	}
	/// A statement which must precede the native call for arguments whose conversion must
	/// outlive the call expression (View: the native guard is bound to a named local, so that
	/// references the native function returns into it remain valid), if any.
	fn prelude_stmt(&self, arg: &str) -> Option<String> {
		match self {
			ArgConv::View(path, recv) => Some(recv.bind_stmts(path, arg, &format!("view_{}", arg)).join(" ")),
			ArgConv::InOutBytes(_) => Some(format!("let mut inout_{} = {};", arg, arg)),
			_ => None,
		}
	}
	/// An expression converting the owned uniffi argument `arg` into what the native fn expects
	fn conv_expr(&self, arg: &str) -> String {
		match self {
			ArgConv::Owned(conv) => conv.from_conv_expr(arg),
			ArgConv::Ref(conv) => match conv {
				// Borrow the native object via a (call-scoped) read guard, no clone required
				FieldConv::Obj(_, cow) => format!("{}{}.inner.read().unwrap()", value_deref(*cow), arg),
				FieldConv::TakeableObj(path) => format!("{}.inner.read().unwrap().as_ref().expect(\"{} was consumed by an earlier call and can no longer be used\")", arg, path.rsplitn(2, "::").next().unwrap()),
				FieldConv::SharedObj(_, _, held_in) => {
					if let Some(held_in) = held_in {
						held_in.read_ref(arg)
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
			// (The converted Option is a temporary living until the end of the call statement)
			ArgConv::OptRef(conv) =>
				format!("{}.as_ref()", FieldConv::Opt(Box::new(conv.clone())).from_conv_expr(arg)),
			ArgConv::Param(subst) => subst.arg_conv_expr(arg),
			ArgConv::OptParam(subst) =>
				format!("{}.map(|inner_arg| {})", arg, subst.arg_conv_expr("inner_arg")),
			ArgConv::RefParam(subst, mutable) => subst.ref_arg_conv_expr(arg, *mutable),
			// (The chained temporaries all live until the end of the call statement)
			ArgConv::OptRefSlice(conv, elem_refs) => {
				let owned = format!("{}.map(|v| {})", arg, owned_vec_expr("v", conv));
				if *elem_refs {
					format!("{}.as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..])", owned)
				} else {
					format!("{}.as_ref().map(|v| &v[..])", owned)
				}
			},
			ArgConv::RefOptParam(subst) =>
				format!("&{}.map(|inner_arg| {})", arg, subst.arg_conv_expr("inner_arg")),
			// The references borrow the natives held by the passed wrappers' Arcs, which the
			// (owned) argument Vec keeps alive for the duration of the call
			ArgConv::VecRef(_) =>
				format!("{}.iter().map(|inner_arg| &*inner_arg.inner).collect::<Vec<_>>()", arg),
			// The temporaries live until the end of the enclosing call statement
			ArgConv::RefSliceRef(conv) => match conv {
				FieldConv::SharedObj(_, _, None) =>
					format!("&{}.iter().map(|inner_arg| &*inner_arg.inner).collect::<Vec<_>>()[..]", arg),
				// &[(&A, &B)]: the owned tuples are built first (via the List conversion, which
				// handles fallible element conversions), then a Vec of tuples of references
				// into them
				FieldConv::Tuple(elems, _) =>
					format!("&{}.iter().map(|inner_tuple| {}).collect::<Vec<_>>()[..]",
						owned_vec_expr(arg, conv), tuple_refs_expr(elems, "inner_tuple")),
				_ => format!("&{}.iter().collect::<Vec<_>>()[..]", owned_vec_expr(arg, conv)),
			},
			// (The guard is bound by a prelude statement, see prelude_stmt, so that references
			// the native function returns into it outlive the call)
			ArgConv::View(_, recv) => recv.guard_ref(&format!("view_{}", arg)),
			// (The buffer is bound by a prelude statement, see prelude_stmt, and returned to the
			// caller once the native function has modified it)
			ArgConv::InOutBytes(false) => format!("&mut inout_{}[..]", arg),
			ArgConv::InOutBytes(true) => format!("inout_{}.as_deref_mut()", arg),
			ArgConv::Consume(_, ident, _) =>
				format!("{}.inner.lock().unwrap().take().expect(\"{} was already moved into a consumer\")", arg, ident),
			ArgConv::OwnedRebuild(path, fields)|ArgConv::OwnedRebuildIn(path, fields, _) => {
				let mut init = String::new();
				for field in fields.iter() {
					init.push_str(&format!("{}: Clone::clone(&obj_lock.{}), ", field, field));
				}
				let rebuild = |obj: &str| format!("{{ let obj_lock = {}.inner.read().unwrap(); {} {{ {}}} }}", obj, path, init);
				match self {
					ArgConv::OwnedRebuildIn(_, _, true) => format!("{}.into_iter().map(|inner_arg| {}).collect()", arg, rebuild("inner_arg")),
					ArgConv::OwnedRebuildIn(_, _, false) => format!("{}.map(|inner_arg| {})", arg, rebuild("inner_arg")),
					_ => rebuild(arg),
				}
			},
			// The global context stands in for skipped secp context arguments
			ArgConv::SkipSecp(false) => "&bitcoin::secp256k1::global::SECP256K1".to_owned(),
			ArgConv::SkipSecp(true) => "Clone::clone(&**bitcoin::secp256k1::global::SECP256K1)".to_owned(),
		}
	}
}

/// An expression building, from the owned tuple `var`, the tuple of references/values a
/// `&[(A, &B)]`-style slice element requires: reference elements borrow from the owned tuple
/// and the others are cloned out of it.
fn tuple_refs_expr(elems: &[FieldConv], var: &str) -> String {
	let parts: Vec<String> = elems.iter().enumerate().map(|(idx, elem)| match elem {
		FieldConv::ByRef(_) => format!("&{}.{}", var, idx),
		_ => format!("Clone::clone(&{}.{})", var, idx),
	}).collect();
	format!("({})", parts.join(", "))
}

/// An expression converting the owned uniffi Vec `arg` into a `Vec<Native>` of the given
/// element conversion, explicitly typed so it can be borrowed from within a larger expression.
fn owned_vec_expr(arg: &str, conv: &FieldConv) -> String {
	format!("{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>()", arg, conv.from_conv_expr("inner_arg"))
}

/// Maps a native function argument type into an ArgConv, or None if we cannot (yet) map
/// arguments of this type. param_substs contains the substitutions for any in-scope generic
/// parameters (which may appear directly as argument types).
fn map_arg_ty(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, param_substs: &HashMap<String, ParamSubst>) -> Option<ArgConv> {
	// (In-out buffers only map where the caller returns them, see map_arg_ty_or_inout)
	map_arg_ty_or_inout(ty, resolver, crate_types, uniffi, param_substs).filter(|conv| !matches!(conv, ArgConv::InOutBytes(_)))
}
/// Like map_arg_ty, but also maps in-out buffers (see ArgConv::InOutBytes), for callers which
/// return the buffers to the foreign caller as map_inout_ret describes.
fn map_arg_ty_or_inout(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, param_substs: &HashMap<String, ParamSubst>) -> Option<ArgConv> {
	let conv = map_arg_ty_intern(ty, resolver, crate_types, uniffi, param_substs)?;
	let field_conv = match &conv {
		ArgConv::Owned(c)|ArgConv::Ref(c)|ArgConv::RefSlice(c)|ArgConv::VecRef(c)|ArgConv::RefSliceRef(c)|ArgConv::OptRef(c) => Some(c),
		_ => None,
	};
	if field_conv.map(|c| c.ret_only()).unwrap_or(false) { return None; }
	// Reference-typed tuple elements can only be built by the slice-of-tuples path
	match &conv {
		ArgConv::Owned(c)|ArgConv::Ref(c)|ArgConv::RefSlice(c)|ArgConv::VecRef(c)|ArgConv::OptRef(c) if c.contains_by_ref() => return None,
		_ => {},
	}
	Some(conv)
}
fn map_arg_ty_intern(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, param_substs: &HashMap<String, ParamSubst>) -> Option<ArgConv> {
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
						resolver.maybe_resolve_path(&p.path).as_deref() == Some("Option") {
					if let Some(syn::Type::Path(inner_p)) = first_type_arg(&p.path) {
						if let Some(inner_ident) = inner_p.path.get_ident() {
							if let Some(subst) = param_substs.get(&format!("{}", inner_ident)) {
								if !subst.by_value_arg() { return None; }
								return Some(ArgConv::RefOptParam(subst.clone()));
							}
						}
					}
				}
			}
			if r.mutability.is_some() {
				// `&mut [u8]`: a buffer modified in place
				return if is_u8_slice(&r.elem, resolver) { Some(ArgConv::InOutBytes(false)) } else { None };
			}
			match &*r.elem {
				syn::Type::Slice(s) => {
					// Slices of tuples holding references (eg &[(&ChannelId, &PublicKey)], or
					// TransactionData's [(usize, &Transaction)]) are taken as a Vec of the owned
					// tuple's Record, with the references built via call-scoped temporaries
					if let syn::Type::Tuple(_) = &*s.elem {
						let conv = map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?;
						if conv.ret_only() { return None; }
						return Some(if conv.contains_by_ref() { ArgConv::RefSliceRef(conv) } else { ArgConv::RefSlice(conv) });
					}
					// &[&T] slices of references
					if let syn::Type::Reference(elem_r) = &*s.elem {
						if elem_r.mutability.is_some() { return None; }
						let inner = map_field_ty(&elem_r.elem, resolver, crate_types, uniffi, true)?;
						if let FieldConv::SharedObj(_, _, Some(_)) = inner { return None; }
						return Some(ArgConv::RefSliceRef(inner));
					}
					if let syn::Type::Path(elem_p) = &*s.elem {
						if elem_p.qself.is_none() {
							if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path) {
								if elem_resolved == "u8" { return Some(ArgConv::Ref(FieldConv::Bytes)); }
							}
						}
					}
					let inner = map_field_ty(&s.elem, resolver, crate_types, uniffi, true)?;
					Some(ArgConv::RefSlice(inner))
				},
				syn::Type::Path(p) if p.qself.is_none() => {
					let resolved = resolver.maybe_resolve_path(&p.path)?;
					let resolved = uniffi.instantiation_obj(&p.path, &resolved, resolver).unwrap_or(resolved);
					if is_secp_ctx_path(&resolved) {
						// (The global context is passed, which is of one type: a context
						// argument fixed to another concrete one cannot be filled)
						if let Some(syn::Type::Path(ctx_p)) = first_type_arg(&p.path) {
							if resolver.maybe_resolve_path(&ctx_p.path).map(|ctx| ctx != GLOBAL_SECP_CTX_TY).unwrap_or(false) { return None; }
						}
						return Some(ArgConv::SkipSecp(false));
					}
					if uniffi.views.contains_key(&resolved) {
						if r.mutability.is_some() { return None; }
						let recv = view_recv(&resolved, uniffi);
						return Some(ArgConv::View(resolved, recv));
					}
					// References to non-path type aliases (eg &TransactionData, an alias of
					// [(usize, &Transaction)]) map as references to the aliased type
					if let Some(aliased) = crate_types.type_aliases.get(&resolved) {
						let aliased_ref = syn::Type::Reference(syn::TypeReference {
							and_token: r.and_token, lifetime: r.lifetime.clone(), mutability: r.mutability,
							elem: Box::new(aliased.clone()),
						});
						return map_arg_ty_intern(&aliased_ref, resolver, crate_types, uniffi, param_substs);
					}
					// References to the borrowed forms of well-known owned types (&str, &Script)
					// are taken as the owned type, which deref-coerces
					if let Some(owned) = well_known_borrowed_form(&resolved) {
						return Some(ArgConv::Ref(owned_form_conv(owned)));
					}
					// References to mapped objects can be passed by borrowing the wrapped native
					// object directly, without requiring the native type be clonable.
					if uniffi.option_held.contains(&resolved) {
						return Some(ArgConv::Ref(FieldConv::TakeableObj(resolved)));
					}
					if let Some((shared_instantiation, _)) = uniffi.objects.get(&resolved) {
						if well_known_custom_type(&resolved).is_none() {
							if let Some(instantiation) = shared_instantiation.as_ref().filter(|_| value_inst_ty(&resolved).is_none()) {
								let held_in = uniffi.held_in.get(&resolved).cloned();
								return Some(ArgConv::Ref(FieldConv::SharedObj(resolved, instantiation.clone(), held_in)));
							} else {
								let cow = uniffi.cow_objects.contains(&resolved);
								return Some(ArgConv::Ref(FieldConv::Obj(resolved, cow)));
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
					if !subst.by_value_arg() { return None; }
					return Some(ArgConv::Param(subst.clone()));
				}
			}
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
				// A context taken by value (eg OffersMessageFlow::new's) is a clone of the global one
				if is_secp_ctx_path(&resolved) {
					return Some(ArgConv::SkipSecp(true));
				}
				if uniffi.consumable.contains(&resolved) {
					let (instantiation, ident) = match uniffi.objects.get(&resolved) {
						Some((Some(instantiation), ident)) => (instantiation.clone(), format!("{}", ident)),
						_ => unreachable!("consumable types are mapped generic objects"),
					};
					return Some(ArgConv::Consume(resolved, ident, instantiation));
				}
				// Option<&T>: the Option-al owned value is converted into a temporary
				if resolved == "Option" {
					if let Some(syn::Type::Reference(r)) = first_type_arg(&p.path) {
						// Option<&[T]> and Option<&[&T]> (eg find_route's first hops), like the
						// same arguments of trait methods (see TraitArgConv::OptRefSlice)
						if let (syn::Type::Slice(s), true) = (&*r.elem, r.mutability.is_none()) {
							let (elem, elem_refs) = match &*s.elem {
								syn::Type::Reference(elem_r) if elem_r.mutability.is_none() => (&*elem_r.elem, true),
								syn::Type::Reference(_) => return None,
								elem => (elem, false),
							};
							let inner = map_field_ty(elem, resolver, crate_types, uniffi, true)?;
							if inner.ret_only() || inner.contains_by_ref() { return None; }
							return Some(ArgConv::OptRefSlice(inner, elem_refs));
						}
						if r.mutability.is_none() {
							let inner = map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?;
							if inner.ret_only() || inner.contains_by_ref() { return None; }
							return Some(ArgConv::OptRef(inner));
						} else if is_u8_slice(&r.elem, resolver) {
							// `Option<&mut [u8]>`: an optional buffer modified in place
							return Some(ArgConv::InOutBytes(true));
						}
					}
				}
				// Vec<&Obj> where Obj is a shared (Arc-held, unlocked) mapped object
				if resolved == "Vec" {
					if let Some(syn::Type::Reference(r)) = first_type_arg(&p.path) {
						if let syn::Type::Path(elem_p) = &*r.elem {
							if r.mutability.is_none() && elem_p.qself.is_none() {
								if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path) {
									if let Some((Some(instantiation), _)) = uniffi.objects.get(&elem_resolved) {
										if !uniffi.held_in.contains_key(&elem_resolved) && !uniffi.consumable.contains(&elem_resolved) &&
												value_inst_ty(&elem_resolved).is_none() {
											return Some(ArgConv::VecRef(FieldConv::SharedObj(elem_resolved, instantiation.clone(), None)));
										}
									}
								}
							}
						}
					}
				}
			}
			// Option<P> where P is an in-scope generic parameter
			if resolver.maybe_resolve_path(&p.path).as_deref() == Some("Option") {
				if let Some(syn::Type::Path(inner_p)) = first_type_arg(&p.path) {
					if let Some(inner_ident) = inner_p.path.get_ident() {
						if let Some(subst) = param_substs.get(&format!("{}", inner_ident)) {
							if !subst.by_value_arg() { return None; }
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
			// works whenever all the struct's fields are public; option-held objects are
			// moved out of their wrappers instead, as are those in a Vec or an Option (eg
			// Sleeper::new's Futures), and non-Clone objects held inside a lock wrapper (see
			// HeldIn::owned; eg the ProbabilisticScorer a CombinedScorer is built from)
			fn moves_only(conv: &FieldConv) -> bool {
				match conv {
					FieldConv::TakeableObj(_) => true,
					FieldConv::SharedObj(_, _, Some(held_in)) => !held_in.clonable,
					FieldConv::List(inner)|FieldConv::Opt(inner) => moves_only(inner),
					_ => false,
				}
			}
			if let Some(conv) = map_field_ty(ty, resolver, crate_types, uniffi, false).filter(|conv| moves_only(conv)) {
				return Some(ArgConv::Owned(conv));
			}
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
				let resolved = uniffi.instantiation_obj(&p.path, &resolved, resolver).unwrap_or(resolved);
				if uniffi.option_held.contains(&resolved) {
					return Some(ArgConv::Owned(FieldConv::TakeableObj(resolved)));
				}
				if let Some((None, _)) = uniffi.objects.get(&resolved) {
					if let Some(fields) = uniffi.value_fields.get(&resolved) {
						return Some(ArgConv::OwnedRebuild(resolved, fields.clone()));
					}
				}
				// ... as are the elements of a Vec or an Option of such objects
				if resolved == "Vec" || resolved == "Option" {
					if let Some(syn::Type::Path(elem_p)) = first_type_arg(&p.path) {
						if let Some(elem_resolved) = resolver.maybe_resolve_path(&elem_p.path).filter(|_| elem_p.qself.is_none()) {
							if let (Some((None, _)), false) = (uniffi.objects.get(&elem_resolved), uniffi.option_held.contains(&elem_resolved)) {
								if let Some(fields) = uniffi.value_fields.get(&elem_resolved) {
									return Some(ArgConv::OwnedRebuildIn(elem_resolved, fields.clone(), resolved == "Vec"));
								}
							}
						}
					}
				}
			}
			None
		},
		_ => Some(ArgConv::Owned(map_field_ty(ty, resolver, crate_types, uniffi, true)?)),
	}
}

/// Returns true if the given type is `[u8]`
fn is_u8_slice(ty: &syn::Type, resolver: &ImportResolver) -> bool {
	match ty {
		syn::Type::Slice(s) => match &*s.elem {
			syn::Type::Path(p) => p.qself.is_none() && resolver.maybe_resolve_path(&p.path).as_deref() == Some("u8"),
			_ => false,
		},
		_ => false,
	}
}

/// How a function with in-out buffer arguments (see ArgConv::InOutBytes) returns: the buffers,
/// as the native function left them, follow its own return value in a tuple Record (see
/// UniffiTypes::tuples), or are returned as they are if the function returns nothing else and
/// there is only one. A `Result`-returning function still raises its error, in which case
/// the buffers (which the native function may have left half-modified) are not returned.
struct InOutRet {
	/// The uniffi type of the (non-error) return value
	ok_ty: String,
	/// The conversion of the native function's own (non-error) return value, if it has one
	ok_conv: Option<FieldConv>,
	/// The names of the buffer arguments, in order
	bufs: Vec<String>,
	/// The name of the tuple Record returned, if any
	tuple: Option<String>,
}
impl InOutRet {
	/// The (non-error) value to return, given the expression of the native function's own
	/// (non-error) return value
	fn ok_expr(&self, expr: &str) -> String {
		let mut values: Vec<String> = self.ok_conv.iter().map(|conv| conv.to_owned_expr(expr)).collect();
		values.extend(self.bufs.iter().map(|buf| format!("inout_{}", buf)));
		match &self.tuple {
			Some(name) => format!("crate::tuples::{} {{ {} }}", name, values.iter().enumerate()
				.map(|(idx, value)| format!("{}: {}", tuple_field_name(idx), value)).collect::<Vec<_>>().join(", ")),
			None => values.pop().expect("there is at least one buffer"),
		}
	}
}

/// Works out how a function with the given arguments and return value returns its in-out
/// buffers (see InOutRet): Ok(None) if it has none, or the reason it cannot be mapped.
fn map_inout_ret(args: &[(String, ArgConv)], ret: &RetKind, uniffi: &UniffiTypes) -> Result<Option<InOutRet>, String> {
	let mut bufs = Vec::new();
	let mut elems = Vec::new();
	for (name, conv) in args.iter() {
		if let ArgConv::InOutBytes(optional) = conv {
			bufs.push(name.clone());
			elems.push(if *optional { FieldConv::Opt(Box::new(FieldConv::Bytes)) } else { FieldConv::Bytes });
		}
	}
	if bufs.is_empty() { return Ok(None); }
	let ok_conv = match if let RetKind::ResultOk(inner, _) = ret { &**inner } else { ret } {
		RetKind::Unit => None,
		RetKind::Owned(conv) => Some(conv.clone()),
		_ => return Err("returns a reference, while its in-out buffer arguments must be returned by value alongside it".to_owned()),
	};
	if let Some(conv) = &ok_conv { elems.insert(0, conv.clone()); }
	let (ok_ty, tuple) = if elems.len() == 1 {
		(elems[0].uniffi_ty(), None)
	} else {
		let name = format!("Tuple{}", elems.iter().map(|elem| elem.name_token()).collect::<String>());
		uniffi.tuples.borrow_mut().entry(name.clone()).or_insert_with(|| elems.iter().map(|elem| elem.uniffi_ty()).collect());
		(format!("crate::tuples::{}", name), Some(name))
	};
	Ok(Some(InOutRet { ok_ty, ok_conv, bufs, tuple }))
}

impl TraitArgConv {
	/// Returns true if this conversion involves the given trait's TraitObj (see FieldConv)
	fn contains_trait_obj(&self, trait_path: &str) -> bool {
		match self {
			TraitArgConv::Owned(c)|TraitArgConv::Ref(c)|TraitArgConv::RefSlice(c)|TraitArgConv::RefSliceOfRefs(c)|
			TraitArgConv::OptRef(c)|TraitArgConv::OptRefSlice(c, _) => c.contains_trait_obj_of(trait_path),
			_ => false,
		}
	}
	/// Returns a copy with the given trait's TraitObj conversions replaced (see FieldConv)
	fn subst_trait_obj(&self, trait_path: &str, replacement: &FieldConv) -> TraitArgConv {
		match self {
			TraitArgConv::Owned(c) => TraitArgConv::Owned(c.subst_trait_obj(trait_path, replacement)),
			TraitArgConv::Ref(c) => TraitArgConv::Ref(c.subst_trait_obj(trait_path, replacement)),
			TraitArgConv::RefSlice(c) => TraitArgConv::RefSlice(c.subst_trait_obj(trait_path, replacement)),
			TraitArgConv::RefSliceOfRefs(c) => TraitArgConv::RefSliceOfRefs(c.subst_trait_obj(trait_path, replacement)),
			TraitArgConv::OptRef(c) => TraitArgConv::OptRef(c.subst_trait_obj(trait_path, replacement)),
			TraitArgConv::OptRefSlice(c, refs) => TraitArgConv::OptRefSlice(c.subst_trait_obj(trait_path, replacement), *refs),
			other => other.clone(),
		}
	}
}
impl TraitRet {
	/// Returns true if this return conversion involves the given trait's TraitObj (nested in a
	/// Plain/Result conversion; the bare TraitObj return is handled separately)
	fn contains_trait_obj(&self, trait_path: &str) -> bool {
		match self {
			TraitRet::Plain(c) => c.contains_trait_obj_of(trait_path),
			TraitRet::ResultRet(Some(c), _) => c.contains_trait_obj_of(trait_path),
			_ => false,
		}
	}
	/// Returns a copy with the given trait's TraitObj conversions replaced (see FieldConv)
	fn subst_trait_obj(&self, trait_path: &str, replacement: &FieldConv) -> TraitRet {
		match self {
			TraitRet::Plain(c) => TraitRet::Plain(c.subst_trait_obj(trait_path, replacement)),
			TraitRet::ResultRet(Some(c), err) => TraitRet::ResultRet(Some(c.subst_trait_obj(trait_path, replacement)), err.clone()),
			other => other.clone(),
		}
	}
}

/// Describes how a native trait-method argument is mapped into a uniffi-exportable type. Note
/// that this is the opposite direction from ArgConv: the native side calls into a
/// (possibly-foreign) trait implementation, so arguments are converted native-to-uniffi.
#[derive(Clone)]
enum TraitArgConv {
	/// The native trait method receives the type by value
	Owned(FieldConv),
	/// The native trait method receives a reference to the type
	Ref(FieldConv),
	/// The native trait method receives a slice of the type
	RefSlice(FieldConv),
	/// The native trait method receives a slice of references to the type
	RefSliceOfRefs(FieldConv),
	/// The native trait method receives a reference to the borrowed form of a well-known owned
	/// type (&str, &Script), passed to the implementation as the owned type (the conversion of
	/// which is given) - the second string is the borrowed type's path.
	RefBorrowed(FieldConv, String),
	/// The native trait method receives an Option of a reference to the type
	OptRef(FieldConv),
	/// The native trait method receives an Option of a slice of the type (of references to the
	/// type, if the bool is set)
	OptRefSlice(FieldConv, bool),
	/// The native trait method receives a secp256k1 context, which is not passed to the
	/// (possibly-foreign) implementation at all. Contains the native type to print in
	/// signatures.
	SkipSecp(String),
	/// The native trait method receives a `&mut R` reader (`R` bounded by a well-known reader
	/// trait, or a local trait with one as a supertrait, eg CustomMessageReader::read's
	/// buffer), whose remaining contents are read into a byte Vec for the uniffi side. Contains
	/// the drain expression (see well_known_reader_drain).
	ReadBuf(String),
	/// The native trait method is generic over this argument's type, converted per the
	/// parameter's substitution. Note that methods with such arguments prevent generating an
	/// adapter for the trait (the native-to-uniffi direction would require wrapping a native
	/// implementation in a uniffi one), leaving the trait usable only via objects' native
	/// implementations. Contains the substitution and the parameter's name.
	Param(ParamSubst, String),
	/// The native trait method receives a reference to a lifetime-bound type which has no other
	/// mapping (eg ScoreLookUp::channel_penalty_msat's `&CandidateRouteHop`). Whatever the value
	/// borrows from is not ours to keep alive, so it cannot be handed to the implementation as
	/// an object: the implementation instead receives a Record of what the type's accessors
	/// return (see UniffiTypes::snapshots), copied out for the call. The conversion is one-way -
	/// no native value can be built from the Record - so methods taking one cannot be called on
	/// native implementations from the uniffi side. Contains the type's path.
	Snapshot(String),
}

impl TraitArgConv {
	/// The uniffi-exportable Rust type of the argument
	fn uniffi_ty(&self) -> String {
		match self {
			TraitArgConv::Owned(conv)|TraitArgConv::Ref(conv) => conv.uniffi_ty(),
			TraitArgConv::RefSlice(conv)|TraitArgConv::RefSliceOfRefs(conv) =>
				format!("Vec<{}>", conv.uniffi_ty()),
			TraitArgConv::RefBorrowed(conv, _) => conv.uniffi_ty(),
			TraitArgConv::OptRef(conv) => format!("Option<{}>", conv.uniffi_ty()),
			TraitArgConv::OptRefSlice(conv, _) => format!("Option<Vec<{}>>", conv.uniffi_ty()),
			TraitArgConv::ReadBuf(_) => "Vec<u8>".to_owned(),
			TraitArgConv::SkipSecp(_) => unreachable!("skipped arguments have no uniffi type"),
			TraitArgConv::Param(subst, _) => subst.arg_uniffi_ty(),
			TraitArgConv::Snapshot(path) => format!("crate::{}", path),
		}
	}
	/// The native Rust type of the argument, printed with full paths
	fn native_ty(&self) -> String {
		match self {
			TraitArgConv::Owned(conv) => conv.native_ty(),
			TraitArgConv::Ref(conv) => format!("&{}", conv.native_ty()),
			TraitArgConv::RefSlice(conv) => format!("&[{}]", conv.native_ty()),
			TraitArgConv::RefSliceOfRefs(conv) => format!("&[&{}]", conv.native_ty()),
			TraitArgConv::RefBorrowed(_, borrowed) => format!("&{}", borrowed),
			TraitArgConv::OptRef(conv) => format!("Option<&{}>", conv.native_ty()),
			TraitArgConv::OptRefSlice(conv, elem_refs) => {
				if *elem_refs {
					format!("Option<&[&{}]>", conv.native_ty())
				} else {
					format!("Option<&[{}]>", conv.native_ty())
				}
			},
			TraitArgConv::ReadBuf(_) => "&mut R".to_owned(),
			TraitArgConv::SkipSecp(ty) => ty.clone(),
			// (Only printed where the method keeps its generics: by the trait's dispatch enum)
			TraitArgConv::Param(_, param) => param.clone(),
			TraitArgConv::Snapshot(path) => format!("&{}", path),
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
			TraitArgConv::RefBorrowed(_, _) => format!("{}.to_owned()", expr),
			TraitArgConv::OptRef(conv) =>
				format!("{}.map(|inner_val| {})", expr, conv.conv_expr("inner_val")),
			TraitArgConv::OptRefSlice(conv, elem_refs) => {
				let inner = if *elem_refs { conv.conv_expr("(*inner_val)") } else { conv.conv_expr("inner_val") };
				format!("{}.map(|slice_val| slice_val.iter().map(|inner_val| {}).collect())", expr, inner)
			},
			// (The drain's methods resolve through the adapter method's reader bound)
			TraitArgConv::ReadBuf(drain) =>
				format!("{{ let mut buf = Vec::new(); let _ = {}; buf }}", drain.replace("{r}", expr)),
			TraitArgConv::SkipSecp(_) => unreachable!("skipped arguments are not passed through"),
			TraitArgConv::Param(_, _) => unreachable!("adapters are not generated for param-generic methods"),
			TraitArgConv::Snapshot(path) => format!("crate::{}::from_native({})", path, expr),
		}
	}
}

/// The accessors of a lifetime-bound type which make up its snapshot Record (see
/// TraitArgConv::Snapshot): the public, exported, argument-less, non-generic `&self` methods of
/// its inherent impls whose return value maps, with that mapping.
fn snapshot_getters<'a>(path: &str, crate_types: &CrateTypes<'a>, uniffi: &UniffiTypes) -> Vec<(&'a syn::ImplItemMethod, RetKind)> {
	let libast: &'a FullLibraryAST = crate_types.lib_ast;
	let (module, ident) = split_type_path(path);
	let items = match libast.modules.get(module) { Some(astmod) => &astmod.items, None => return Vec::new() };
	let orig_crate = module.splitn(2, "::").next().unwrap();
	let resolver = ImportResolver::new(orig_crate, libast, module, items);
	let mut res = Vec::new();
	for item in items.iter() {
		let i = if let syn::Item::Impl(i) = item { i } else { continue; };
		if i.trait_.is_some() || i.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Lifetime(_))) { continue; }
		match &*i.self_ty {
			syn::Type::Path(self_p) if self_p.path.segments.last().map(|seg| seg.ident == ident).unwrap_or(false) => {},
			_ => continue,
		}
		for impl_item in i.items.iter() {
			let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
			if let syn::Visibility::Public(_) = m.vis {} else { continue; }
			if export_status(&m.attrs) != ExportStatus::Export { continue; }
			if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || !m.sig.generics.params.is_empty() { continue; }
			if m.sig.inputs.len() != 1 || receiver_of(&m.sig.inputs[0]) != Some((true, false)) { continue; }
			match map_ret_ty_intern(match &m.sig.output { syn::ReturnType::Type(_, ty) => &**ty, syn::ReturnType::Default => continue },
					&resolver, crate_types, uniffi, false) {
				Some(RetKind::Unit)|None => continue,
				Some(ret) => res.push((m, ret)),
			}
		}
	}
	res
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
					let resolved = resolver.maybe_resolve_path(&p.path)?;
					if is_secp_ctx_path(&resolved) {
						let ctx_ty = if let Some(syn::Type::Path(arg_p)) = first_type_arg(&p.path) {
							// Concrete context markers (eg All) must be printed fully-qualified,
							// while method generic parameters are printed as-is.
							match resolver.maybe_resolve_path(&arg_p.path) {
								Some(arg_resolved) => {
									let marker = arg_resolved.rsplitn(2, "::").next().unwrap().to_owned();
									format!("bitcoin::secp256k1::{}", marker)
								},
								None => format!("{}", arg_p.path.segments.last().unwrap().ident),
							}
						} else { "bitcoin::secp256k1::All".to_owned() };
						return Some(TraitArgConv::SkipSecp(format!("&bitcoin::secp256k1::Secp256k1<{}>", ctx_ty)));
					}
					// References to non-path type aliases (eg &TransactionData, an alias of
					// [(usize, &Transaction)]) map as references to the aliased type
					if let Some(aliased) = crate_types.type_aliases.get(&resolved) {
						let aliased_ref = syn::Type::Reference(syn::TypeReference {
							and_token: r.and_token, lifetime: r.lifetime.clone(), mutability: r.mutability,
							elem: Box::new(aliased.clone()),
						});
						return map_trait_arg_ty(&aliased_ref, resolver, crate_types, uniffi);
					}
					if let Some(owned) = well_known_borrowed_form(&resolved) {
						return Some(TraitArgConv::RefBorrowed(owned_form_conv(owned), resolved.clone()));
					}
					if let Some(conv) = map_field_ty(&r.elem, resolver, crate_types, uniffi, true) {
						return Some(TraitArgConv::Ref(conv));
					}
					// A lifetime-bound type without any other mapping is passed as a Record of
					// what its accessors return, if it has any (see TraitArgConv::Snapshot)
					if uniffi.snapshot_candidates.contains(&resolved) && !snapshot_getters(&resolved, crate_types, uniffi).is_empty() {
						uniffi.snapshots.borrow_mut().insert(resolved.clone());
						return Some(TraitArgConv::Snapshot(resolved));
					}
					None
				},
				_ => Some(TraitArgConv::Ref(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?)),
			}
		},
		syn::Type::Path(p) if p.qself.is_none() &&
				resolver.maybe_resolve_path(&p.path).as_deref() == Some("Option") => {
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
#[derive(Clone)]
enum TraitRet {
	/// The native trait method returns nothing (or the unit type)
	Unit,
	/// The native trait method returns the type by value
	Plain(FieldConv),
	/// The native trait method returns a Result, exposed as described by the TraitErrConv: a
	/// Result raising the native error's own type (or the mirror of a unit or string error).
	ResultRet(Option<FieldConv>, TraitErrConv),
}

/// Describes how the error returned by a (possibly-foreign) trait implementation is converted
/// into the native error type a trait method requires, and vice versa for objects' native
/// implementations.
#[derive(Clone)]
enum TraitErrConv {
	/// The native error type is mapped as a uniffi enum (a mirrored enum, a mirrored struct or
	/// a tabulated enum), which the uniffi trait returns directly: foreign implementations
	/// raise the native error's own type. (uniffi callback interfaces can only raise enum
	/// errors, never objects.)
	Typed(FieldConv),
	/// The native error is the unit type, carrying no information: the uniffi trait raises
	/// crate::UnitError (the mirror of `()`, see lib.rs), so that failure can no more be
	/// ignored than a native Result can.
	Unit,
	/// The native error is a `&'static str` (true; Router::find_route) or a `String` (false):
	/// the uniffi trait returns crate::StrError carrying the message, which is interned (see
	/// lib.rs's intern_static_str) to produce a static str.
	Str(bool),
}

impl TraitErrConv {
	/// The uniffi-exportable error type
	fn uniffi_ty(&self) -> String {
		match self {
			TraitErrConv::Typed(conv) => conv.uniffi_ty(),
			TraitErrConv::Str(_) => "crate::StrError".to_owned(),
			TraitErrConv::Unit => "crate::UnitError".to_owned(),
		}
	}
	/// The native error type
	fn native_ty(&self) -> String {
		match self {
			TraitErrConv::Typed(conv) => conv.native_ty(),
			TraitErrConv::Unit => "()".to_owned(),
			TraitErrConv::Str(true) => "&'static str".to_owned(),
			TraitErrConv::Str(false) => "String".to_owned(),
		}
	}
	/// A match arm converting the uniffi error `e` (returned by a possibly-foreign
	/// implementation) into the native error
	fn to_native_arm(&self) -> String {
		match self {
			TraitErrConv::Typed(conv) => format!("Err(e) => Err({}),", conv.from_conv_expr("e")),
			TraitErrConv::Str(true) => "Err(crate::StrError::Str { msg }) => Err(crate::intern_static_str(msg)),".to_owned(),
			TraitErrConv::Str(false) => "Err(crate::StrError::Str { msg }) => Err(msg),".to_owned(),
			TraitErrConv::Unit => "Err(crate::UnitError::Unit) => Err(()),".to_owned(),
		}
	}
	/// A match arm converting the native error `e` (returned by an object's native
	/// implementation) into the uniffi error
	fn from_native_arm(&self) -> String {
		match self {
			TraitErrConv::Typed(conv) => format!("Err(e) => Err({}),", conv.to_owned_expr("e")),
			TraitErrConv::Str(_) => "Err(e) => Err(crate::StrError::Str { msg: e.to_owned() }),".to_owned(),
			TraitErrConv::Unit => "Err(()) => Err(crate::UnitError::Unit),".to_owned(),
		}
	}
}

impl TraitRet {
	/// The uniffi-exportable Rust return type (None for no return value)
	fn uniffi_ty(&self) -> Option<String> {
		match self {
			TraitRet::Unit => None,
			TraitRet::Plain(conv) => Some(conv.uniffi_ty()),
			TraitRet::ResultRet(ok, err) =>
				Some(format!("Result<{}, {}>", ok.as_ref().map(|c| c.uniffi_ty()).unwrap_or_else(|| "()".to_owned()), err.uniffi_ty())),
		}
	}
	/// The native Rust return type (None for no return value)
	fn native_ty(&self) -> Option<String> {
		match self {
			TraitRet::Unit => None,
			TraitRet::Plain(conv) => Some(conv.native_ty()),
			TraitRet::ResultRet(ok, err) =>
				Some(format!("Result<{}, {}>", ok.as_ref().map(|c| c.native_ty()).unwrap_or_else(|| "()".to_owned()), err.native_ty())),
		}
	}
}

/// Returns true if the given conversion maps a type usable as the error of a uniffi callback
/// interface method (which must be a uniffi enum: uniffi cannot lift objects as errors).
fn is_enum_error_conv(conv: &FieldConv) -> bool {
	match conv {
		FieldConv::UnitEnum(_)|FieldConv::MirrorStruct(_)|FieldConv::TabulatedEnum(_, _) => true,
		FieldConv::MirrorEnum(_, borrowing) => !borrowing,
		_ => false,
	}
}

/// Decides, for every mapped trait, which of its provided (default-bodied) methods are part of
/// the uniffi trait (see MappedTrait::hidden_provided for the rest). Runs once every trait and
/// type is decided, so that the outcome does not depend on the order they were decided in.
///
/// uniffi traits cannot carry default method bodies, so there is one rule for all of them: a
/// provided method whose signature maps is a regular method of the uniffi trait - callable on
/// any implementation, forwarded to the native implementation (override or default) by objects
/// implementing the trait natively, and required of foreign implementations, which get the
/// native default by calling the method's `{trait}_{method}_default` function (see
/// write_provided_default_fn). A provided method whose signature does not map stays hidden
/// (every implementation then uses the native default), which never costs the trait its
/// mapping.
fn decide_provided_methods<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, uniffi: &mut UniffiTypes<'a>) {
	let mut decisions: Vec<(String, HashMap<(usize, String), String>)> = Vec::new();
	for (trait_path, mt) in uniffi.traits.iter() {
		// The names taken in the flattened uniffi trait: required methods (of the whole chain)
		// and injected ones come first
		let mut names: HashSet<String> = HashSet::new();
		if mt.foreign_implementable {
			if mt.has_eq { names.insert("eq".to_owned()); }
			if mt.has_hash { names.insert("hash".to_owned()); }
			if mt.has_writeable { names.insert("write".to_owned()); }
		}
		for (_, _, chain_t) in mt.chain.iter() {
			for item in chain_t.items.iter() {
				if let syn::TraitItem::Method(m) = item {
					if m.default.is_none() { names.insert(format!("{}", m.sig.ident)); }
				}
			}
		}
		let mut hidden = HashMap::new();
		for (chain_idx, (_, chain_module, chain_t)) in mt.chain.iter().enumerate() {
			let chain_items = &ast_storage.modules.get(chain_module).unwrap().items;
			let chain_crate = chain_module.splitn(2, "::").next().unwrap();
			let chain_resolver = ImportResolver::new(chain_crate, ast_storage, chain_module, chain_items);
			for item in chain_t.items.iter() {
				let m = if let syn::TraitItem::Method(m) = item { m } else { continue; };
				if m.default.is_none() { continue; }
				let name = format!("{}", m.sig.ident);
				let reason = if export_status(&m.attrs) != ExportStatus::Export {
					// (Not part of the API exported to bindings at all, and so not reported)
					Some(String::new())
				} else {
					match map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, uniffi) {
						None => Some(format!("is a provided method whose signature has no mapping (`{}`), so it stays hidden: foreign implementations get the native default", src_str(&m.sig))),
						// (A method generic over a substituted parameter could not be passed on
						// to foreign implementations, see TraitArgConv::Param)
						Some((_, _, _, true, _)) if mt.has_adapter =>
							Some(format!("is a provided method generic over `{}`, which cannot be passed on to foreign implementations, so it stays hidden: every implementation uses the native default", src_str(&m.sig.generics.params))),
						Some(_) if names.contains(&name) =>
							Some(format!("is a provided method whose name another method of the flattened `{}` interface already has, so it stays hidden: foreign implementations get the native default", path_ident(trait_path))),
						Some(_) => None,
					}
				};
				match reason {
					Some(reason) => { hidden.insert((chain_idx, name), reason); },
					None => { names.insert(name); },
				}
			}
		}
		decisions.push((trait_path.clone(), hidden));
	}
	// Report what stays hidden: as decided for the trait declaring the method itself where that
	// is mapped, else as decided for the (alphabetically first) trait it is flattened into
	decisions.sort_by(|a, b| a.0.cmp(&b.0));
	let mut reported: HashSet<(String, String)> = HashSet::new();
	for own in [true, false] {
		for (trait_path, hidden) in decisions.iter() {
			let mt = uniffi.traits.get(trait_path).unwrap();
			let mut entries: Vec<(&(usize, String), &String)> = hidden.iter().collect();
			entries.sort();
			for ((chain_idx, name), reason) in entries {
				if reason.is_empty() { continue; }
				let (chain_path, chain_module, chain_t) = &mt.chain[*chain_idx];
				if (chain_path == trait_path) != own { continue; }
				if !own && uniffi.traits.contains_key(chain_path) { continue; }
				let item = format!("{}::{}", chain_t.ident, name);
				if !reported.insert((chain_module.clone(), item.clone())) { continue; }
				let via = if own { String::new() } else { format!(" (as flattened into `{}`)", path_ident(trait_path)) };
				note_unmapped(chain_module, item, format!("{}{}", reason, via));
			}
		}
	}
	for (trait_path, hidden) in decisions {
		uniffi.traits.get_mut(&trait_path).unwrap().hidden_provided = hidden;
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
	// Methods generic over a single reader parameter (CustomMessageReader::read's
	// `R: LengthLimitedRead`) take the reader's remaining contents as a byte Vec
	let mut reader_param: Option<(String, String)> = None;
	let mut reader_generics = None;
	if sig.generics.params.len() == 1 && where_clause_trivial(&sig.generics) {
		if let syn::GenericParam::Type(tp) = &sig.generics.params[0] {
			if tp.bounds.len() == 1 {
				if let syn::TypeParamBound::Trait(tr) = &tp.bounds[0] {
					if let Some(bound) = resolver.maybe_resolve_path(&tr.path) {
						if let Some(drain) = reader_trait_drain(&bound, crate_types, 0) {
							reader_param = Some((format!("{}", tp.ident), drain.to_owned()));
							reader_generics = Some(format!("<{}: {}>", tp.ident, bound));
						}
					}
				}
			}
		}
	}
	let generics_str = if let Some(reader_generics) = reader_generics {
		reader_generics
	} else {
		match secp_only_generics(&sig.generics, resolver) {
			Some(generics_str) if where_clause_trivial(&sig.generics) => generics_str,
			_ => {
				match resolve_generic_params(&sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), false) {
					Some(substs) => {
						// (Trait methods generic over a lock wrapper's dispatch enum are not
						// supported)
						if substs.iter().any(|(_, subst)| matches!(subst, ParamSubst::Dispatch(_))) { return None; }
						method_substs = substs.into_iter().collect();
						String::new()
					},
					None => return None,
				}
			},
		}
	};

	let mut have_receiver = false;
	let mut mut_self = false;
	let mut args = Vec::new();
	for inp in sig.inputs.iter() {
		if let Some((by_ref, mutable)) = receiver_of(inp) {
			// &mut self methods are mapped as &self on the uniffi side (foreign objects
			// handle their own synchronization), with the adapter keeping the native
			// signature - mirroring the C bindings' *mut c_void this_arg.
			if !by_ref { return None; }
			mut_self = mutable;
			have_receiver = true;
			continue;
		}
		match inp {
			syn::FnArg::Receiver(_) => unreachable!(),
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return None; };
				let arg_ty = subst_assoc(&arg.ty, assoc_substs);
				if let syn::Type::Path(p) = &arg_ty {
					if let Some(ident) = p.path.get_ident() {
						if let Some(subst) = method_substs.get(&format!("{}", ident)) {
							args.push((arg_name, TraitArgConv::Param(subst.clone(), format!("{}", ident))));
							continue;
						}
					}
				}
				if let (Some((reader_ident, drain)), syn::Type::Reference(r)) = (&reader_param, &arg_ty) {
					if let syn::Type::Path(p) = &*r.elem {
						if r.mutability.is_some() && p.path.get_ident().map(|id| format!("{}", id) == *reader_ident).unwrap_or(false) {
							args.push((arg_name, TraitArgConv::ReadBuf(drain.clone())));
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
			// (Associated types projected to a trait's handle, eg what
			// SignerProvider::derive_channel_signer returns, map as that handle's object)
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
							if resolver.maybe_resolve_path(&p.path).as_deref() == Some("Result") {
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
						// error types mapped as uniffi enums (see TraitErrConv), or ones
						// constructible from nothing or a message.
						if let syn::Type::Tuple(tup) = err_ty {
							if tup.elems.is_empty() {
								return Some((args, TraitRet::ResultRet(ok, TraitErrConv::Unit), generics_str, uses_param, mut_self));
							}
						}
						// &'static str errors (used by Router under cfg=c_bindings) intern the
						// (rare, small) error message
						if let syn::Type::Reference(err_r) = err_ty {
							if err_r.mutability.is_none() && is_str_path(&err_r.elem, resolver) {
								return Some((args, TraitRet::ResultRet(ok, TraitErrConv::Str(true)), generics_str, uses_param, mut_self));
							}
						}
						if let syn::Type::Path(err_p) = err_ty {
							match resolver.maybe_resolve_path(&err_p.path).as_deref() {
								Some("String")|Some("alloc::string::String")|Some("std::string::String") =>
									return Some((args, TraitRet::ResultRet(ok, TraitErrConv::Str(false)), generics_str, uses_param, mut_self)),
								_ => {},
							}
						}
						let err_conv = map_field_ty(err_ty, resolver, crate_types, uniffi, false)?;
						if !is_enum_error_conv(&err_conv) { return None; }
						TraitRet::ResultRet(ok, TraitErrConv::Typed(err_conv))
					} else {
						TraitRet::Plain(map_field_ty(ty, resolver, crate_types, uniffi, true).filter(|c| !c.ret_only() && !c.contains_by_ref())?)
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
fn resolve_trait_chain<'a>(path: &str, module: &str, t: &'a syn::ItemTrait, ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) -> Option<(Vec<(String, String, &'a syn::ItemTrait)>, bool, bool, bool, bool)> {
	fn walk_chain<'a>(path: &str, module: &str, t: &'a syn::ItemTrait, ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, chain: &mut Vec<(String, String, &'a syn::ItemTrait)>, flags: &mut (bool, bool, bool, bool), visiting: &mut HashSet<String>, is_root: bool) -> bool {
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
			// (Associated types of chain members, eg CustomMessageReader::CustomMessage, are
			// projected like the root's)
			if t.items.iter().any(|item| match item { syn::TraitItem::Method(_)|syn::TraitItem::Type(_) => false, _ => true }) {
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
								let resolved = match resolver.maybe_resolve_path(&supertrait.path) {
									Some(resolved) => resolved,
									None => return false,
								};
								// Serialization supertraits (the custom message traits) are
								// satisfied by injecting a `write` method, implemented natively
								// by the adapter
								if resolved == SER_WRITEABLE { flags.3 = true; continue; }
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
	let mut flags = (false, false, false, false);
	let mut visiting = HashSet::new();
	if !walk_chain(path, module, t, ast_storage, crate_types, &mut chain, &mut flags, &mut visiting, true) {
		return None;
	}
	Some((chain, flags.0, flags.1, flags.2, flags.3))
}

/// Describes how a native function return value is mapped into a uniffi-exportable type.
#[derive(Clone)]
enum RetKind {
	/// The native function returns nothing (or the unit type)
	Unit,
	/// The native function returns the type by value
	Owned(FieldConv),
	/// The native function returns a reference, which we clone out of
	RefClone(FieldConv),
	/// The native function returns a reference to the borrowed form of a well-known owned type
	/// (&str, &Script), converted to the owned type (with the given conversion) via ToOwned
	RefToOwned(FieldConv),
	/// The native function returns a slice, whose elements are cloned out
	RefSlice(FieldConv),
	/// The native function returns an Option of a reference, cloned out when present
	OptRef(FieldConv),
	/// The native function returns an `impl Iterator`, collected into a Vec. The bool indicates
	/// the items are references (cloned out) rather than owned.
	Iter(FieldConv, bool),
	/// The native function returns a Result with the given mapped ok type (never itself a
	/// ResultOk) and the given error mapping.
	ResultOk(Box<RetKind>, ErrRet),
}

/// Describes how the error of a native `Result`-returning function is exposed. Every error a
/// mapped function raises is the native error's own type (or the generated mirror of a
/// well-known external one, see well_known_tabulated_enum, or of the unit or string error,
/// see write_lib_common): a native `Result` is always a raising function, so that failure
/// can no more be ignored than natively, and functions whose error type is not mapped are
/// not exposed.
#[derive(Clone)]
enum ErrRet {
	/// The native error type is mapped (as an enum or an object), and returned as such: the
	/// function raises the native error's own type in foreign languages.
	Typed(FieldConv),
	/// The native error is a `&'static str` or `String` (eg `build_route_from_hops`), raised as
	/// `crate::StrError` carrying the message
	Str,
	/// The native error is the unit type, carrying no information, raised as `crate::UnitError`
	/// (whose only variant mirrors `()`).
	Unit,
}

impl ErrRet {
	/// The uniffi-exportable error type
	fn uniffi_ty(&self) -> String {
		match self {
			ErrRet::Typed(conv) => conv.uniffi_ty(),
			ErrRet::Str => "crate::StrError".to_owned(),
			ErrRet::Unit => "crate::UnitError".to_owned(),
		}
	}
	/// The pattern matching the native error, binding it as `e` where it carries anything
	fn pat(&self) -> &'static str {
		match self {
			ErrRet::Unit => "Err(())",
			_ => "Err(e)",
		}
	}
	/// An expression converting the native error `e` (as bound by `pat`) into the uniffi error
	fn conv_expr(&self, e: &str) -> String {
		match self {
			ErrRet::Typed(conv) => conv.to_owned_expr(e),
			ErrRet::Str => format!("crate::StrError::Str {{ msg: {}.to_owned() }}", e),
			ErrRet::Unit => "crate::UnitError::Unit".to_owned(),
		}
	}
	/// A match arm converting the native error into the uniffi error
	fn arm(&self) -> String {
		format!("{} => Err({}),", self.pat(), self.conv_expr("e"))
	}
}

/// Returns true if the given type is `str` (the referent of a `&'static str` error)
fn is_str_path(ty: &syn::Type, resolver: &ImportResolver) -> bool {
	if let syn::Type::Path(p) = ty {
		p.qself.is_none() && resolver.maybe_resolve_path(&p.path).as_deref() == Some("str")
	} else { false }
}

/// Returns true if the given conversion maps a type which exported functions can raise: a
/// mapped error enum (see is_enum_error_conv), a tabulated external error, or an object
/// (which, unlike callback interfaces, exported functions can raise).
fn is_fn_error_conv(conv: &FieldConv) -> bool {
	is_enum_error_conv(conv) || matches!(conv, FieldConv::Obj(_, _)|FieldConv::TabulatedEnum(_, _))
}

/// Maps the error type of a native `Result` return, or None if errors of this type cannot be
/// exposed (an unmapped type, eg an external crate's error type which is not tabulated)
fn map_err_ty(ty: &syn::Type, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<ErrRet> {
	match ty {
		syn::Type::Tuple(tup) if tup.elems.is_empty() => Some(ErrRet::Unit),
		syn::Type::Reference(r) if r.mutability.is_none() && is_str_path(&r.elem, resolver) => Some(ErrRet::Str),
		syn::Type::Path(p) if p.qself.is_none() => {
			match resolver.maybe_resolve_path(&p.path).as_deref() {
				Some("String")|Some("alloc::string::String")|Some("std::string::String") => return Some(ErrRet::Str),
				_ => {},
			}
			match map_field_ty(ty, resolver, crate_types, uniffi, false) {
				Some(conv) if is_fn_error_conv(&conv) => Some(ErrRet::Typed(conv)),
				_ => None,
			}
		},
		_ => None,
	}
}

/// The error mapping of a native deserialization (`DecodeError`) failure
fn decode_err_ret(crate_types: &CrateTypes, uniffi: &UniffiTypes) -> ErrRet {
	match map_resolved_simple(SER_DECODE_ERROR, crate_types, uniffi, false) {
		Some(conv) if is_fn_error_conv(&conv) => ErrRet::Typed(conv),
		_ => panic!("{} must be mapped as an error enum, as every read function raises it", SER_DECODE_ERROR),
	}
}

/// The error mapping of a native `FromStr` failure for the given type, or None if its error
/// type is not mapped (in which case `from_str` is not exposed)
fn fromstr_err_ret(native_path: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<ErrRet> {
	let err_ty = match uniffi.fromstr_impls.get(native_path) {
		Some(Some(err_ty)) => err_ty,
		Some(None) => {
			eprintln!("Not exposing from_str for {} as its error type cannot be resolved", native_path);
			return None;
		},
		None => return None,
	};
	// (Mapped like the error of any other function: unit and string errors included, eg
	// LSPSDateTime's `Err = ()`)
	let err = map_err_ty(err_ty, resolver, crate_types, uniffi);
	if err.is_none() {
		eprintln!("Not exposing from_str for {} as its error type {} is not mapped", native_path, src_str(err_ty));
	}
	err
}

impl RetKind {
	/// The uniffi-exportable Rust type of the return value, not accounting for Result-wrapping
	/// (None for Unit).
	fn uniffi_ok_ty(&self) -> Option<String> {
		match self {
			RetKind::Unit => None,
			RetKind::Owned(conv)|RetKind::RefClone(conv) => Some(conv.uniffi_ty()),
			RetKind::RefToOwned(conv) => Some(conv.uniffi_ty()),
			RetKind::RefSlice(conv) => Some(format!("Vec<{}>", conv.uniffi_ty())),
			RetKind::OptRef(conv) => Some(format!("Option<{}>", conv.uniffi_ty())),
			RetKind::Iter(conv, _) => Some(format!("Vec<{}>", conv.uniffi_ty())),
			RetKind::ResultOk(inner, _) => inner.uniffi_ok_ty(),
		}
	}
	/// The uniffi-exportable error type the function raises, if any
	fn err_ty(&self) -> Option<String> {
		match self {
			RetKind::ResultOk(_, err) => Some(err.uniffi_ty()),
			_ => None,
		}
	}
	/// Whether the native function returns a reference (or references) to mapped objects, which
	/// the mapped function hands out as copies (see FieldConv::holds_object): a method doing so
	/// returns part of its object's state natively, and a copy of it here.
	fn copies_objects_out(&self) -> bool {
		match self {
			RetKind::RefClone(conv)|RetKind::OptRef(conv)|RetKind::RefSlice(conv)|RetKind::Iter(conv, true) => conv.holds_object(),
			RetKind::Owned(conv)|RetKind::Iter(conv, false) => conv.holds_borrowed_object(),
			RetKind::ResultOk(inner, _) => inner.copies_objects_out(),
			RetKind::Unit|RetKind::RefToOwned(_) => false,
		}
	}
	/// An expression converting `expr` (the ok-path native return value, or a reference thereto
	/// for RefClone) into the mapped type. Not used for Unit.
	fn ok_conv_expr(&self, expr: &str) -> String {
		match self {
			RetKind::Unit => "()".to_owned(),
			RetKind::Owned(conv) => conv.to_owned_expr(expr),
			RetKind::RefClone(conv) => conv.conv_expr(expr),
			RetKind::RefToOwned(_) => format!("{}.to_owned()", expr),
			RetKind::RefSlice(conv) =>
				format!("{}.iter().map(|inner_val| {}).collect()", expr, conv.conv_expr("inner_val")),
			RetKind::OptRef(conv) =>
				format!("{}.map(|inner_val| {})", expr, conv.conv_expr("inner_val")),
			RetKind::Iter(conv, true) =>
				format!("{}.map(|inner_val| {}).collect()", expr, conv.conv_expr("inner_val")),
			RetKind::Iter(conv, false) =>
				format!("{}.map(|inner_val| {}).collect()", expr, conv.to_owned_expr("inner_val")),
			RetKind::ResultOk(inner, _) => inner.ok_conv_expr(expr),
		}
	}
	/// Writes the statements converting the native return value `ret` into the mapped return
	/// value (as the final expression of a function body). `ok_override` optionally overrides
	/// the conversion of the Ok value (used by constructors to wrap `Self`).
	fn write_ret_conv<W: Write>(&self, w: &mut W, indent: &str, ok_override: Option<&dyn Fn(&str) -> String>) {
		match self {
			RetKind::ResultOk(inner, err) => {
				let ok_expr = match (ok_override, &**inner) {
					(Some(f), _) => f("res"),
					(None, RetKind::Unit) => "()".to_owned(),
					(None, inner) => inner.ok_conv_expr("res"),
				};
				writeln!(w, "{}match ret {{", indent).unwrap();
				writeln!(w, "{}\tOk(res) => Ok({}),", indent, ok_expr).unwrap();
				writeln!(w, "{}\t{}", indent, err.arm()).unwrap();
				writeln!(w, "{}}}", indent).unwrap();
			},
			RetKind::Unit => writeln!(w, "{}ret", indent).unwrap(),
			_ => {
				let ok_expr = match ok_override {
					Some(f) => f("ret"),
					None => self.ok_conv_expr("ret"),
				};
				writeln!(w, "{}{}", indent, ok_expr).unwrap();
			},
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
				if p.qself.is_none() {
					if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
						if let Some(owned) = well_known_borrowed_form(&resolved) {
							return Some(RetKind::RefToOwned(owned_form_conv(owned)));
						}
					}
				}
			}
			Some(RetKind::RefClone(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?))
		},
		syn::Type::Path(p) => {
			if p.qself.is_some() { return None; }
			let resolved = resolver.maybe_resolve_path(&p.path)?;
			if resolved == "Result" {
				if !allow_result { return None; }
				let ok_ty = first_type_arg(&p.path)?;
				let inner = map_ret_ty_intern(ok_ty, resolver, crate_types, uniffi, false)?;
				let err = map_err_ty(nth_type_arg(&p.path, 1)?, resolver, crate_types, uniffi)?;
				return Some(RetKind::ResultOk(Box::new(inner), err));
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
		syn::Type::ImplTrait(it) => {
			// `impl Iterator<Item = T>` returns are collected into Vecs
			for bound in it.bounds.iter() {
				if let syn::TypeParamBound::Trait(tb) = bound {
					let seg = tb.path.segments.last().unwrap();
					if seg.ident != "Iterator" { continue; }
					if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
						for arg in args.args.iter() {
							if let syn::GenericArgument::Binding(b) = arg {
								if b.ident != "Item" { continue; }
								return match &b.ty {
									syn::Type::Reference(r) if r.mutability.is_none() =>
										Some(RetKind::Iter(map_field_ty(&r.elem, resolver, crate_types, uniffi, true)?, true)),
									syn::Type::Reference(_) => None,
									item => Some(RetKind::Iter(map_field_ty(item, resolver, crate_types, uniffi, false)?, false)),
								};
							}
						}
					}
				}
			}
			None
		},
		_ => Some(RetKind::Owned(map_field_ty(ty, resolver, crate_types, uniffi, false)?)),
	}
}

/// What is wrong with a builder-style method - one which takes `self` by value and returns
/// `Self`, plain or in a `Result` - of a type which is not `Clone`.
///
/// A uniffi object is a shared handle, so there is no moving the native value out of the object
/// a method is called on and handing back a new object: a builder-style method is mapped by
/// running it on a *copy* of the native value and storing what it returns back into the same
/// object (see write_native_method), which takes the type being `Clone`. Without a copy the
/// value would have to be taken out of the object for the call, and would be gone - leaving an
/// object which can no longer be used - if the method failed or panicked. Rather than generate
/// that (or quietly leave the method out), generation fails: the type is to derive `Clone`, or
/// the method to be marked as not exported to bindings.
const BUILDER_STYLE_NEEDS_CLONE: &str = "is a builder-style method (it takes `self` by value and returns `Self`) of a type which is not `Clone`";

/// The builder-style methods of mapped types which are not `Clone`, each as an error message
/// (see BUILDER_STYLE_NEEDS_CLONE): every exported inherent method taking `self` by value and
/// returning `Self` (or a `Result` of it) of a type exported as an object - with its value
/// held in whichever way - or as a view. Those marked as not exported to bindings are exempt.
/// This is checked on the crate as a whole, before
/// anything is written, so that every offender is reported at once and nothing is generated.
pub fn builder_style_offenders<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, uniffi: &UniffiTypes<'a>) -> Vec<String> {
	let mut offenders = std::collections::BTreeSet::new();
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(orig_crate, ast_storage, module, &astmod.items);
		for item in astmod.items.iter() {
			let i = if let syn::Item::Impl(i) = item { i } else { continue; };
			if i.trait_.is_some() || export_status(&i.attrs) != ExportStatus::Export { continue; }
			let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { continue; };
			let self_path = match resolver.maybe_resolve_path(&self_p.path) { Some(r) => r, None => continue };
			let self_ident = path_ident(&self_path).to_owned();
			// (Methods implemented outside of the type's own module are not mapped)
			if self_path != format!("{}::{}", module, self_ident) { continue; }
			let is_clone = |path: &str| crate_types.is_clonable(&format!("crate::{}", path));
			let clonable = if let Some(info) = uniffi.views.get(&self_path) {
				info.clonable
			} else if uniffi.objects.contains_key(&self_path) {
				is_clone(&self_path)
			} else if let Some(instantiations) = uniffi.instantiations.get(&self_path) {
				// (A generic struct exported as one object per instantiation)
				instantiations.iter().all(|(_, obj_path)| is_clone(obj_path))
			} else if crate_types.reverse_alias_map.get(&self_path).map(|aliases|
					aliases.iter().any(|(alias, _)| uniffi.objects.contains_key(alias))).unwrap_or(false) {
				// (A generic struct exported through its aliases)
				is_clone(&self_path)
			} else { continue; };
			if clonable { continue; }
			for impl_item in i.items.iter() {
				let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
				if !matches!(m.vis, syn::Visibility::Public(_)) { continue; }
				if !m.sig.inputs.iter().any(|inp| matches!(receiver_of(inp), Some((false, _)))) { continue; }
				if !sig_returns_self(&m.sig, &self_path, &resolver) { continue; }
				match export_status(&m.attrs) {
					ExportStatus::Export => {
						offenders.insert(format!("`{}::{}` (in `{}`) {}", self_ident, m.sig.ident, module, BUILDER_STYLE_NEEDS_CLONE));
					},
					_ => {},
				}
			}
		}
	}
	offenders.into_iter().collect()
}

/// The builder-style methods of types which are not `Clone` which were come across while
/// methods were written (see BUILDER_STYLE_ERRORS): none, unless builder_style_offenders
/// missed one, in which case this still fails the generation.
pub fn builder_style_errors() -> Vec<String> {
	BUILDER_STYLE_ERRORS.with(|errors| errors.borrow().iter().map(|method|
		format!("`{}` {}", method, BUILDER_STYLE_NEEDS_CLONE)).collect())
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

/// The names of the functions defined in the given (generated) method buffer
fn generated_fn_names(methods: &[u8]) -> Vec<String> {
	let text = String::from_utf8_lossy(methods);
	let mut names = Vec::new();
	for part in text.split("pub fn ").skip(1) {
		let name: String = part.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
		if !name.is_empty() { names.push(name); }
	}
	names
}

/// Returns true if the given (generated) method buffer already defines a function of the given
/// name.
fn methods_has_fn(methods: &[u8], name: &str) -> bool {
	let needle = format!("pub fn {}(", name);
	String::from_utf8_lossy(methods).contains(&needle)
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

/// The std traits among the names listed in the item's `#[derive(...)]` attributes which
/// objects can export to uniffi (Debug, PartialEq, Hash)
fn derive_names(attrs: &[syn::Attribute]) -> HashSet<String> {
	let mut names = HashSet::new();
	for attr in attrs.iter() {
		if !attr.path.is_ident("derive") { continue; }
		if let Ok(syn::Meta::List(l)) = attr.parse_meta() {
			for nested in l.nested.iter() {
				if let syn::NestedMeta::Meta(syn::Meta::Path(p)) = nested {
					let name = format!("{}", p.segments.last().unwrap().ident);
					if name == "Debug" || name == "PartialEq" || name == "Hash" {
						names.insert(name);
					}
				}
			}
		}
	}
	names
}

/// The resolved path of the error type of a `Result<_, E>` return type, if the return type is
/// one and `E` is a (resolvable) path
fn result_err_path(output: &syn::ReturnType, resolver: &ImportResolver) -> Option<String> {
	let ty = if let syn::ReturnType::Type(_, ty) = output { ty } else { return None; };
	let p = if let syn::Type::Path(p) = &**ty { p } else { return None; };
	if p.qself.is_some() || resolver.maybe_resolve_path(&p.path).as_deref() != Some("Result") { return None; }
	match nth_type_arg(&p.path, 1)? {
		syn::Type::Path(ep) if ep.qself.is_none() => resolver.maybe_resolve_path(&ep.path),
		_ => None,
	}
}

/// Returns true if the given (impl block) generics bound any parameter by one of the std traits
/// objects export (Debug, Display, PartialEq, Eq, Hash), inline or in a where clause
fn generics_bound_by_std_traits(generics: &syn::Generics) -> bool {
	let is_std_bound = |bound: &syn::TypeParamBound| if let syn::TypeParamBound::Trait(tr) = bound {
		match &format!("{}", tr.path.segments.last().unwrap().ident) as &str {
			"Debug"|"Display"|"PartialEq"|"Eq"|"Hash" => true,
			_ => false,
		}
	} else { false };
	for param in generics.params.iter() {
		if let syn::GenericParam::Type(tp) = param {
			if tp.bounds.iter().any(|b| is_std_bound(b)) { return true; }
		}
	}
	if let Some(wc) = &generics.where_clause {
		for pred in wc.predicates.iter() {
			if let syn::WherePredicate::Type(pt) = pred {
				if pt.bounds.iter().any(|b| is_std_bound(b)) { return true; }
			}
		}
	}
	false
}

/// Writes out a `new` constructor (into the given method block buffer) which takes each field of
/// the struct, if all fields are public, exported, and mappable (and the struct is not marked
/// non_exhaustive, which prevents literal construction from another crate).
fn write_constructor(methods: &mut Vec<u8>, ident: &syn::Ident, attrs: &[syn::Attribute], fields: &syn::Fields, native_path: &str, held: bool, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	if has_attr(attrs, "non_exhaustive") { return; }
	// (Option-held objects wrap the value in Some, objects views borrow from in an Arc)
	let (wrap_pfx, wrap_sfx) = if held { ("Some(", ")") } else if uniffi.cow_objects.contains(native_path) { ("std::sync::Arc::new(", ")") } else { ("", "") };
	// (Objects wrapping a generic native type hold it in an Arc rather than behind a lock)
	let holder = if matches!(uniffi.objects.get(native_path), Some((Some(_), _))) && value_inst_ty(native_path).is_none() { "std::sync::Arc::new(" } else { "std::sync::RwLock::new(" };
	// (Fields typed as a parameter instantiated at the unit type carry nothing to pass)
	let passable = |conv: &FieldConv| !conv.ret_only() && !matches!(conv, FieldConv::ParamObj(subst) if subst.is_unit());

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
					Some(conv) if passable(&conv) => field_convs.push((format!("{}_arg", field_name), format!("{}: ", field_name), conv)),
					_ => return,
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
					Some(conv) if passable(&conv) => field_convs.push((format!("{}_arg", field_name), "".to_owned(), conv)),
					_ => return,
				}
			}
		},
		// (A unit struct is its own only value, constructed like an empty struct of either
		// other kind, which the loops above cover)
		syn::Fields::Unit => named = false,
	}
	writeln!(methods, "\t/// Constructs a new {} given each field", ident).unwrap();
	// (A field holding a trait implementation keeps it alive)
	let kept: Vec<String> = field_convs.iter().filter(|(_, _, conv)| conv.holds_trait_handle()).map(|(arg_name, _, _)| arg_name.clone()).collect();
	if !kept.is_empty() {
		writeln!(methods, "\t///").unwrap();
		writeln_kept_alive_docs(methods, "\t", &format!("The returned {}", ident), &kept, true);
	}
	writeln!(methods, "\t#[uniffi::constructor]").unwrap();
	write!(methods, "\tpub fn new(").unwrap();
	for (idx, (arg_name, _, conv)) in field_convs.iter().enumerate() {
		if idx != 0 { write!(methods, ", ").unwrap(); }
		write!(methods, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	writeln!(methods, ") -> Self {{").unwrap();
	if let syn::Fields::Unit = fields {
		writeln!(methods, "\t\tSelf {{ inner: {}{}{}{}) }}", holder, wrap_pfx, native_path, wrap_sfx).unwrap();
	} else if named {
		writeln!(methods, "\t\tSelf {{ inner: {}{}{} {{", holder, wrap_pfx, native_path).unwrap();
		for (arg_name, field_pfx, conv) in field_convs.iter() {
			writeln!(methods, "\t\t\t{}{},", field_pfx, conv.from_conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, "\t\t}}{}) }}", wrap_sfx).unwrap();
	} else {
		writeln!(methods, "\t\tSelf {{ inner: {}{}{}(", holder, wrap_pfx, native_path).unwrap();
		for (arg_name, _, conv) in field_convs.iter() {
			writeln!(methods, "\t\t\t{},", conv.from_conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, "\t\t){}) }}", wrap_sfx).unwrap();
	}
	writeln!(methods, "\t}}").unwrap();
}

/// Writes out a `read` constructor (into the given method block buffer) deserializing the
/// native type via its ReadableArgs implementation, taking each of the (tuple) args as a
/// constructor argument, if all args are mappable.
fn write_readable_args_ctor(methods: &mut Vec<u8>, ident: &syn::Ident, self_native_ty: &str, shared: bool, locked: Option<&HeldIn>, held: bool, cow: bool, args_ty: &syn::Type, param_substs: &HashMap<String, ParamSubst>, only_used: &HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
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
	// (What is read holds on to the arguments it can hold a value of, like any constructor's)
	let kept: Vec<String> = args.iter().zip(arg_tys.iter()).filter(|((_, conv), ty)| conv.passes_trait_handle() && !ty_names_param(ty, only_used))
		.map(|((arg_name, _), _)| arg_name.clone()).collect();
	if !kept.is_empty() {
		writeln!(methods, "\t///").unwrap();
		writeln_kept_alive_docs(methods, "\t", &format!("The returned {}", ident), &kept, true);
	}
	writeln!(methods, "\t#[uniffi::constructor]").unwrap();
	write!(methods, "\tpub fn read(ser: Vec<u8>").unwrap();
	for (arg_name, conv) in args.iter() {
		write!(methods, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	let decode_err = decode_err_ret(crate_types, uniffi);
	writeln!(methods, ") -> Result<Self, {}> {{", decode_err.uniffi_ty()).unwrap();
	if let syn::Type::Tuple(_) = args_ty {
		for (prelude_arg, prelude_conv) in args.iter() {
			if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(methods, "\t\t{}", stmt).unwrap(); }
		}
		write!(methods, "\t\tlet args = (").unwrap();
		for (idx, (arg_name, conv)) in args.iter().enumerate() {
			if idx != 0 { write!(methods, ", ").unwrap(); }
			write!(methods, "{}", conv.conv_expr(arg_name)).unwrap();
		}
		writeln!(methods, ");").unwrap();
	} else {
		for (prelude_arg, prelude_conv) in args.iter() {
			if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(methods, "\t\t{}", stmt).unwrap(); }
		}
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
	writeln!(methods, "\t\t\tOk(res) => Ok({}),", wrap_self_expr(shared, locked, held, cow, "res")).unwrap();
	writeln!(methods, "\t\t\t{}", decode_err.arm()).unwrap();
	writeln!(methods, "\t\t}}").unwrap();
	writeln!(methods, "\t}}").unwrap();
}

/// An expression wrapping the native value `expr` into a new wrapper object (`Self`), given the
/// object's holding kind (shared, held inside a lock wrapper, option-held)
fn wrap_self_expr(shared: bool, locked: Option<&HeldIn>, held: bool, cow: bool, expr: &str) -> String {
	if let Some(held_in) = locked {
		format!("Self {{ inner: {} }}", held_in.wrap(expr))
	} else if shared {
		format!("Self {{ inner: std::sync::Arc::new({}) }}", expr)
	} else if held {
		format!("Self {{ inner: std::sync::RwLock::new(Some({})) }}", expr)
	} else {
		format!("Self {{ inner: {} }}", value_inner_expr(cow, expr))
	}
}

/// The value of the `inner` field of a value object's wrapper holding the native value `expr`:
/// behind a lock, and (for objects views borrow from, see UniffiTypes::cow_objects) in an Arc
/// which views share and mutation replaces copy-on-write.
fn value_inner_expr(cow: bool, expr: &str) -> String {
	if cow {
		format!("std::sync::RwLock::new(std::sync::Arc::new({}))", expr)
	} else {
		format!("std::sync::RwLock::new({})", expr)
	}
}

/// The operator turning the (read or write) lock guard of a value object's `inner` field into a
/// reference to its native value (through the Arc of objects held copy-on-write, see
/// UniffiTypes::cow_objects)
fn value_deref(cow: bool) -> &'static str {
	if cow { "&**" } else { "&*" }
}

/// How an object which views borrow from (see UniffiTypes::cow_objects) comes by a value of its
/// own to change while a view still shares its current one
#[derive(PartialEq, Eq)]
enum Unshare {
	/// The native type is Clone: the object moves on to a clone (`Arc::make_mut`)
	Clone,
	/// The native type is a struct which is not Clone but whose fields are all public and Clone
	/// (see copyable_by_fields): the object moves on to a value built from a clone of each field
	Fields,
	/// The native value cannot be copied (a generic object held by value which is not Clone,
	/// see walk_ast_uniffi): the object cannot be changed while a view borrows from it, and
	/// panics - before changing anything, and without poisoning its lock - if that is tried
	Refuse,
}

/// How the copy-on-write object at the given path un-shares its value (see Unshare)
fn unshare_kind(native_path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Unshare {
	if crate_types.is_clonable(&format!("crate::{}", native_path)) {
		Unshare::Clone
	} else if copyable_by_fields(native_path, crate_types, uniffi) {
		Unshare::Fields
	} else {
		Unshare::Refuse
	}
}

/// The expression yielding a mutable reference to the native value of a (non-option-held) value
/// object from the write guard of its `inner` field (the expression `guard`, which takes the
/// lock itself: `{obj}.inner.write().unwrap()`). Objects held copy-on-write (see
/// UniffiTypes::cow_objects) are un-shared first: if a view still borrows from the current
/// value, the object moves on to a copy of it - a clone, or, for a struct which is not Clone
/// but whose fields are all public (see copyable_by_fields), a value built from a clone of each
/// field - or, if its value cannot be copied, refuses to be changed (see Unshare; the lock is
/// then taken by the generated lib.rs' write_unshared, which panics without holding it).
fn value_mut_expr(native_path: &str, guard: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> String {
	if !uniffi.cow_objects.contains(native_path) {
		return format!("&mut *{}", guard);
	}
	match unshare_kind(native_path, crate_types, uniffi) {
		Unshare::Clone => format!("std::sync::Arc::make_mut(&mut *{})", guard),
		Unshare::Fields => {
			let mut init = String::new();
			for field in uniffi.value_fields.get(native_path).unwrap().iter() {
				init.push_str(&format!("{}: Clone::clone(&cow_val.{}), ", field, field));
			}
			format!("crate::make_mut_with(&mut *{}, |cow_val| {} {{ {}}})", guard, native_path, init)
		},
		Unshare::Refuse => {
			let lock = guard.strip_suffix(".write().unwrap()").expect("the guard expression takes the lock");
			format!("(&mut *crate::write_unshared(&{}, \"{}\"))", lock, path_ident(native_path))
		},
	}
}

/// Returns true if the (non-generic) struct at the given path, though not Clone itself, can be
/// copied by building a new value from a clone of each of its fields: they are all public (see
/// UniffiTypes::value_fields) and of types which are mapped and Clone. This is what an object
/// which a view borrows from does in place of `Arc::make_mut` when it is mutated while the view
/// still shares its value (see value_mut_expr), as by-value arguments of such structs are
/// rebuilt from their wrapper (see ArgConv::OwnedRebuild).
fn copyable_by_fields(path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> bool {
	if !uniffi.value_fields.contains_key(path) { return false; }
	let (module, ident) = split_type_path(path);
	let items = match crate_types.lib_ast.modules.get(module) { Some(astmod) => &astmod.items, None => return false };
	let s = match items.iter().find_map(|item| match item {
		syn::Item::Struct(s) if s.ident == ident => Some(s),
		_ => None,
	}) { Some(s) => s, None => return false };
	let resolver = ImportResolver::new(module.splitn(2, "::").next().unwrap(), &crate_types.lib_ast, module, items);
	s.fields.iter().all(|field| map_field_ty(&field.ty, &resolver, crate_types, uniffi, true).is_some())
}

/// The last segment of a (possibly instantiated) type path
fn path_ident(path: &str) -> &str {
	let path = path.splitn(2, '<').next().unwrap();
	path.rsplitn(2, "::").next().unwrap()
}

/// The expression yielding a reference to the native value of a value object (held behind a
/// RwLock, and in an Option for option-held objects - see UniffiTypes::option_held) from its
/// read guard `guard`
fn value_ref_expr(held: bool, cow: bool, ident: &str, guard: &str) -> String {
	if held {
		format!("{}.as_ref().expect(\"{} was consumed by an earlier call and can no longer be used\")", guard, ident)
	} else {
		format!("{}{}", value_deref(cow), guard)
	}
}

/// Appends an underscore to names which are Rust keywords (eg `async`), as generated function
/// names must be plain identifiers.
fn keyword_safe(name: String) -> String {
	const KEYWORDS: &[&str] = &["as", "async", "await", "break", "const", "continue", "crate",
		"dyn", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
		"match", "mod", "move", "mut", "pub", "ref", "return", "self", "static", "struct",
		"super", "trait", "true", "type", "unsafe", "use", "where", "while", "yield", "abstract",
		"become", "box", "do", "final", "macro", "override", "priv", "try", "typeof", "unsized",
		"virtual"];
	if KEYWORDS.contains(&&name[..]) { name + "_" } else { name }
}

/// Converts a CamelCase ident into snake_case for accessor naming, keeping runs of capitals
/// (acronyms) together as a single word: HTLCEvent -> htlc_event, ResolvingHTLCs ->
/// resolving_htlcs, SendRevokeAndACK -> send_revoke_and_ack.
fn snake_case(ident: &str) -> String {
	let chars: Vec<char> = ident.chars().collect();
	let mut res = String::new();
	for (idx, c) in chars.iter().enumerate() {
		if c.is_uppercase() && idx != 0 {
			let prev = chars[idx - 1];
			let next_lower = chars.get(idx + 1).map(|n| n.is_lowercase()).unwrap_or(false);
			// Start a new word at a capital following a lowercase/digit, or at the last capital
			// of a run which is followed by a lowercase (the start of the next CamelCase word)
			if !prev.is_uppercase() || (prev.is_uppercase() && next_lower) {
				res.push('_');
			}
		}
		res.push(c.to_ascii_lowercase());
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
		writeln!(methods, "\t\tmatch {}self.inner.read().unwrap() {{", value_deref(uniffi.cow_objects.contains(native_path))).unwrap();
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
			let name = &exported_method_name(name, 0, false, used_names);
			if let Some(conv) = map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
				writeln!(methods, "\t/// Returns the {} of a {}, or None for other variants", binding, var.ident).unwrap();
				if conv.holds_object() {
					writeln!(methods, "\t///").unwrap();
					write_copy_out_docs(methods, "\t", path_ident(native_path), None);
				}
				writeln!(methods, "\tpub fn {}(&self) -> Option<{}> {{", name, conv.uniffi_ty()).unwrap();
				writeln!(methods, "\t\tif let {}::{}{} = {}self.inner.read().unwrap() {{", native_path, var.ident, pattern, value_deref(uniffi.cow_objects.contains(native_path))).unwrap();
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

/// Writes out per-variant constructors (into the given method block buffer) for enums mapped as
/// objects, named after the variant in snake_case and taking each of the variant's fields (the
/// analog of the C bindings' per-variant constructor functions), for variants whose fields are
/// all mappable. Unit variants get argument-less constructors.
fn write_enum_variant_ctors(methods: &mut Vec<u8>, attrs: &[syn::Attribute], native_path: &str, variants: &syn::punctuated::Punctuated<syn::Variant, syn::token::Comma>, used_names: &HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	// A non_exhaustive enum can still have its variants constructed from another crate, but a
	// non_exhaustive variant cannot.
	let _ = attrs;
	'variants: for var in variants.iter() {
		if export_status(&var.attrs) != ExportStatus::Export { continue; }
		if has_attr(&var.attrs, "non_exhaustive") { continue; }
		let name = keyword_safe(snake_case(&format!("{}", var.ident)));
		if used_names.contains(&name) { continue; }
		// (arg name, field initializer prefix, conv)
		let mut field_convs = Vec::new();
		// The indexes of any unit-typed tuple fields, which are not in field_convs
		let mut unit_fields: Vec<usize> = Vec::new();
		let named = match &var.fields {
			syn::Fields::Named(fields) => {
				for field in fields.named.iter() {
					if export_status(&field.attrs) != ExportStatus::Export { continue 'variants; }
					let fname = format!("{}", field.ident.as_ref().unwrap());
					match map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
						Some(conv) if !conv.ret_only() => field_convs.push((format!("{}_arg", fname), format!("{}: ", fname), conv)),
						_ => {
							let (enum_module, enum_ident) = split_type_path(native_path);
							note_unmapped(enum_module, format!("{}::{}", enum_ident, var.ident),
								format!("cannot be constructed: field `{}: {}` has no (two-way) mapping", fname, src_str(&field.ty)));
							continue 'variants;
						},
					}
				}
				true
			},
			syn::Fields::Unnamed(fields) => {
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if export_status(&field.attrs) != ExportStatus::Export { continue 'variants; }
					// Unit-typed fields (eg MonitorEvent::CommitmentTxConfirmed's) carry nothing
					// to pass in
					if matches!(&field.ty, syn::Type::Tuple(t) if t.elems.is_empty()) {
						unit_fields.push(idx);
						continue;
					}
					match map_field_ty(&field.ty, resolver, crate_types, uniffi, true) {
						Some(conv) if !conv.ret_only() => field_convs.push((format!("{}_arg", tuple_field_name(idx)), "".to_owned(), conv)),
						_ => {
							let (enum_module, enum_ident) = split_type_path(native_path);
							note_unmapped(enum_module, format!("{}::{}", enum_ident, var.ident),
								format!("cannot be constructed: field `{}` has no (two-way) mapping", src_str(&field.ty)));
							continue 'variants;
						},
					}
				}
				false
			},
			syn::Fields::Unit => false,
		};
		let name = exported_method_name(&name, field_convs.len(), true, used_names);
		writeln!(methods, "\t/// Constructs a new {}-variant {}", var.ident, native_path.rsplitn(2, "::").next().unwrap()).unwrap();
		let kept: Vec<String> = field_convs.iter().filter(|(_, _, conv)| conv.holds_trait_handle()).map(|(arg_name, _, _)| arg_name.clone()).collect();
		if !kept.is_empty() {
			writeln!(methods, "\t///").unwrap();
			writeln_kept_alive_docs(methods, "\t", &format!("The returned {}", path_ident(native_path)), &kept, true);
		}
		writeln!(methods, "\t#[uniffi::constructor]").unwrap();
		write!(methods, "\tpub fn {}(", name).unwrap();
		for (idx, (arg_name, _, conv)) in field_convs.iter().enumerate() {
			if idx != 0 { write!(methods, ", ").unwrap(); }
			write!(methods, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		writeln!(methods, ") -> Self {{").unwrap();
		// (Objects views borrow from hold their value in an Arc, see UniffiTypes::cow_objects)
		let (wrap_pfx, wrap_sfx) = if uniffi.cow_objects.contains(native_path) { ("std::sync::Arc::new(", ")") } else { ("", "") };
		match &var.fields {
			syn::Fields::Unit => {
				writeln!(methods, "\t\tSelf {{ inner: std::sync::RwLock::new({}{}::{}{}) }}", wrap_pfx, native_path, var.ident, wrap_sfx).unwrap();
			},
			_ if named => {
				writeln!(methods, "\t\tSelf {{ inner: std::sync::RwLock::new({}{}::{} {{", wrap_pfx, native_path, var.ident).unwrap();
				for (arg_name, field_pfx, conv) in field_convs.iter() {
					writeln!(methods, "\t\t\t{}{},", field_pfx, conv.from_conv_expr(arg_name)).unwrap();
				}
				writeln!(methods, "\t\t}}{}) }}", wrap_sfx).unwrap();
			},
			_ => {
				writeln!(methods, "\t\tSelf {{ inner: std::sync::RwLock::new({}{}::{}(", wrap_pfx, native_path, var.ident).unwrap();
				let mut convs = field_convs.iter();
				for idx in 0..var.fields.len() {
					if unit_fields.contains(&idx) {
						writeln!(methods, "\t\t\t(),").unwrap();
					} else {
						let (arg_name, _, conv) = convs.next().unwrap();
						writeln!(methods, "\t\t\t{},", conv.from_conv_expr(arg_name)).unwrap();
					}
				}
				writeln!(methods, "\t\t){}) }}", wrap_sfx).unwrap();
			},
		}
		writeln!(methods, "\t}}").unwrap();
	}
}


/// Writes out getter methods (into the given method block buffer) for any fields of the given
/// struct which we know how to map.
fn write_getters(methods: &mut Vec<u8>, native_path: &str, ident: &str, fields: &syn::Fields, shared: bool, held: bool, used_names: &HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let cow = uniffi.cow_objects.contains(native_path);
	let write_target = if held {
		format!("self.inner.write().unwrap().as_mut().expect(\"{} was consumed by an earlier call and can no longer be used\")", ident)
	} else if cow {
		// (If a view still borrows from the current value, the object moves on to a copy of it)
		value_mut_expr(native_path, "self.inner.write().unwrap()", crate_types, uniffi)
	} else { "self.inner.write().unwrap()".to_owned() };
	let mut write_getter = |getter_name: &str, accessor: &str, field: &syn::Field| {
		if let syn::Visibility::Public(_) = field.vis {} else { return; }
		if export_status(&field.attrs) != ExportStatus::Export { return; }
		let mut field_conv = map_field_ty(&field.ty, resolver, crate_types, uniffi, true);
		// (Fields typed as a parameter instantiated at the unit type carry nothing to read)
		if matches!(&field_conv, Some(FieldConv::ParamObj(subst)) if subst.is_unit()) { return; }
		// Fixed-size arrays of mappable elements which are not mapped as a whole (as arrays of
		// primitives are, see FieldConv::PrimArr) are readable as lists of their elements (eg
		// BlockLocator's previous_blocks). There is no setter: a list need not be of the
		// array's length.
		let mut read_only = false;
		if field_conv.is_none() {
			if let syn::Type::Array(arr) = &field.ty {
				if let Some(elem_conv) = map_field_ty(&arr.elem, resolver, crate_types, uniffi, true) {
					field_conv = Some(FieldConv::List(Box::new(elem_conv)));
					read_only = true;
				}
			}
		}
		if field_conv.is_none() {
			let (type_module, type_ident) = split_type_path(native_path);
			note_unmapped(type_module, format!("{}.{}", type_ident, accessor), format!("field type `{}` has no mapping", src_str(&field.ty)));
		}
		if let Some(conv) = field_conv {
			// A field holding a mapped object is read and written as a copy of it, which the
			// accessors say (see write_copy_out_docs): the getter's result is not a handle into
			// this object, nor does the object keep the one its setter is passed.
			let has_getter = !used_names.contains(&format!("get_{}", getter_name));
			let has_setter = !shared && !read_only && !conv.ret_only() && !used_names.contains(&format!("set_{}", getter_name));
			if has_getter {
				let mut note = Vec::new();
				if conv.holds_object() {
					let setter = format!("set_{}", getter_name);
					write_copy_out_docs(&mut note, "\t", ident, if has_setter { Some(&setter) } else { None });
				}
				writeln_docs_with_note(methods, &field.attrs, "\t", 1000, &note);
				writeln!(methods, "\tpub fn get_{}(&self) -> {} {{", getter_name, conv.uniffi_ty()).unwrap();
				if shared {
					writeln!(methods, "\t\tlet inner_val = &self.inner.{};", accessor).unwrap();
				} else {
					writeln!(methods, "\t\tlet inner_lock = self.inner.read().unwrap();").unwrap();
					writeln!(methods, "\t\tlet inner_val = &({}).{};", value_ref_expr(held, cow, ident, "inner_lock"), accessor).unwrap();
				}
				writeln!(methods, "\t\t{}", conv.conv_expr("inner_val")).unwrap();
				writeln!(methods, "\t}}").unwrap();
			}
			// Value objects (held behind a lock) also get setters (for types mappable in both
			// directions)
			if has_setter {
				let mut note = Vec::new();
				if conv.holds_object() { write_copy_in_docs(&mut note, "\t", ident); }
				if conv.holds_trait_handle() {
					if !note.is_empty() { writeln!(&mut note, "\t///").unwrap(); }
					writeln_kept_alive_docs(&mut note, "\t", &format!("This {}", ident), &["val".to_owned()], true);
				}
				writeln_docs_with_note(methods, &field.attrs, "\t", 1000, &note);
				writeln!(methods, "\tpub fn set_{}(&self, val: {}) {{", getter_name, conv.uniffi_ty()).unwrap();
				writeln!(methods, "\t\t{}.{} = {};", write_target, accessor, conv.from_conv_expr("val")).unwrap();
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

/// How the methods of a view object (and callers passing one as an argument) reach the native
/// guard it stands for (see ViewKind)
#[derive(Clone)]
enum ViewRecv {
	/// The view holds the native guard in an OwnedGuard, behind an Option which `free` (or a
	/// method consuming a guard which is not `Clone`) empties. Contains whether the view holds a
	/// guard struct by value - which it can then also lend out mutably or hand over - rather than
	/// a reference standing as the guard (see ViewInfo::by_ref), whether the guard is `Clone`,
	/// and what the view says when it is used after it was emptied.
	Borrow(bool, bool, String),
	/// The view holds only its parent, whose producing method re-acquires the guard per call.
	/// Contains the parent's native type, whether the parent is a shared (Arc-held) object
	/// rather than a value object, whether a value parent is held copy-on-write, the
	/// producing method, and how it is run again (with the arguments the view keeps).
	Lock(String, bool, bool, String, LockProducer),
}

/// How the native guard behind the view at the given path is reached
fn view_recv(view_path: &str, uniffi: &UniffiTypes) -> ViewRecv {
	let info = uniffi.views.get(view_path).expect("only mapped views are received");
	match &info.kind {
		ViewKind::Borrow => ViewRecv::Borrow(!info.by_ref, info.clonable, info.gone_msg(view_path)),
		ViewKind::Lock(producer) => {
			// (A generic parent which holds its instantiation by value is a value object)
			let (parent_ty, shared) = match uniffi.objects.get(&info.parent) {
				Some((Some(instantiation), _)) => (instantiation.clone(), value_inst_ty(&info.parent).is_none()),
				_ => (info.parent.clone(), false),
			};
			ViewRecv::Lock(parent_ty, shared, uniffi.cow_objects.contains(&info.parent), producer.clone(), info.lock.clone())
		},
	}
}

impl ViewRecv {
	/// The statements binding `{var}` to the native guard of the view object `obj` (an
	/// expression) for the rest of the enclosing block: methods are called on `{var}` directly,
	/// and guard_ref gives the reference to pass it by.
	fn bind_stmts(&self, view_path: &str, obj: &str, var: &str) -> Vec<String> {
		match self {
			ViewRecv::Borrow(_, _, gone_msg) => vec![
				format!("let {}_lock = {}.inner.read().unwrap();", var, obj),
				format!("let {} = {}_lock.as_ref().expect(\"{}\").get();", var, var, gone_msg),
			],
			ViewRecv::Lock(parent_ty, true, _, producer, lock) => vec![
				format!("let {} = <{}>::{}(&*{}.parent{}){};", var, parent_ty, producer, obj,
					Self::lock_call_args(lock, obj), Self::lock_unwrap(lock, view_path, parent_ty, producer)),
			],
			ViewRecv::Lock(parent_ty, false, cow, producer, lock) => vec![
				format!("let {}_lock = {}.parent.inner.read().unwrap();", var, obj),
				format!("let {} = <{}>::{}({}{}_lock{}){};", var, parent_ty, producer, value_deref(*cow), var,
					Self::lock_call_args(lock, obj), Self::lock_unwrap(lock, view_path, parent_ty, producer)),
			],
		}
	}
	/// The arguments (after the receiver) with which the view object `obj` runs its producing
	/// method again
	fn lock_call_args(lock: &LockProducer, obj: &str) -> String {
		lock.call_args.iter().map(|arg| format!(", {}", arg.replace("{obj}", obj))).collect()
	}
	/// What takes the guard out of the producing method's return value (see
	/// LockProducer::unwraps), panicking - before any guard exists, so with no native lock held -
	/// if the method no longer returns one
	fn lock_unwrap(lock: &LockProducer, view_path: &str, parent_ty: &str, producer: &str) -> String {
		let msg = format!("{} is gone: {}::{} no longer returns it for the arguments this view was created with",
			path_ident(view_path), path_ident(parent_ty), producer);
		lock.unwraps.iter().map(|is_result| format!("{}.expect(\"{}\")", if *is_result { ".ok()" } else { "" }, msg)).collect()
	}
	/// The expression referring to the native guard bound by bind_stmts
	fn guard_ref(&self, var: &str) -> String {
		match self {
			ViewRecv::Borrow(_, _, _) => var.to_owned(),
			ViewRecv::Lock(_, _, _, _, _) => format!("&{}", var),
		}
	}
}

/// Writes out (into the given method block buffer) the given method of the mapped object at
/// native_path as the producer of the view its return type holds (see analyze_view_producer,
/// which decides whether it can be), under its native name. Returns the name if the method was
/// written, or None with the reason (see skip).
///
/// For a borrow-only view, the producer shares the object's native value (cloning its Arc) and
/// runs the native method once against it, keeping the native guard in the returned view; a
/// producer which fails (returns `Err` or `None`) raises or returns just that. For a
/// lock-holding view nothing is acquired here at all: the returned view only remembers the
/// object.
fn write_view_producer(out: &mut Vec<u8>, m: &syn::ImplItemMethod, native_path: &str, self_native_ty: &str, shared: bool, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, used_names: &HashSet<String>) -> Option<String> {
	let ViewProducer { name, args, shape, owners } = analyze_view_producer(m, native_path, self_native_ty, param_substs, resolver, crate_types, uniffi)?;
	if used_names.contains(&name) {
		return skip("another method of the same name is already exported".to_owned());
	}
	let native_name = name;
	let name = exported_method_name(&native_name, args.iter().filter(|(_, conv)| !matches!(conv, ArgConv::SkipSecp(_))).count(), false, used_names);
	shape.register_tuples(uniffi);
	let view_path = shape.view_path().to_owned();
	let view_ident = path_ident(&view_path);
	let cow = uniffi.cow_objects.contains(native_path);

	writeln_docs_capped(out, &m.attrs, "\t", 1500);
	writeln_renamed_method_docs(out, &native_name, &name);
	match view_recv(&view_path, uniffi) {
		ViewRecv::Lock(parent_ty, parent_shared, parent_cow, _, lock) => {
			writeln!(out, "\t///").unwrap();
			writeln!(out, "\t/// The returned {} holds no lock: each call on it takes the lock for just that call{}", view_ident,
				if lock.args.is_empty() && !lock.fallible() { "." } else { "," }).unwrap();
			if !lock.args.is_empty() || lock.fallible() {
				writeln!(out, "\t/// by running this method again{}.", if lock.args.is_empty() { "" } else { " with the arguments given here (of which it keeps a copy)" }).unwrap();
			}
			if lock.fallible() {
				writeln!(out, "\t/// Should this method by then no longer return a {}{}, that call panics.", view_ident,
					if lock.args.is_empty() { "" } else { " for them" }).unwrap();
			}
			write!(out, "\tpub fn {}({}", name, if parent_shared { "&self" } else { "self: std::sync::Arc<Self>" }).unwrap();
			for (arg_name, conv) in args.iter() {
				if let ArgConv::SkipSecp(_) = conv { continue; }
				write!(out, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
			}
			write!(out, ")").unwrap();
			if let ViewShape::Res(_, err) = &shape {
				writeln!(out, " -> Result<{}, {}> {{", shape.uniffi_ty(), err.uniffi_ty()).unwrap();
			} else {
				writeln!(out, " -> {} {{", shape.uniffi_ty()).unwrap();
			}
			// The arguments are kept as owned native values, for the view to pass each time it
			// re-acquires the guard
			let kept: Vec<String> = args.iter().filter(|(_, conv)| !matches!(conv, ArgConv::SkipSecp(_)))
				.map(|(arg_name, conv)| match conv {
					ArgConv::Owned(field_conv)|ArgConv::Ref(field_conv) => format!("{},", field_conv.from_conv_expr(arg_name)),
					_ => unreachable!("lock_producer only accepts arguments the view can keep"),
				}).collect();
			writeln!(out, "\t\tlet lock_args: {} = ({});", lock.args_ty(), kept.join(" ")).unwrap();
			let parent_expr = if parent_shared { "std::sync::Arc::clone(&self.inner)" } else { "self" };
			if !lock.fallible() {
				// (Nothing is acquired here at all)
				writeln!(out, "\t\tstd::sync::Arc::new(crate::{} {{ parent: {}, lock_args }})", view_path, parent_expr).unwrap();
			} else {
				// The method is run once here, so that its failing is this call's failure (raised
				// or returned as natively). The guard it returns otherwise is dropped at once.
				writeln!(out, "\t\tlet view_res = {{").unwrap();
				let recv_expr = if parent_shared { "&*self.inner".to_owned() } else {
					writeln!(out, "\t\t\tlet view_lock = self.inner.read().unwrap();").unwrap();
					format!("{}view_lock", value_deref(parent_cow))
				};
				let call_args: String = lock.call_args.iter().map(|arg| format!(", {}", arg.replace("{obj}.", ""))).collect();
				writeln!(out, "\t\t\tlet mut ret = <{}>::{}({}{});", parent_ty, m.sig.ident, recv_expr, call_args).unwrap();
				writeln!(out, "\t\t\t{}.map(|(view_guard, view_extra)| {{ drop(view_guard); view_extra }})", shape.split_expr("ret")).unwrap();
				writeln!(out, "\t\t}};").unwrap();
				writeln!(out, "\t\tlet view_res = view_res.map(|view_extra| (std::sync::Arc::new(crate::{} {{ parent: {}, lock_args }}), view_extra));", view_path, parent_expr).unwrap();
				writeln!(out, "\t\t{}", shape.join_expr("view_res")).unwrap();
			}
			writeln!(out, "\t}}").unwrap();
			return Some(name);
		},
		ViewRecv::Borrow(_, _, _) => {},
	}

	writeln!(out, "\t///").unwrap();
	writeln!(out, "\t/// The returned {} is a view of this object as it is now: later changes to this object", view_ident).unwrap();
	writeln!(out, "\t/// do not show through it.").unwrap();
	if !owners.is_empty() {
		let names: Vec<String> = owners.iter().map(|(arg_idx, _, _, _)| format!("`{}`", args[*arg_idx].0)).collect();
		writeln!(out, "\t/// It borrows from {} as well, as passed: it keeps that alive like this object, and", names.join(" and ")).unwrap();
		writeln!(out, "\t/// later changes to it do not show through either.").unwrap();
	}
	write!(out, "\tpub fn {}(&self", name).unwrap();
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		write!(out, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	write!(out, ")").unwrap();
	if let ViewShape::Res(_, err) = &shape {
		writeln!(out, " -> Result<{}, {}> {{", shape.uniffi_ty(), err.uniffi_ty()).unwrap();
	} else {
		writeln!(out, " -> {} {{", shape.uniffi_ty()).unwrap();
	}
	// The view shares the native value as it is now. (Value objects replace it copy-on-write
	// when mutated; shared objects are never mutated through their Arc.)
	let this_owner = if shared {
		"std::sync::Arc::clone(&self.inner)".to_owned()
	} else {
		assert!(cow, "borrow-only views of value objects are only mapped for copy-on-write objects");
		"std::sync::Arc::clone(&*self.inner.read().unwrap())".to_owned()
	};
	if owners.is_empty() {
		writeln!(out, "\t\tlet view_owner = {};", this_owner).unwrap();
	} else {
		// Where the guard may also borrow from objects passed to the method, the view's owner is
		// this object's value together with theirs (each shared as it is now, like this one): a
		// tuple of the `Arc`s, which the guard borrows from through references into it. (Each
		// is taken in a statement of its own: no lock is held while the next one is taken, as
		// the same object may be passed twice.)
		writeln!(out, "\t\tlet view_owner_0 = {};", this_owner).unwrap();
		write!(out, "{}", view_owner_stmts(&owners, &args, 1)).unwrap();
		let owner_vars: Vec<String> = (0..owners.len() + 1).map(|idx| format!("view_owner_{}", idx)).collect();
		writeln!(out, "\t\tlet view_owner = std::sync::Arc::new(({}));", owner_vars.join(", ")).unwrap();
	}
	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(out, "\t\t{}", stmt).unwrap(); }
	}
	if owners.is_empty() {
		writeln!(out, "\t\tlet view_res = crate::OwnedGuard::<crate::{}Lifetime>::try_new(view_owner, |view_this: &{}| {{", view_path, self_native_ty).unwrap();
	} else {
		let owner_tys: Vec<String> = owners.iter().map(|(_, _, native_ty, _)| format!("std::sync::Arc<{}>", native_ty)).collect();
		writeln!(out, "\t\tlet view_res = crate::OwnedGuard::<crate::{}Lifetime>::try_new(view_owner, |view_owners: &(std::sync::Arc<{}>, {})| {{", view_path, self_native_ty, owner_tys.join(", ")).unwrap();
		writeln!(out, "\t\t\tlet view_this = &*view_owners.0;").unwrap();
	}
	write!(out, "\t\t\tlet mut ret = view_this.{}(", m.sig.ident).unwrap();
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(out, ", ").unwrap(); }
		match owners.iter().position(|(arg_idx, _, _, _)| *arg_idx == idx) {
			Some(owner_idx) => write!(out, "&*view_owners.{}", owner_idx + 1).unwrap(),
			None => write!(out, "{}", conv.conv_expr(arg_name)).unwrap(),
		}
	}
	writeln!(out, ");").unwrap();
	writeln!(out, "\t\t\t{}", shape.split_expr("ret")).unwrap();
	writeln!(out, "\t\t}});").unwrap();
	writeln!(out, "\t\tlet view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::{} {{ inner: std::sync::RwLock::new(Some(view_guard)) }}), view_extra));", view_path).unwrap();
	writeln!(out, "\t\t{}", shape.join_expr("view_res")).unwrap();
	writeln!(out, "\t}}").unwrap();
	Some(name)
}

/// Writes out (into the given method block buffer) an associated function of a lifetime-bound
/// struct exported as a view which holds its guard (see ViewKind::Borrow) as a constructor of
/// that view, if it returns the struct (`Self`, or a `Result` of it) and takes mappable
/// arguments. Returns the name if the constructor was written, or None with the reason (see
/// skip).
///
/// A value built this way has no object to borrow from, so every one of its lifetimes must be
/// `'static` (see guard_lifetime_sources): the view holds it without an owner (see the
/// generated lib.rs' OwnedGuard::unowned, which only accepts a guard at `'static`).
fn write_view_ctor(out: &mut Vec<u8>, m: &syn::ImplItemMethod, native_path: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, used_names: &HashSet<String>, owners_out: &mut Vec<String>) -> Option<String> {
	if let syn::Visibility::Public(_) = m.vis {} else { return None; }
	if export_status(&m.attrs) != ExportStatus::Export { return None; }
	if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() || m.sig.variadic.is_some() {
		return skip(not_callable_reason(&m.sig));
	}
	let info = uniffi.views.get(native_path).expect("only mapped views have constructors");
	let view_ident = path_ident(native_path);
	let param_substs: HashMap<String, ParamSubst> = match secp_only_generics(&m.sig.generics, resolver) {
		Some(_) if where_clause_trivial(&m.sig.generics) => HashMap::new(),
		_ => match resolve_generic_params(&m.sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), false) {
			Some(substs) => substs.into_iter().collect(),
			None => return skip(unresolved_generics_reason(&m.sig.generics)),
		},
	};
	let name = format!("{}", m.sig.ident);
	if used_names.contains(&name) {
		return skip("another method of the same name is already exported".to_owned());
	}
	if !sig_returns_self(&m.sig, native_path, resolver) {
		return skip("is an associated function which does not return `Self`".to_owned());
	}
	let ret_ty = match &m.sig.output {
		syn::ReturnType::Type(_, ty) => &**ty,
		syn::ReturnType::Default => unreachable!("functions returning `Self` return something"),
	};
	// (sig_returns_self accepts the struct itself or a `Result` of it)
	let (self_ty, err_ty) = match ret_ty {
		syn::Type::Path(p) if resolver.maybe_resolve_path(&p.path).as_deref() == Some("Result") =>
			(first_type_arg(&p.path).expect("`Result`s of `Self` have an Ok type"), nth_type_arg(&p.path, 1)),
		ty => (ty, None),
	};
	let use_path = match self_ty {
		syn::Type::Path(p) if !p.path.is_ident("Self") => Some(&p.path),
		_ => None,
	};
	// What the struct borrows from must outlive it: `'static` data, or mapped objects passed by
	// reference whose value the view can share, and so keep alive (see view_owner_arg)
	let owner_arg = |ty: &syn::Type| view_owner_arg(ty, info, resolver, crate_types, uniffi, &param_substs).is_some();
	if let Some((arg_name, arg_ty)) = outliving_arg(&m.sig, false, resolver, &owner_arg) {
		return skip(format!("argument `{}: {}` would have to live for as long as the `{}` built from it, which only mapped objects passed by reference which a view can share the value of are kept alive for", arg_name, arg_ty, view_ident));
	}
	let mut borrowed_args = Vec::new();
	if let Err(reason) = guard_lifetime_sources(&m.sig, use_path, info.lifetimes, resolver, &owner_arg, &mut borrowed_args) {
		return skip(format!("returns a `{}` {}", view_ident, reason));
	}
	let mut owners = Vec::new();
	let err = match err_ty {
		Some(err_ty) => match map_err_ty(err_ty, resolver, crate_types, uniffi) {
			Some(err) => Some(err),
			None => return skip(format!("error type `{}` has no mapping", src_str(err_ty))),
		},
		None => None,
	};
	let mut args = Vec::new();
	for inp in m.sig.inputs.iter() {
		let arg = match inp {
			syn::FnArg::Typed(arg) if receiver_of(inp).is_none() => arg,
			_ => return skip("takes `self`, so is not an associated function".to_owned()),
		};
		let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
			format!("{}", id.ident)
		} else { return skip("an argument is a pattern".to_owned()); };
		if borrowed_args.contains(&arg_name) {
			let (owner, native_ty, shared) = view_owner_arg(&arg.ty, info, resolver, crate_types, uniffi, &param_substs)
				.expect("only arguments a view can borrow from are traced as borrowed");
			owners.push((args.len(), owner, native_ty, shared));
		}
		match map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &param_substs) {
			Some(conv) => args.push((arg_name, conv)),
			None => return skip(format!("argument `{}: {}` has no mapping", arg_name, src_str(&arg.ty))),
		}
	}
	for (_, owner, _, _) in owners.iter() {
		if !owners_out.contains(owner) { owners_out.push(owner.clone()); }
	}

	// Constructors which cannot keep their name in some target language are exported under another
	let native_name = name;
	let name = exported_method_name(&native_name, args.iter().filter(|(_, conv)| !matches!(conv, ArgConv::SkipSecp(_))).count(), true, used_names);
	writeln_docs_capped(out, &m.attrs, "\t", 1500);
	writeln_renamed_method_docs(out, &native_name, &name);
	if !owners.is_empty() {
		let names: Vec<String> = owners.iter().map(|(arg_idx, _, _, _)| format!("`{}`", args[*arg_idx].0)).collect();
		writeln!(out, "\t///").unwrap();
		writeln!(out, "\t/// The returned {} borrows from {} as passed: it keeps that alive, and later", view_ident, names.join(" and ")).unwrap();
		writeln!(out, "\t/// changes to it do not show through.").unwrap();
	}
	writeln!(out, "\t#[uniffi::constructor]").unwrap();
	write!(out, "\tpub fn {}(", name).unwrap();
	let mut first_arg = true;
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		if !first_arg { write!(out, ", ").unwrap(); }
		first_arg = false;
		write!(out, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	match &err {
		Some(err) => writeln!(out, ") -> Result<Self, {}> {{", err.uniffi_ty()).unwrap(),
		None => writeln!(out, ") -> Self {{").unwrap(),
	}
	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(out, "\t\t{}", stmt).unwrap(); }
	}
	// (A generic struct's function is that of the instantiation its view is exported at)
	let native_ty = if info.type_args.is_empty() && info.native.is_none() { native_path.to_owned() } else { info.guard_ty(native_path, "'_") };
	if !owners.is_empty() {
		// The native value borrows from objects it was passed: the view owns their values (each
		// shared as it is now) as a tuple of `Arc`s, which it borrows from through references
		// into it (see write_view_producer)
		write!(out, "{}", view_owner_stmts(&owners, &args, 0)).unwrap();
		let owner_vars: Vec<String> = (0..owners.len()).map(|idx| format!("view_owner_{}, ", idx)).collect();
		writeln!(out, "\t\tlet view_owner = std::sync::Arc::new(({}));", owner_vars.concat()).unwrap();
		let owner_tys: Vec<String> = owners.iter().map(|(_, _, owner_native_ty, _)| format!("std::sync::Arc<{}>, ", owner_native_ty)).collect();
		writeln!(out, "\t\tlet view_res = crate::OwnedGuard::<crate::{}Lifetime>::try_new(view_owner, |view_owners: &({})| {{", native_path, owner_tys.concat()).unwrap();
		write!(out, "\t\t\tlet mut ret = <{}>::{}(", native_ty, m.sig.ident).unwrap();
		for (idx, (arg_name, conv)) in args.iter().enumerate() {
			if idx != 0 { write!(out, ", ").unwrap(); }
			match owners.iter().position(|(arg_idx, _, _, _)| *arg_idx == idx) {
				Some(owner_idx) => write!(out, "&*view_owners.{}", owner_idx).unwrap(),
				None => write!(out, "{}", conv.conv_expr(arg_name)).unwrap(),
			}
		}
		writeln!(out, ");").unwrap();
		let wrap = "Self { inner: std::sync::RwLock::new(Some(view_guard)) }";
		match &err {
			Some(err) => {
				writeln!(out, "\t\t\tret.map(|view_val| (view_val, ()))").unwrap();
				writeln!(out, "\t\t}});").unwrap();
				writeln!(out, "\t\tmatch view_res {{").unwrap();
				writeln!(out, "\t\t\tOk((view_guard, ())) => Ok({}),", wrap).unwrap();
				writeln!(out, "\t\t\t{}", err.arm()).unwrap();
				writeln!(out, "\t\t}}").unwrap();
			},
			None => {
				writeln!(out, "\t\t\tOk::<_, core::convert::Infallible>((ret, ()))").unwrap();
				writeln!(out, "\t\t}});").unwrap();
				writeln!(out, "\t\tmatch view_res {{").unwrap();
				writeln!(out, "\t\t\tOk((view_guard, ())) => {},", wrap).unwrap();
				writeln!(out, "\t\t\tErr(view_never) => match view_never {{}},").unwrap();
				writeln!(out, "\t\t}}").unwrap();
			},
		}
		writeln!(out, "\t}}").unwrap();
		return Some(name);
	}
	write!(out, "\t\tlet mut ret = <{}>::{}(", native_ty, m.sig.ident).unwrap();
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(out, ", ").unwrap(); }
		write!(out, "{}", conv.conv_expr(arg_name)).unwrap();
	}
	writeln!(out, ");").unwrap();
	// (The native value borrows from nothing but `'static` data, which `unowned` has the
	// compiler confirm)
	let wrap = |expr: &str| format!("Self {{ inner: std::sync::RwLock::new(Some(crate::OwnedGuard::unowned({}))) }}", expr);
	match &err {
		Some(err) => {
			writeln!(out, "\t\tmatch ret {{").unwrap();
			writeln!(out, "\t\t\tOk(res) => Ok({}),", wrap("res")).unwrap();
			writeln!(out, "\t\t\t{}", err.arm()).unwrap();
			writeln!(out, "\t\t}}").unwrap();
		},
		None => writeln!(out, "\t\t{}", wrap("ret")).unwrap(),
	}
	writeln!(out, "\t}}").unwrap();
	Some(name)
}

/// Writes out a uniffi Object standing for the lifetime-bound guard struct at module::(s.ident)
/// (see UniffiTypes::views), with the guard's mappable methods: its `&self` methods, and, for a
/// view which holds its guard (see ViewKind::Borrow), those taking `&mut self` or `self` and
/// the associated functions constructing it (see write_view_ctor). The methods producing the
/// guard return it (see write_view_producer), and guard-typed arguments take it.
fn writeln_uniffi_view<W: Write>(w: &mut W, s: &syn::ItemStruct, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], module: &str, libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, s.ident);
	let info = uniffi.views.get(&native_path).expect("only mapped views are written");
	let recv = view_recv(&native_path, uniffi);
	let (parent_ty, parent_shared) = match uniffi.objects.get(&info.parent) {
		Some((Some(instantiation), _)) => (instantiation.clone(), value_inst_ty(&info.parent).is_none()),
		_ => (info.parent.clone(), false),
	};
	let parent_ident = path_ident(&info.parent);

	// (What `Self` stands for in the guard's methods)
	let self_native_ty = if info.by_ref {
		format!("{}<{}>", native_path, info.type_args.join(", "))
	} else if info.type_args.is_empty() {
		native_path.clone()
	} else {
		info.guard_ty(&native_path, "'_")
	};
	let mut used_names = HashSet::new();
	let mut methods = Vec::new();
	let mut constructed = false;
	for (m, param_substs) in impl_methods.iter() {
		let associated = !m.sig.inputs.iter().any(|inp| receiver_of(inp).is_some());
		let written = if associated && info.kind == ViewKind::Borrow && !info.by_ref {
			let written = write_view_ctor(&mut methods, m, &native_path, resolver, crate_types, uniffi, &used_names, &mut Vec::new());
			constructed |= written.is_some();
			written
		} else {
			write_native_method(&mut methods, m, &native_path, &self_native_ty, false, None, false, Some(&recv), param_substs, resolver, crate_types, uniffi, &used_names)
		};
		if let Some(name) = written {
			used_names.insert(name);
		} else if matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export {
			note_unmapped(module, format!("{}::{}", s.ident, m.sig.ident), take_skip_reason());
		}
	}
	// What a view which holds its guard borrows from, as a noun phrase
	let borrowed = match &info.parents[..] {
		[] => None,
		[_] => Some(format!("the {} whose method returned it", parent_ident)),
		parents => {
			let idents: Vec<&str> = parents.iter().map(|parent| path_ident(parent)).collect();
			Some(format!("the object whose method returned it ({} or {})", idents[..idents.len() - 1].join(", "), idents[idents.len() - 1]))
		},
	};
	let gone = if info.consumed && !info.clonable { "freed or consumed" } else { "freed" };

	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &s.attrs, "", 4000);
	writeln!(w, "///").unwrap();
	if let Some(target) = uniffi.guard_derefs.get(&native_path) {
		writeln!(w, "/// Like the native guard, which dereferences to it, this object lends out the {} it", path_ident(target)).unwrap();
		writeln!(w, "/// stands for: the methods which that type has natively for a `&self` are methods of this").unwrap();
		writeln!(w, "/// object, too.").unwrap();
		writeln!(w, "///").unwrap();
	}
	match &info.kind {
		ViewKind::Borrow => {
			match (&borrowed, info.parents.len()) {
				(Some(_), 1) => {
					writeln!(w, "/// This is a view of the {} whose method returned it, as that object was at the time:", parent_ident).unwrap();
					writeln!(w, "/// later changes to the {} do not show through it. It keeps that value alive until it is", parent_ident).unwrap();
					writeln!(w, "/// freed or its `free` method is called, after which calling it panics.").unwrap();
				},
				(Some(borrowed), _) => {
					writeln!(w, "/// This borrows from {},", borrowed).unwrap();
					writeln!(w, "/// as that object was at the time: later changes to it do not show through. It keeps that").unwrap();
					writeln!(w, "/// value alive until it is freed or its `free` method is called, after which calling it panics.").unwrap();
				},
				(None, _) => {
					writeln!(w, "/// (This holds its native value until it is freed or its `free` method is called, after which").unwrap();
					writeln!(w, "/// calling it panics.)").unwrap();
				},
			}
			if constructed && borrowed.is_some() {
				writeln!(w, "/// (One built by a constructor of its own borrows from no other object.)").unwrap();
			}
			if !info.arg_owners.is_empty() {
				let idents: Vec<&str> = info.arg_owners.iter().map(|owner| path_ident(owner)).collect();
				writeln!(w, "/// It may also borrow from what that method was passed ({}), which it", idents.join(", ")).unwrap();
				writeln!(w, "/// keeps alive - as that was at the time - in the same way.").unwrap();
			}
			writeln!(w, "#[derive(uniffi::Object)]").unwrap();
			writeln!(w, "pub struct {} {{", s.ident).unwrap();
			if borrowed.is_some() {
				writeln!(w, "\t/// The native guard along with the (shared, never mutated) native object it borrows from,").unwrap();
				writeln!(w, "\t/// or None once {}", gone).unwrap();
			} else {
				writeln!(w, "\t/// The native value (which borrows from nothing but `'static` data), or None once {}", gone).unwrap();
			}
			writeln!(w, "\tpub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<{}Lifetime>>>,", s.ident).unwrap();
			writeln!(w, "}}").unwrap();
			writeln!(w, "/// Names the native {} at any lifetime (see [`crate::GuardLifetime`])", s.ident).unwrap();
			writeln!(w, "pub(crate) struct {}Lifetime;", s.ident).unwrap();
			writeln!(w, "impl crate::GuardLifetime for {}Lifetime {{", s.ident).unwrap();
			writeln!(w, "\ttype Guard<'a> = {};", info.guard_ty(&native_path, "'a")).unwrap();
			writeln!(w, "\t// (Only compiles for guards which are covariant in their lifetime)").unwrap();
			writeln!(w, "\tfn shorten<'s, 'a>(guard: &'s {}) -> &'s {} {{ guard }}", info.guard_ty(&native_path, "'static"), info.guard_ty(&native_path, "'a")).unwrap();
			writeln!(w, "}}").unwrap();
		},
		ViewKind::Lock(producer) => {
			writeln!(w, "/// This object holds no lock: every call on it takes the lock (via the native").unwrap();
			writeln!(w, "/// `{}::{}`) for the duration of that call alone. Consecutive calls are thus not", parent_ident, producer).unwrap();
			writeln!(w, "/// a consistent snapshot - the {} may change between them.", parent_ident).unwrap();
			if info.lock.fallible() {
				writeln!(w, "///").unwrap();
				let (with_args, for_args) = if info.lock.args.is_empty() { ("", "") } else { (" with the arguments this object was created with", " for them") };
				writeln!(w, "/// Each call runs `{}::{}` again{}. If", parent_ident, producer, with_args).unwrap();
				writeln!(w, "/// that no longer returns a {}{} (as it did when this object was created), the", s.ident, for_args).unwrap();
				writeln!(w, "/// call panics: nothing is ever answered from an earlier state.").unwrap();
			}
			writeln!(w, "#[derive(uniffi::Object)]").unwrap();
			writeln!(w, "pub struct {} {{", s.ident).unwrap();
			writeln!(w, "\t/// The object whose `{}` guard each call acquires", producer).unwrap();
			if parent_shared {
				writeln!(w, "\tpub(crate) parent: std::sync::Arc<{}>,", parent_ty).unwrap();
			} else {
				writeln!(w, "\tpub(crate) parent: std::sync::Arc<crate::{}>,", info.parent).unwrap();
			}
			writeln!(w, "\t/// The arguments `{}` is called with to do so", producer).unwrap();
			writeln!(w, "\tpub(crate) lock_args: {},", info.lock.args_ty()).unwrap();
			writeln!(w, "}}").unwrap();
		},
	}

	if info.kind == ViewKind::Borrow && !used_names.contains("free") {
		match (&borrowed, info.parents.len()) {
			(Some(_), 1) => writeln!(&mut methods, "\t/// Releases the native {} and this view's share of the {} it borrows from,", s.ident, parent_ident).unwrap(),
			(Some(_), _) => writeln!(&mut methods, "\t/// Releases the native {} and its share of the object it borrows from,", s.ident).unwrap(),
			(None, _) => writeln!(&mut methods, "\t/// Releases the native {},", s.ident).unwrap(),
		}
		writeln!(&mut methods, "\t/// without waiting for this object to be freed. Calling anything else on this object").unwrap();
		writeln!(&mut methods, "\t/// afterwards panics.").unwrap();
		writeln!(&mut methods, "\tpub fn free(&self) {{").unwrap();
		// (A view can be freed even if a native method panicked while it held the view's write
		// lock, which every other use of the view then reports)
		writeln!(&mut methods, "\t\tlet freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();").unwrap();
		writeln!(&mut methods, "\t\tdrop(freed);").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	// A view holding a guard struct which is Clone and has state of its own - methods which
	// change or consume it, as a builder's do - can be copied like any other object whose
	// native type is Clone (see write_clone_method): the copy holds a clone of the guard, which
	// borrows from what the original borrows from, next to a share of its own of that (see the
	// generated lib.rs' OwnedGuard::derive). (A view without such methods is an immutable
	// snapshot, which a copy of would be indistinguishable from.)
	if info.kind == ViewKind::Borrow && !info.by_ref && info.clonable && info.mutable && !used_names.contains("clone") {
		writeln!(&mut methods, "\t/// Creates a copy of this {}: a new, independent object holding a clone of the native", s.ident).unwrap();
		if borrowed.is_some() {
			writeln!(&mut methods, "\t/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to").unwrap();
			writeln!(&mut methods, "\t/// either object do not affect the other.").unwrap();
		} else {
			writeln!(&mut methods, "\t/// value. Later changes to either object do not affect the other.").unwrap();
		}
		writeln!(&mut methods, "\tpub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {{").unwrap();
		writeln!(&mut methods, "\t\tlet this_lock = self.inner.read().unwrap();").unwrap();
		writeln!(&mut methods, "\t\tlet native_copy = this_lock.as_ref().expect(\"{}\").derive(|this_guard, _| Clone::clone(this_guard));", info.gone_msg(&native_path)).unwrap();
		writeln!(&mut methods, "\t\tstd::sync::Arc::new(Self {{ inner: std::sync::RwLock::new(Some(native_copy)) }})").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	// What the guard derefs to, as a copy, and the methods it has through that
	write_as_ref_accessors(&mut methods, &s.ident, &native_path, &self_native_ty, false, None, false, Some(&recv), module, resolver, crate_types, uniffi);
	write_deref_methods(&mut methods, &format!("{}", s.ident), &native_path, &self_native_ty, false, None, false, Some(&recv), module, libast, crate_types, uniffi);
	write_deref_serialization(&mut methods, &s.ident, &native_path, &self_native_ty, &recv, resolver, crate_types, uniffi);
	if !methods.is_empty() {
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} {{", s.ident).unwrap();
		w.write_all(&methods).unwrap();
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out (into the method block buffer of the view object of the guard at view_path, which
/// already holds its other methods) a `write` method serializing the mapped object the guard
/// derefs to (see DerefImpl), where that object's native type is serializable and the view has
/// no `write` of its own: natively `guard.write(..)`/`guard.encode()` reach the target's
/// serialization through auto-deref like any of its methods (see write_deref_methods, which
/// passes on the target's inherent methods only), and serializing what a guard gives access to
/// is often the very reason to fetch one (a ChainMonitor's ChannelMonitor). Only views get
/// this: an object which derefs to another has an identity - and possibly a serialization - of
/// its own, which that of its target must not be mistaken for.
fn write_deref_serialization(methods: &mut Vec<u8>, ident: &syn::Ident, view_path: &str, self_native_ty: &str, recv: &ViewRecv, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let (target_path, _) = match deref_impl_of(view_path) {
		Some(Ok(d)) => match deref_target_object(&d, view_path, self_native_ty, resolver, crate_types, uniffi) {
			Ok(target) => target,
			Err(_) => return,
		},
		_ => return,
	};
	let impls_writeable = crate_types.trait_impls.get(&target_path).map(|traits| traits.iter().any(|t| t == SER_WRITEABLE)).unwrap_or(false);
	if !impls_writeable || methods_has_fn(methods, "write") { return; }
	let target_ident = path_ident(&target_path);
	writeln!(methods, "\t/// Serialize the {} this {} dereferences to into a byte array, exactly as", target_ident, ident).unwrap();
	writeln!(methods, "\t/// {}::write does", target_ident).unwrap();
	writeln!(methods, "\tpub fn write(&self) -> Vec<u8> {{").unwrap();
	let guard_ref = write_self_ref(methods, "\t\t", &format!("{}", ident), view_path, false, None, false, Some(recv), uniffi);
	writeln!(methods, "\t\tlightning::util::ser::Writeable::encode(<{} as core::ops::Deref>::deref({}))", self_native_ty, guard_ref).unwrap();
	writeln!(methods, "\t}}").unwrap();
}

/// Evaluates an array length to a literal: an integer literal, a well-known constant (via the
/// well_known_array_len_const table), or simple arithmetic over those (eg `20 * 65`).
fn const_array_len(expr: &syn::Expr, resolver: &ImportResolver) -> Option<u64> {
	match expr {
		syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(len), .. }) => len.base10_parse().ok(),
		syn::Expr::Path(ep) => resolver.maybe_resolve_path(&ep.path)
			.and_then(|p| crate::types::well_known_array_len_const(&p)).and_then(|l| l.parse().ok()),
		syn::Expr::Paren(p) => const_array_len(&p.expr, resolver),
		syn::Expr::Group(g) => const_array_len(&g.expr, resolver),
		syn::Expr::Cast(c) => const_array_len(&c.expr, resolver),
		syn::Expr::Binary(b) => {
			let (left, right) = (const_array_len(&b.left, resolver)?, const_array_len(&b.right, resolver)?);
			match b.op {
				syn::BinOp::Add(_) => left.checked_add(right),
				syn::BinOp::Sub(_) => left.checked_sub(right),
				syn::BinOp::Mul(_) => left.checked_mul(right),
				_ => None,
			}
		},
		_ => None,
	}
}

/// Returns true if the given return mapping is the object at `native_path` itself (possibly in a
/// `Result`), ie the mapped method returns `Self`.
fn ret_is_self(ret: &RetKind, native_path: &str) -> bool {
	let inner = if let RetKind::ResultOk(inner, _) = ret { &**inner } else { ret };
	match inner {
		RetKind::Owned(FieldConv::Obj(path, _))|RetKind::Owned(FieldConv::TakeableObj(path))|
		RetKind::Owned(FieldConv::SharedObj(path, _, _)) => path == native_path,
		_ => false,
	}
}

/// If `inp` is a method's receiver, returns whether it is taken by reference and whether that
/// reference is mutable. Aside from the `self`/`&self`/`&mut self` shorthand, receivers may be
/// spelled as a typed `self: Self`/`self: &Self`/`self: &mut Self` argument (which
/// macro-generated methods taking the receiver's type as a macro argument do), which syn does
/// not parse as a `Receiver`.
fn receiver_of(inp: &syn::FnArg) -> Option<(bool, bool)> {
	fn is_self_ty(ty: &syn::Type) -> bool {
		if let syn::Type::Path(p) = ty { p.qself.is_none() && p.path.is_ident("Self") } else { false }
	}
	match inp {
		syn::FnArg::Receiver(recv) => Some((recv.reference.is_some(), recv.reference.is_some() && recv.mutability.is_some())),
		syn::FnArg::Typed(arg) => {
			if let syn::Pat::Ident(id) = &*arg.pat {
				if id.ident != "self" { return None; }
			} else { return None; }
			match &*arg.ty {
				syn::Type::Reference(r) if is_self_ty(&r.elem) => Some((true, r.mutability.is_some())),
				ty if is_self_ty(ty) => Some((false, false)),
				_ => None,
			}
		},
	}
}

/// Writes out a uniffi-exported wrapper (into the method block buffer) for the given native
/// inherent method, if its receiver, argument, and return types are all mappable. No-receiver
/// associated functions returning Self are mapped as named constructors; other associated
/// functions are not (yet) mappable. Returns the name of the emitted method if one was
/// written, or None with the reason (see skip).
///
/// `view` is given for the methods of a guard exported as a view object (see
/// UniffiTypes::views), which reach the native guard as it describes rather than through an
/// `inner` field holding the native value. A view which holds a guard struct (see
/// ViewRecv::Borrow) maps the methods taking `&mut self` and `self` as well, through the
/// generated lib.rs' OwnedGuard: the native method then runs in a closure which is given the
/// guard at a lifetime it knows nothing about, so that nothing can be stored in the guard
/// which does not live as long as what the guard already borrows from, and nothing borrowing
/// from it can leave. (That is checked by the compiler, not here; what is checked here - see
/// outliving_arg - is that the generated closure will compile.)
fn write_native_method(out: &mut Vec<u8>, m: &syn::ImplItemMethod, native_path: &str, self_native_ty: &str, shared: bool, locked: Option<&HeldIn>, held: bool, view: Option<&ViewRecv>, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, used_names: &HashSet<String>) -> Option<String> {
	let cow = uniffi.cow_objects.contains(native_path);
	// Whether the method is that of a view which holds a guard struct by value, whether that
	// struct is Clone, and what the view says once it is gone
	let (view_holds_guard, view_clonable, view_gone_msg) = match view {
		Some(ViewRecv::Borrow(true, clonable, gone_msg)) => (true, *clonable, gone_msg.clone()),
		_ => (false, false, String::new()),
	};
	if let syn::Visibility::Public(_) = m.vis {} else { return None; }
	if export_status(&m.attrs) != ExportStatus::Export { return None; }
	if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() ||
			m.sig.variadic.is_some() {
		return skip(not_callable_reason(&m.sig));
	}
	// Methods may be generic over secp contexts (whose arguments are skipped entirely) or
	// over Deref parameters which can be substituted like a generic type's (eg
	// BackgroundProcessor::start's many handler parameters)
	let mut merged_substs;
	let param_substs = match secp_only_generics(&m.sig.generics, resolver) {
		Some(_) if where_clause_trivial(&m.sig.generics) => param_substs,
		_ => {
			match resolve_generic_params(&m.sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), false) {
				Some(substs) => {
					merged_substs = param_substs.clone();
					for (name, subst) in substs {
						merged_substs.insert(name, subst);
					}
					&merged_substs
				},
				None => return skip(unresolved_generics_reason(&m.sig.generics)),
			}
		},
	};

	let name = format!("{}", m.sig.ident);
	if used_names.contains(&name) {
		eprintln!("Skipping uniffi mapping of duplicate method {}::{}", native_path, name);
		return skip("another method of the same name is already exported".to_owned());
	}

	// 0 = no receiver, 1 = &self, 2 = &mut self, 3 = consuming self
	let mut receiver = 0;
	// Why the receiver cannot be provided, if it cannot. Only reported once everything else
	// about the method is found mappable: a generic object which need not be shared is only
	// held in an `Arc` (still) where no method requiring otherwise could be mapped anyway
	// (see walk_ast_uniffi), which is then the reason to report.
	let mut receiver_skip = None;
	let mut args = Vec::new();
	// The arguments handing over a trait's handle, with their native types
	let mut handle_args: Vec<(String, &syn::Type)> = Vec::new();
	for inp in m.sig.inputs.iter() {
		match inp {
			_ if receiver_of(inp).is_some() => {
				let (by_ref, mutable) = receiver_of(inp).unwrap();
				// A view which holds a guard struct by value lends it out mutably or hands it
				// over like any other object does its native value; one which re-acquires its
				// guard on every call, or which stands for a shared reference, cannot.
				if view.is_some() && !view_holds_guard && (!by_ref || mutable) {
					return skip(format!("takes `{}self`, while a view which {} only has the guard's `&self` methods to offer", if by_ref { "&mut " } else { "" },
						if let Some(ViewRecv::Lock(_, _, _, _, _)) = view { "takes its lock anew on every call" } else { "stands for a shared reference" }));
				}
				// A builder-style method runs on a copy of the native value, which is stored back
				// (see below): one of a type which is not Clone fails the generation
				if !by_ref && sig_returns_self(&m.sig, native_path, resolver) {
					let clonable = match uniffi.views.get(native_path) {
						Some(info) if view.is_some() => info.clonable,
						_ => crate_types.is_clonable(&format!("crate::{}", native_path)),
					};
					if !clonable {
						BUILDER_STYLE_ERRORS.with(|errors| errors.borrow_mut().insert(format!("{}::{}", path_ident(native_path), m.sig.ident)));
						return skip(BUILDER_STYLE_NEEDS_CLONE.to_owned());
					}
				}
				if !by_ref {
					// Consuming methods are mapped by consuming a clone of the native object
					// (the wrapper remains usable, unlike the native semantics), or, for
					// option-held (non-Clone) objects, by taking the native object out of the
					// wrapper (which can no longer be used, like the native semantics).
					// Objects held inside a lock wrapper are only ever accessed through its lock.
					// (The guard a view holds can always be taken out of it, if it is not Clone.)
					if view.is_none() && (locked.is_some() || (!held && !crate_types.is_clonable(&format!("crate::{}", native_path)))) {
						receiver_skip = Some("consumes `self`, which cannot be taken out of its wrapper");
					}
					receiver = 3;
				} else if mutable {
					// Shared (generic machinery) objects cannot be mutated through their Arc,
					// but objects held inside a lock wrapper can take its write lock. (Generic objects
					// whose Arc no other native object needs are not shared, see
					// walk_ast_uniffi.)
					if shared && locked.is_none() {
						receiver_skip = Some("takes `&mut self` on an object whose native value is shared (with other native objects, as the substitution of their generic parameters, or with its views) via an `Arc`");
					}
					receiver = 2;
				} else {
					receiver = 1;
				}
			},
			syn::FnArg::Receiver(_) => unreachable!(),
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return skip("an argument is a pattern".to_owned()); };
				let arg_ty = subst_self(&arg.ty, self_native_ty);
				match map_arg_ty_or_inout(&arg_ty, resolver, crate_types, uniffi, param_substs) {
					Some(conv) => {
						if conv.passes_trait_handle() { handle_args.push((arg_name.clone(), &*arg.ty)); }
						args.push((arg_name, conv));
					},
					None => return skip(format!("argument `{}: {}` has no mapping", arg_name, src_str(&arg.ty))),
				}
			},
		}
	}

	// A guard which a view holds keeps its lifetimes from one call to the next, so what a method
	// taking it mutably or by value is given cannot be a temporary of that one call
	// (which the closure the method runs in would not compile with, see above). The same goes
	// for a lifetime-bound struct held as an object at `'static` (see decide_lifetime_objects),
	// and for what its constructors are given: nothing passed in for one call is `'static`.
	let static_obj = view.is_none() && uniffi.lifetime_structs.contains(native_path);
	if (view_holds_guard && receiver >= 2) || (static_obj && receiver != 1) {
		if let Some((arg_name, arg_ty)) = outliving_arg(&m.sig, static_obj, resolver, &|_| false) {
			return skip(format!("argument `{}: {}` would have to live for as long as the `{}` itself borrows for, which nothing passed in for one call does", arg_name, arg_ty, path_ident(native_path)));
		}
		if sig_bounds_lifetimes(&m.sig) {
			return skip("bounds one of its lifetimes by another, which may be that of what the object borrows from".to_owned());
		}
	}

	// A builder-style method (see below) of a guard which a view holds returns that guard, which
	// is stored back into the view rather than mapped as a return value
	let view_in_place = view_holds_guard && receiver == 3 && sig_returns_self(&m.sig, native_path, resolver);
	let ret = match &m.sig.output {
		syn::ReturnType::Default => RetKind::Unit,
		syn::ReturnType::Type(_, ty) if view_in_place => {
			let err_ty = match &**ty {
				syn::Type::Path(p) if resolver.maybe_resolve_path(&p.path).as_deref() == Some("Result") => nth_type_arg(&p.path, 1),
				_ => None,
			};
			match err_ty {
				Some(err_ty) => match map_err_ty(err_ty, resolver, crate_types, uniffi) {
					Some(err) => RetKind::ResultOk(Box::new(RetKind::Unit), err),
					None => return skip(format!("return type `{}` has no mapping", src_str(&**ty))),
				},
				None => RetKind::Unit,
			}
		},
		syn::ReturnType::Type(_, ty) => {
			let ret_ty = subst_self(&ty, self_native_ty);
			// A value typed as one of the type's parameters is returned as what that parameter
			// is substituted with (eg the shared object a `G: Deref<Target = NetworkGraph<L>>`
			// is), just as a field typed as the parameter is (see FieldConv::ParamObj)
			let mapped = map_ret_ty_intern(&ret_ty, resolver, crate_types, uniffi, true).or_else(|| {
				let substs = param_substs.iter().filter(|(_, subst)| !subst.is_unit()).map(|(param, subst)| (param.clone(), subst.clone())).collect();
				let outer = uniffi.current_param_substs.replace(substs);
				let ret = map_ret_ty_intern(&ret_ty, resolver, crate_types, uniffi, true);
				*uniffi.current_param_substs.borrow_mut() = outer;
				ret
			});
			match mapped {
				Some(ret) => ret,
				None => return skip(format!("return type `{}` has no mapping", src_str(&**ty))),
			}
		},
	};

	// In-out buffers are returned alongside the method's own return value
	let inout = match map_inout_ret(&args, &ret, uniffi) {
		Ok(inout) => inout,
		Err(reason) => return skip(reason),
	};

	let is_ctor = receiver == 0;
	if is_ctor && view.is_some() {
		return skip("is an associated function of a lifetime-bound guard, which only the methods returning it construct".to_owned());
	}
	if is_ctor && inout.is_some() {
		return skip("is an associated function with an in-out buffer argument, which a constructor cannot return".to_owned());
	}
	if is_ctor {
		// Associated functions can only be mapped if they return Self (as named constructors)
		let inner = if let RetKind::ResultOk(inner, _) = &ret { &**inner } else { &ret };
		match inner {
			RetKind::Owned(FieldConv::Obj(path, _)) if path == native_path => {},
			RetKind::Owned(FieldConv::TakeableObj(path)) if path == native_path => {},
			RetKind::Owned(FieldConv::SharedObj(path, _, _)) if path == native_path => {},
			_ => return skip("is an associated function which does not return `Self`".to_owned()),
		}
	}
	// Methods which cannot keep their name in some target language are exported under another
	let native_name = name;
	let name = exported_method_name(&native_name, args.iter().filter(|(_, conv)| !matches!(conv, ArgConv::SkipSecp(_))).count(), is_ctor, used_names);
	let err_ty = ret.err_ty();
	let body_indent = "\t\t";
	// Builder-style methods - those consuming `self` and returning `Self` (or a `Result` of it) -
	// update the object in place and return the object itself (the receiver's own `Arc`), so
	// that foreign callers can chain such calls or make them as statements for their effect,
	// where a native caller would rebind the builder. (Mapping them like other consuming
	// methods, on a clone which is returned as a new object, silently drops the update of any
	// caller not using the return value.) Shared objects cannot be updated through their
	// `Arc`, so have no such methods.
	let in_place = view_in_place || (receiver == 3 && ret_is_self(&ret, native_path));
	if in_place && inout.is_some() {
		return skip("is a builder-style method with an in-out buffer argument, which it cannot return alongside the object".to_owned());
	}
	if in_place && shared && receiver_skip.is_none() {
		receiver_skip = Some("consumes `self` and returns `Self`, which would have to update in place an object whose native value is shared (with other native objects, as the substitution of their generic parameters, or with its views) via an `Arc`");
	}
	if let Some(reason) = receiver_skip { return skip(reason.to_owned()); }

	// A method returning a reference to a mapped object natively hands out a copy of it here
	let mut copy_note = Vec::new();
	if receiver != 0 && ret.copies_objects_out() {
		write_copy_out_docs(&mut copy_note, "\t", path_ident(native_path), None);
	}
	writeln_docs_with_note(out, &m.attrs, "\t", 1500, &copy_note);
	if in_place {
		writeln!(out, "\t///").unwrap();
		writeln!(out, "\t/// (Updates this object in place and returns it: calls may be chained, or made for their").unwrap();
		if err_ty.is_some() {
			writeln!(out, "\t/// effect alone. If the call fails this object is left unchanged.)").unwrap();
		} else {
			writeln!(out, "\t/// effect alone.)").unwrap();
		}
	}
	writeln_renamed_method_docs(out, &native_name, &name);
	// What is handed a trait implementation it may hold on to keeps that alive: the object a
	// constructor returns, or the object a method is called on, where the implementation's type
	// is one the object can hold a value of (see unretainable_params) - a parameter of the
	// object's own type, or of the method if that is bounded by a lifetime.
	// What a method returns holds an implementation whose type is a parameter of the method
	// which the returned type holds (eg a builder taking its wallet).
	{
		let ident = path_ident(native_path);
		let ret_ty = match &m.sig.output { syn::ReturnType::Type(_, ty) => Some(&**ty), _ => None };
		let declared: HashSet<String> = type_param_names(&m.sig.generics).collect();
		let (only_used_by_ret, only_used_by_this) = (unretainable_params(&m.sig.generics, ret_ty), unretainable_params(&m.sig.generics, None));
		let held_by_ret: HashSet<String> = declared.iter().filter(|name| ret_ty.map(|ret| ty_holds_param(ret, name)).unwrap_or(false)).cloned().collect();
		let (mut kept_by_ret, mut kept_by_this) = (Vec::new(), Vec::new());
		for (arg_name, ty) in handle_args.iter() {
			if is_ctor {
				if !ty_names_param(ty, &only_used_by_ret) { kept_by_ret.push(arg_name.clone()); }
			} else if ty_names_param(ty, &held_by_ret) {
				kept_by_ret.push(arg_name.clone());
			} else if !ty_names_param(ty, &only_used_by_this) {
				kept_by_this.push(arg_name.clone());
			}
		}
		if !kept_by_ret.is_empty() {
			writeln!(out, "\t///").unwrap();
			writeln_kept_alive_docs(out, "\t", &returned_value_name(ret_ty.expect("a returned value has a type"), Some(ident)), &kept_by_ret, is_ctor);
		}
		if !kept_by_this.is_empty() {
			writeln!(out, "\t///").unwrap();
			writeln_kept_alive_docs(out, "\t", &format!("This {}", ident), &kept_by_this, true);
		}
	}
	if is_ctor {
		// A lock wrapper's object is the handle of the trait bounding its parameter (see
		// writeln_uniffi_object), which its constructor builds from an implementation
		if let Some(lw) = uniffi.lock_wrappers.get(native_path).filter(|lw| lw.active) {
			for (arg_name, conv) in args.iter() {
				if matches!(conv, ArgConv::Param(ParamSubst::Dispatch(dispatch)) if dispatch.foreign.is_some()) {
					writeln!(out, "\t///").unwrap();
					writeln_handle_ctor_lifetime_docs(out, &handle_ident(path_ident(&lw.bound)), arg_name, true);
				}
			}
		}
		writeln!(out, "\t#[uniffi::constructor]").unwrap();
	}
	write!(out, "\tpub fn {}(", name).unwrap();
	let mut first_arg = true;
	if in_place {
		write!(out, "self: std::sync::Arc<Self>").unwrap();
		first_arg = false;
	} else if receiver != 0 {
		write!(out, "&self").unwrap();
		first_arg = false;
	}
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		if !first_arg { write!(out, ", ").unwrap(); }
		first_arg = false;
		write!(out, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	write!(out, ")").unwrap();
	let ok_ty = if is_ctor { Some("Self".to_owned()) } else if view_in_place { Some("std::sync::Arc<Self>".to_owned()) }
		else if let Some(inout) = &inout { Some(inout.ok_ty.clone()) } else { ret.uniffi_ok_ty() };
	if let Some(err_ty) = &err_ty {
		write!(out, " -> Result<{}, {}>", ok_ty.unwrap_or_else(|| "()".to_owned()), err_ty).unwrap();
	} else if let Some(ty) = &ok_ty {
		write!(out, " -> {}", ty).unwrap();
	}
	writeln!(out, " {{").unwrap();

	// Views passed as arguments are bound first: using a freed view panics, which must not
	// happen while this object's write lock is held (and would be poisoned)
	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(out, "{}{}", body_indent, stmt).unwrap(); }
	}
	// Objects passed by moving them out of their wrappers are taken first as well: that panics
	// if the object passed was consumed already, which must not happen with this object's lock
	// held (it would be poisoned) or, for an option-held object updated in place, with its own
	// native value taken out (it would be lost).
	fn moves_obj(conv: &FieldConv) -> bool {
		match conv {
			FieldConv::TakeableObj(_) => true,
			FieldConv::SharedObj(_, _, Some(held_in)) => !held_in.clonable,
			FieldConv::List(inner)|FieldConv::Opt(inner) => moves_obj(inner),
			_ => false,
		}
	}
	let moved = |conv: &ArgConv| receiver != 0 && match conv {
		ArgConv::Owned(field_conv) => moves_obj(field_conv),
		ArgConv::Consume(_, _, _) => true,
		_ => false,
	};
	for (arg_name, conv) in args.iter() {
		if moved(conv) {
			writeln!(out, "{}let moved_{}: {} = {};", body_indent, arg_name, conv.owned_native_ty().expect("moved arguments are owned"), conv.conv_expr(arg_name)).unwrap();
		}
	}
	// Bind the receiver (or, for consuming methods, a clone of the native object) as a named
	// local so that returned references outlive the call statement
	let consumed_msg = format!("{} was consumed by an earlier call and can no longer be used", path_ident(native_path));
	if view_in_place {
		// The guard a view holds is updated in place like the native value of any other object
		// (see below), under the view's write lock, via a copy which is stored back on success.
		// (The guard is Clone: a builder-style method of one which is not fails the generation.)
		let mut call_args = String::new();
		for (idx, (arg_name, conv)) in args.iter().enumerate() {
			if idx != 0 { call_args.push_str(", "); }
			call_args.push_str(&if moved(conv) { format!("moved_{}", arg_name) } else { conv.conv_expr(arg_name) });
		}
		let err = if let RetKind::ResultOk(_, err) = &ret { Some(err) } else { None };
		writeln!(out, "\t\t{{").unwrap();
		writeln!(out, "\t\t\tlet mut this_lock = self.inner.write().unwrap();").unwrap();
		// (The lock is released before panicking on a view which is gone, so that it is not
		// poisoned and every later use reports the same thing)
		writeln!(out, "\t\t\tif this_lock.is_none() {{ drop(this_lock); panic!(\"{}\"); }}", view_gone_msg).unwrap();
		assert!(view_clonable, "builder-style methods are only written for types which are Clone");
		{
			writeln!(out, "\t\t\tlet this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {{").unwrap();
			writeln!(out, "\t\t\t\tlet mut ret = Clone::clone(&*this_guard).{}({});", m.sig.ident, call_args).unwrap();
			match err {
				Some(err) => {
					writeln!(out, "\t\t\t\tmatch ret {{").unwrap();
					writeln!(out, "\t\t\t\t\tOk(res) => {{ *this_guard = res; Ok(()) }},").unwrap();
					writeln!(out, "\t\t\t\t\t{}", err.arm()).unwrap();
					writeln!(out, "\t\t\t\t}}").unwrap();
				},
				None => writeln!(out, "\t\t\t\t*this_guard = ret;").unwrap(),
			}
			writeln!(out, "\t\t\t}});").unwrap();
			if err.is_some() {
				writeln!(out, "\t\t\tif let Err(e) = this_res {{ return Err(e); }}").unwrap();
			}
		}
		writeln!(out, "\t\t}}").unwrap();
		writeln!(out, "\t\t{}", if err.is_some() { "Ok(self)" } else { "self" }).unwrap();
		writeln!(out, "\t}}").unwrap();
		return Some(name);
	}
	if in_place {
		// The native value is replaced under the wrapper's write lock, held across the call so
		// that concurrent in-place updates apply one after the other. The object is updated via
		// a copy which is only stored back on success, so a failed call leaves it exactly as it
		// was. (Its type is Clone: a builder-style method of one which is not fails the
		// generation, as its value would have to be taken out of the object for the call, and
		// would be gone if that failed.) Objects views borrow from (see UniffiTypes::cow_objects)
		// get a new Arc of the result: a view of the previous value keeps its share of that, as
		// with any other mutation of the object.
		assert!(!held, "builder-style methods are only written for types which are Clone");
		let (store_pfx, store_sfx) = if cow { ("std::sync::Arc::new(", ")") } else { ("", "") };
		writeln!(out, "\t\t{{").unwrap();
		writeln!(out, "\t\t\tlet mut this_guard = self.inner.write().unwrap();").unwrap();
		writeln!(out, "\t\t\tlet mut this = Clone::clone({}this_guard);", value_deref(cow)).unwrap();
		write!(out, "\t\t\tlet mut ret = this.{}(", m.sig.ident).unwrap();
		for (idx, (arg_name, conv)) in args.iter().enumerate() {
			if idx != 0 { write!(out, ", ").unwrap(); }
			if moved(conv) {
				write!(out, "moved_{}", arg_name).unwrap();
			} else {
				write!(out, "{}", conv.conv_expr(arg_name)).unwrap();
			}
		}
		writeln!(out, ");").unwrap();
		if let RetKind::ResultOk(_, err) = &ret {
			writeln!(out, "\t\t\tmatch ret {{").unwrap();
			writeln!(out, "\t\t\t\tOk(res) => {{ *this_guard = {}res{}; }},", store_pfx, store_sfx).unwrap();
			writeln!(out, "\t\t\t\t{} => return Err({}),", err.pat(), err.conv_expr("e")).unwrap();
			writeln!(out, "\t\t\t}}").unwrap();
			writeln!(out, "\t\t}}").unwrap();
			writeln!(out, "\t\tOk(self)").unwrap();
		} else {
			writeln!(out, "\t\t\t*this_guard = {}ret{};", store_pfx, store_sfx).unwrap();
			writeln!(out, "\t\t}}").unwrap();
			writeln!(out, "\t\tself").unwrap();
		}
		writeln!(out, "\t}}").unwrap();
		return Some(name);
	}
	// (Where the native call runs in a closure - see the views below - it and the conversion of
	// what it returns are indented once more, and followed by the closure's end)
	let mut call_indent = body_indent;
	let mut call_close = None;
	match receiver {
		1 if view.is_some() => {
			for stmt in view.unwrap().bind_stmts(native_path, "self", "this_guard") {
				writeln!(out, "\t\t{}", stmt).unwrap();
			}
		},
		// A guard which a view holds is lent out mutably, under the view's write lock, to a
		// closure which is given it at a lifetime of the helper's choosing (see the generated
		// lib.rs' OwnedGuard::with_mut): everything the method returns is converted to owned
		// values before the closure ends. (The lock is released before panicking on a view which
		// is gone, so that it is not poisoned.)
		2 if view_holds_guard => {
			writeln!(out, "\t\tlet mut this_lock = self.inner.write().unwrap();").unwrap();
			writeln!(out, "\t\tif this_lock.is_none() {{ drop(this_lock); panic!(\"{}\"); }}", view_gone_msg).unwrap();
			writeln!(out, "\t\tthis_lock.as_mut().unwrap().with_mut(|this_guard| {{").unwrap();
			call_indent = "\t\t\t";
			call_close = Some("\t\t})");
		},
		// A method consuming the guard runs on a copy of it where it is Clone (as for any other
		// object, see above), made through the view's read lock like a `&self` method's guard...
		3 if view_holds_guard && view_clonable => {
			for stmt in view.unwrap().bind_stmts(native_path, "self", "this_guard") {
				writeln!(out, "\t\t{}", stmt).unwrap();
			}
			writeln!(out, "\t\tlet mut this = Clone::clone(this_guard);").unwrap();
		},
		// ...and otherwise takes the guard out of the view, which can no longer be used: the
		// method runs in a closure given the guard by value, and what the guard borrowed from is
		// released once it returns (see the generated lib.rs' OwnedGuard::consume). The write
		// lock is only held for the taking.
		3 if view_holds_guard => {
			writeln!(out, "\t\tlet this_holder = self.inner.write().unwrap().take();").unwrap();
			writeln!(out, "\t\tlet this_holder = this_holder.expect(\"{}\");", view_gone_msg).unwrap();
			writeln!(out, "\t\tthis_holder.consume(|mut this| {{").unwrap();
			call_indent = "\t\t\t";
			call_close = Some("\t\t})");
		},
		1 if locked.is_some() => {
			writeln!(out, "\t\tlet this_guard = {};", locked.unwrap().read_guard("self")).unwrap();
			writeln!(out, "\t\tlet mut this_lock = {};", locked.unwrap().variant_ref("&*this_guard")).unwrap();
		},
		1 if held => {
			writeln!(out, "\t\tlet this_guard = self.inner.read().unwrap();").unwrap();
			writeln!(out, "\t\tlet mut this_lock = this_guard.as_ref().expect(\"{}\");", consumed_msg).unwrap();
		},
		1 if !shared => writeln!(out, "\t\tlet mut this_lock = self.inner.read().unwrap();").unwrap(),
		2 if locked.is_some() => {
			writeln!(out, "\t\tlet mut this_guard = {};", locked.unwrap().write_guard("self")).unwrap();
			writeln!(out, "\t\tlet mut this_lock = {};", locked.unwrap().variant_mut("&mut *this_guard")).unwrap();
		},
		2 if held => {
			writeln!(out, "\t\tlet mut this_guard = self.inner.write().unwrap();").unwrap();
			writeln!(out, "\t\tlet mut this_lock = this_guard.as_mut().expect(\"{}\");", consumed_msg).unwrap();
		},
		2 if cow => {
			// (If a view still borrows from the current value, the object moves on to a copy of it)
			if unshare_kind(native_path, crate_types, uniffi) == Unshare::Refuse {
				// (The value cannot be copied: the object refuses to change while a view shares it)
				writeln!(out, "\t\tlet mut this_guard = crate::write_unshared(&self.inner, \"{}\");", path_ident(native_path)).unwrap();
				writeln!(out, "\t\tlet mut this_lock = &mut *this_guard;").unwrap();
			} else {
				writeln!(out, "\t\tlet mut this_guard = self.inner.write().unwrap();").unwrap();
				writeln!(out, "\t\tlet mut this_lock = {};", value_mut_expr(native_path, "this_guard", crate_types, uniffi)).unwrap();
			}
		},
		2 => writeln!(out, "\t\tlet mut this_lock = self.inner.write().unwrap();").unwrap(),
		3 if shared => writeln!(out, "\t\tlet mut this = Clone::clone(&*self.inner);").unwrap(),
		// (The write guard is a temporary dropped at the end of the statement, so a consuming
		// method which blocks - eg BackgroundProcessor::join - does not hold the wrapper's lock)
		3 if held => writeln!(out, "\t\tlet mut this = self.inner.write().unwrap().take().expect(\"{}\");", consumed_msg).unwrap(),
		3 => writeln!(out, "\t\tlet mut this = Clone::clone({}self.inner.read().unwrap());", value_deref(cow)).unwrap(),
		_ => {},
	}
	write!(out, "{}let mut ret = ", call_indent).unwrap();
	match receiver {
		0 => {
			// Note the angle brackets, required for associated fns on instantiated generic types
			write!(out, "<{}>::{}(", self_native_ty, m.sig.ident).unwrap();
		},
		1 if view.is_some() => write!(out, "this_guard.{}(", m.sig.ident).unwrap(),
		2 if view_holds_guard => write!(out, "this_guard.{}(", m.sig.ident).unwrap(),
		1 if shared && locked.is_none() => write!(out, "self.inner.{}(", m.sig.ident).unwrap(),
		1|2 => write!(out, "this_lock.{}(", m.sig.ident).unwrap(),
		3 => write!(out, "this.{}(", m.sig.ident).unwrap(),
		_ => unreachable!(),
	}
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(out, ", ").unwrap(); }
		if moved(conv) {
			write!(out, "moved_{}", arg_name).unwrap();
		} else {
			write!(out, "{}", conv.conv_expr(arg_name)).unwrap();
		}
	}
	writeln!(out, ");").unwrap();

	let wrap_self = |expr: &str| wrap_self_expr(shared, locked, held, cow, expr);
	let inout_ok = |expr: &str| inout.as_ref().map(|inout| inout.ok_expr(expr)).unwrap_or_default();
	let ok_override: Option<&dyn Fn(&str) -> String> = if is_ctor { Some(&wrap_self) } else if inout.is_some() { Some(&inout_ok) } else { None };
	if let (Some(_), RetKind::Unit) = (&inout, &ret) {
		writeln!(out, "{}{}", call_indent, inout_ok("ret")).unwrap();
	} else {
		ret.write_ret_conv(out, call_indent, ok_override);
	}
	if let Some(close) = call_close { writeln!(out, "{}", close).unwrap(); }
	writeln!(out, "\t}}").unwrap();
	Some(name)
}

/// Writes out a uniffi-exported wrapper for the given native free-standing function, if its
/// argument and return types are all mappable.
fn write_free_fn<W: Write>(w: &mut W, f: &syn::ItemFn, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	if let syn::Visibility::Public(_) = f.vis {} else { return; }
	if export_status(&f.attrs) != ExportStatus::Export { return; }
	if f.sig.asyncness.is_some() || f.sig.unsafety.is_some() || f.sig.abi.is_some() ||
			f.sig.variadic.is_some() {
		note_unmapped(module, format!("{}", f.sig.ident), not_callable_reason(&f.sig));
		return;
	}
	let name = format!("{}", f.sig.ident);
	let unresolved_generics = || unresolved_generics_reason(&f.sig.generics);
	// Functions generic over substitutable Deref parameters (eg read_channel_monitors) resolve
	// them like generic types' parameters; otherwise only secp context generics are allowed.
	let param_substs: HashMap<String, ParamSubst> = if secp_only_generics(&f.sig.generics, resolver).is_some() {
		if !where_clause_trivial(&f.sig.generics) {
			note_unmapped(module, name, unresolved_generics());
			return;
		}
		HashMap::new()
	} else {
		match resolve_generic_params(&f.sig.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), false) {
			Some(substs) => substs.into_iter().collect(),
			None => {
				note_unmapped(module, name, unresolved_generics());
				return;
			},
		}
	};

	let mut args = Vec::new();
	// The arguments handing over a trait implementation which what the function returns may hold
	// on to (see unretainable_params)
	let ret_ty = match &f.sig.output { syn::ReturnType::Type(_, ty) => Some(&**ty), _ => None };
	let only_used = unretainable_params(&f.sig.generics, ret_ty);
	let mut kept: Vec<String> = Vec::new();
	for inp in f.sig.inputs.iter() {
		match inp {
			syn::FnArg::Receiver(_) => return,
			syn::FnArg::Typed(arg) => {
				let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
					format!("{}", id.ident)
				} else { return; };
				match map_arg_ty_or_inout(&arg.ty, resolver, crate_types, uniffi, &param_substs) {
					Some(conv) => {
						if conv.passes_trait_handle() && !ty_names_param(&arg.ty, &only_used) { kept.push(arg_name.clone()); }
						args.push((arg_name, conv));
					},
					None => {
						note_unmapped(module, name, format!("argument `{}: {}` has no mapping", arg_name, src_str(&arg.ty)));
						return;
					},
				}
			},
		}
	}
	let ret = match map_ret_ty(&f.sig.output, resolver, crate_types, uniffi) {
		Some(ret) => ret,
		None => {
			let ret_str = if let syn::ReturnType::Type(_, ty) = &f.sig.output { src_str(&**ty) } else { String::new() };
			note_unmapped(module, name, format!("return type `{}` has no mapping", ret_str));
			return;
		},
	};
	// In-out buffers are returned alongside the function's own return value
	let inout = match map_inout_ret(&args, &ret, uniffi) {
		Ok(inout) => inout,
		Err(reason) => {
			note_unmapped(module, name, reason);
			return;
		},
	};

	// uniffi exposes functions in a single flat namespace, so function names must be unique
	// crate-wide (which they generally are, as the C bindings also flatten them).
	if !claimed_fn_names.insert(name.clone()) {
		eprintln!("Skipping uniffi mapping of {}::{} as another function with the same name exists", module, name);
		note_unmapped(module, name, "another function of the same name is already exported".to_owned());
		return;
	}

	let err_ty = ret.err_ty();

	writeln!(w, "").unwrap();
	let mut kept_note = Vec::new();
	if let (Some(ret_ty), false) = (ret_ty, kept.is_empty()) {
		writeln_kept_alive_docs(&mut kept_note, "", &returned_value_name(ret_ty, None), &kept, false);
	}
	writeln_docs_with_note(w, &f.attrs, "", 1500, &kept_note);
	writeln!(w, "#[uniffi::export]").unwrap();
	write!(w, "pub fn {}(", name).unwrap();
	let mut first_arg = true;
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		if !first_arg { write!(w, ", ").unwrap(); }
		first_arg = false;
		write!(w, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
	}
	write!(w, ")").unwrap();
	let ok_ty = if let Some(inout) = &inout { Some(inout.ok_ty.clone()) } else { ret.uniffi_ok_ty() };
	if let Some(err_ty) = &err_ty {
		write!(w, " -> Result<{}, {}>", ok_ty.unwrap_or_else(|| "()".to_owned()), err_ty).unwrap();
	} else if let Some(ty) = ok_ty {
		write!(w, " -> {}", ty).unwrap();
	}
	writeln!(w, " {{").unwrap();

	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(w, "\t{}", stmt).unwrap(); }
	}
	write!(w, "\tlet mut ret = {}::{}(", module, f.sig.ident).unwrap();
	for (idx, (arg_name, conv)) in args.iter().enumerate() {
		if idx != 0 { write!(w, ", ").unwrap(); }
		write!(w, "{}", conv.conv_expr(arg_name)).unwrap();
	}
	writeln!(w, ");").unwrap();

	let inout_ok = |expr: &str| inout.as_ref().map(|inout| inout.ok_expr(expr)).unwrap_or_default();
	if let (Some(_), RetKind::Unit) = (&inout, &ret) {
		writeln!(w, "\t{}", inout_ok("ret")).unwrap();
	} else {
		ret.write_ret_conv(w, "\t", if inout.is_some() { Some(&inout_ok) } else { None });
	}
	writeln!(w, "}}").unwrap();
}

/// The exported type aliases of a generic struct (InitFeatures = Features<InitContext>) whose
/// arguments implement the bounds of the given generic impl block on that struct (eg
/// `impl<T: sealed::DataLossProtect> Features<T>`, possibly inside a private submodule like
/// Features' `mod sealed`). `module` is the (public) module the aliases live in; `resolver`
/// resolves paths in the impl's scope.
fn aliases_meeting_impl_bounds(i: &syn::ItemImpl, resolved: &str, module: &str, resolver: &ImportResolver, alias_resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Vec<String> {
	let mut res = Vec::new();
	if !where_clause_trivial(&i.generics) { return res; }
	let aliases = match crate_types.reverse_alias_map.get(resolved) { Some(aliases) => aliases, None => return res };
	'aliases: for (alias_resolved, arguments) in aliases.iter() {
		if !uniffi.objects.contains_key(alias_resolved) { continue; }
		// Only aliases in the same module as the impl (as the arguments
		// are resolved with its resolver)
		if alias_resolved.rsplitn(2, "::").nth(1) != Some(module) { continue; }
		let alias_args: Vec<&syn::GenericArgument> = match arguments {
			syn::PathArguments::AngleBracketed(a) => a.args.iter().collect(),
			_ => continue,
		};
		for (idx, gen) in i.generics.params.iter().enumerate() {
			let tp = match gen {
				syn::GenericParam::Type(tp) => tp,
				syn::GenericParam::Lifetime(_) => continue,
				syn::GenericParam::Const(_) => continue 'aliases,
			};
			let arg_resolved = match alias_args.get(idx) {
				Some(syn::GenericArgument::Type(syn::Type::Path(ap))) =>
					match alias_resolver.maybe_resolve_path(&ap.path) {
						Some(r) => r,
						None => continue 'aliases,
					},
				_ => continue 'aliases,
			};
			for bound in tp.bounds.iter() {
				if let syn::TypeParamBound::Trait(tb) = bound {
					let impls = match crate_types.trait_impls.get(&arg_resolved) {
						Some(impls) => impls,
						None => continue 'aliases,
					};
					// Bounds on traits in private modules (Features'
					// `sealed::*`) may not resolve; match those by name
					let by_name = match tb.path.get_ident() {
						Some(id) => {
							let suffix = format!("::{}", id);
							impls.iter().any(|t| t.ends_with(&suffix))
						},
						None => false,
					};
					let bound_ok = match resolver.maybe_resolve_path(&tb.path) {
						Some(bound_resolved) => impls.contains(&bound_resolved) || by_name,
						None => by_name,
					};
					if !bound_ok { continue 'aliases; }
				}
			}
		}
		res.push(alias_resolved.clone());
	}
	res
}

/// Collects the methods of a generic impl block on a generic struct with exported type aliases
/// into each alias whose arguments implement the impl's bounds (see aliases_meeting_impl_bounds).
fn collect_alias_impl_methods<'a>(i: &'a syn::ItemImpl, resolved: &str, module: &str, resolver: &ImportResolver, alias_resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, impl_methods: &mut HashMap<String, Vec<(&'a syn::ImplItemMethod, HashMap<String, ParamSubst>)>>) {
	for alias_resolved in aliases_meeting_impl_bounds(i, resolved, module, resolver, alias_resolver, crate_types, uniffi).iter() {
		for impl_item in i.items.iter() {
			if let syn::ImplItem::Method(m) = impl_item {
				// A method returning the impl's own type spelled out rather than as `Self`
				// (`fn from_le_bytes(flags: Vec<u8>) -> Features<T>`) returns the alias it is
				// collected into, which only `Self` names here (`T` is not in scope where the
				// alias' methods are mapped). The rewritten method has to outlive the AST
				// borrow the collected methods are tied to, so it is leaked (this is a
				// short-lived process, and there are a handful of such methods).
				let m: &'a syn::ImplItemMethod = match &m.sig.output {
					syn::ReturnType::Type(arrow, ty) if **ty == *i.self_ty => {
						let mut returning_self = m.clone();
						returning_self.sig.output = syn::ReturnType::Type(arrow.clone(),
							Box::new(syn::parse_str("Self").expect("`Self` is a type")));
						Box::leak(Box::new(returning_self))
					},
					_ => m,
				};
				impl_methods.entry(alias_resolved.clone()).or_insert_with(Vec::new).push((m, HashMap::new()));
			}
		}
	}
}

/// Writes out a free function deserializing a native tuple (eg `(BlockHash, ChannelMonitor)`)
/// via a `ReadableArgs` impl on the tuple - the analog of the C bindings' `C2Tuple_*_read`
/// functions. The function is named `{snake_case_object}_read` after the tuple's mapped object
/// element, takes the deserialization args as arguments (the elements of a tuple args type,
/// or - for an args struct like `ChannelManagerReadArgs` - the arguments of the struct's `new`
/// constructor, which is called internally so the lifetime-bound struct never escapes), and
/// returns the tuple's synthesized Record.
fn write_tuple_read_fn<W: Write>(w: &mut W, self_ty: &syn::Type, args_ty: &syn::Type, generics: &syn::Generics, items: &[syn::Item], resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	let tup = if let syn::Type::Tuple(tup) = self_ty { tup } else { return; };
	let mut obj_ident = None;
	for elem in tup.elems.iter() {
		if let syn::Type::Path(p) = elem {
			if let Some(resolved) = resolver.maybe_resolve_path(&p.path) {
				if uniffi.objects.contains_key(&resolved) {
					obj_ident = Some(resolved.rsplitn(2, "::").next().unwrap().to_owned());
				}
			}
		}
	}
	let obj_ident = match obj_ident { Some(obj_ident) => obj_ident, None => return };
	fn has_type_params(generics: &syn::Generics) -> bool {
		generics.params.iter().any(|p| if let syn::GenericParam::Type(_) = p { true } else { false })
	}
	let param_substs: HashMap<String, ParamSubst> = if has_type_params(generics) {
		match resolve_generic_params(generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
			Some(substs) => substs.into_iter().collect(),
			None => return,
		}
	} else { HashMap::new() };
	let ret_conv = match map_field_ty(self_ty, resolver, crate_types, uniffi, false) {
		Some(conv) => conv,
		None => return,
	};

	let mut args: Vec<(String, ArgConv)> = Vec::new();
	// The arguments which what is read may hold on to (see unretainable_params): those handing
	// over a trait's handle whose type is one the returned tuple can hold a value of
	let only_used = unretainable_params(generics, Some(self_ty));
	let mut kept: Vec<String> = Vec::new();
	let args_expr;
	match args_ty {
		syn::Type::Tuple(args_tup) => {
			for (idx, ty) in args_tup.elems.iter().enumerate() {
				match map_arg_ty(ty, resolver, crate_types, uniffi, &param_substs) {
					Some(conv) => {
						let name = format!("arg_{}", tuple_field_name(idx));
						if conv.passes_trait_handle() && !ty_names_param(ty, &only_used) { kept.push(name.clone()); }
						args.push((name, conv));
					},
					None => return,
				}
			}
			args_expr = format!("({})", args.iter().map(|(name, conv)| conv.conv_expr(name)).collect::<Vec<_>>().join(", "));
		},
		syn::Type::Path(args_p) => {
			// An args struct: collapse its `new` constructor's arguments into ours
			let args_ident = format!("{}", args_p.path.segments.last().unwrap().ident);
			let args_resolved = match resolver.maybe_resolve_path(&args_p.path) {
				Some(resolved) => resolved,
				None => return,
			};
			let mut found = None;
			for item in items.iter() {
				if let syn::Item::Impl(ai) = item {
					if ai.trait_.is_some() { continue; }
					if let syn::Type::Path(sp) = &*ai.self_ty {
						if format!("{}", sp.path.segments.last().unwrap().ident) != args_ident { continue; }
						for impl_item in ai.items.iter() {
							if let syn::ImplItem::Method(m) = impl_item {
								if format!("{}", m.sig.ident) == "new" { found = Some((ai, m)); }
							}
						}
					}
				}
			}
			let (ai, m) = match found { Some(found) => found, None => return };
			if let syn::Visibility::Public(_) = m.vis {} else { return; }
			if !m.sig.generics.params.is_empty() { return; }
			let new_substs: HashMap<String, ParamSubst> = if has_type_params(&ai.generics) {
				match resolve_generic_params(&ai.generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
					Some(substs) => substs.into_iter().collect(),
					None => return,
				}
			} else { HashMap::new() };
			// The arguments struct's constructor names the struct's parameters in its own terms,
			// the impl being read through in the impl's: the two meet in the struct's type
			// arguments, by position. A constructor argument is only used if its type names a
			// parameter which the impl fills with something the returned tuple cannot hold.
			let type_args = |path: &syn::Path| -> Vec<syn::Type> {
				match &path.segments.last().unwrap().arguments {
					syn::PathArguments::AngleBracketed(args) => args.args.iter().filter_map(|arg|
						if let syn::GenericArgument::Type(t) = arg { Some(t.clone()) } else { None }).collect(),
					_ => Vec::new(),
				}
			};
			let (ctor_params, impl_args) = (if let syn::Type::Path(sp) = &*ai.self_ty { type_args(&sp.path) } else { Vec::new() }, type_args(&args_p.path));
			let mut ctor_only_used: HashSet<String> = HashSet::new();
			let positional = ctor_params.len() == impl_args.len();
			for (ctor_param, impl_arg) in ctor_params.iter().zip(impl_args.iter()) {
				if let syn::Type::Path(cp) = ctor_param {
					if let Some(ctor_ident) = cp.path.get_ident() {
						if ty_names_param(impl_arg, &only_used) { ctor_only_used.insert(format!("{}", ctor_ident)); }
					}
				}
			}
			for inp in m.sig.inputs.iter() {
				match inp {
					syn::FnArg::Receiver(_) => return,
					syn::FnArg::Typed(arg) => {
						let name = if let syn::Pat::Ident(id) = &*arg.pat { format!("{}", id.ident) } else { return; };
						match map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &new_substs) {
							Some(conv) => {
								if positional && conv.passes_trait_handle() && !ty_names_param(&arg.ty, &ctor_only_used) { kept.push(name.clone()); }
								args.push((name, conv));
							},
							None => return,
						}
					},
				}
			}
			args_expr = format!("{}::new({})", args_resolved, args.iter().map(|(name, conv)| conv.conv_expr(name)).collect::<Vec<_>>().join(", "));
			// (The arguments struct is not a mapped type, but is covered by its constructor's
			// arguments being taken directly)
			let (args_module, args_ident) = split_type_path(&args_resolved);
			note_mapped(args_module, args_ident.to_owned());
		},
		_ => return,
	}
	let fn_name = format!("{}_read", snake_case(&obj_ident));
	if !claimed_fn_names.insert(fn_name.clone()) {
		eprintln!("Skipping uniffi mapping of the {} tuple read as another function with the same name exists", obj_ident);
		return;
	}
	writeln!(w, "").unwrap();
	writeln!(w, "/// Reads a {} (with the other element of the native tuple it is read with) from a byte array created", obj_ident).unwrap();
	writeln!(w, "/// by its `write` method, given the additional arguments its deserialization requires.").unwrap();
	if !kept.is_empty() {
		writeln!(w, "///").unwrap();
		writeln_kept_alive_docs(w, "", &format!("The returned {}", obj_ident), &kept, false);
	}
	writeln!(w, "#[uniffi::export]").unwrap();
	write!(w, "pub fn {}(ser: Vec<u8>", fn_name).unwrap();
	for (name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		write!(w, ", {}: {}", name, conv.uniffi_ty()).unwrap();
	}
	let decode_err = decode_err_ret(crate_types, uniffi);
	writeln!(w, ") -> Result<{}, {}> {{", ret_conv.uniffi_ty(), decode_err.uniffi_ty()).unwrap();
	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(w, "\t{}", stmt).unwrap(); }
	}
	writeln!(w, "\tlet args = {};", args_expr).unwrap();
	writeln!(w, "\tlet res: Result<{}, _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);", ret_conv.native_ty()).unwrap();
	writeln!(w, "\tmatch res {{").unwrap();
	writeln!(w, "\t\tOk(res) => Ok({}),", ret_conv.to_owned_expr("res")).unwrap();
	writeln!(w, "\t\t{}", decode_err.arm()).unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out a free function deserializing a mirrored enum via its `ReadableArgs` impl (eg
/// `OffersMessage`'s, which needs the TLV type the message was sent under and a logger), named
/// `{snake_case_enum}_read` like the plain `Readable` reads (see write_enum_free_fns) and taking
/// the deserialization args (each element of a tuple args type) after the bytes - the analog of
/// the `read` constructors objects get (see write_readable_args_ctor).
fn write_enum_readable_args_fn<W: Write>(w: &mut W, ident: &syn::Ident, native_path: &str, args_ty: &syn::Type, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	// (Generic enums are read at their mapped instantiation only by code which names it)
	if uniffi.generic_enums.contains_key(native_path) { return; }
	let arg_tys: Vec<&syn::Type> = if let syn::Type::Tuple(tup) = args_ty { tup.elems.iter().collect() } else { vec![args_ty] };
	let mut args = Vec::new();
	for (idx, ty) in arg_tys.iter().enumerate() {
		match map_arg_ty(ty, resolver, crate_types, uniffi, param_substs) {
			Some(conv) => args.push((format!("arg_{}", tuple_field_name(idx)), conv)),
			None => {
				let (enum_module, enum_ident) = split_type_path(native_path);
				note_unmapped(enum_module, format!("{}::read", enum_ident), format!("deserialization argument `{}` has no mapping", src_str(*ty)));
				return;
			},
		}
	}
	let fn_name = format!("{}_read", snake_case(&format!("{}", ident)));
	if !claimed_fn_names.insert(fn_name.clone()) { return; }
	let decode_err = decode_err_ret(crate_types, uniffi);
	writeln!(w, "").unwrap();
	writeln!(w, "/// Read a {} from a byte array, created by {}_write, given the additional arguments its", ident, snake_case(&format!("{}", ident))).unwrap();
	writeln!(w, "/// deserialization requires.").unwrap();
	writeln!(w, "#[uniffi::export]").unwrap();
	write!(w, "pub fn {}(ser: Vec<u8>", fn_name).unwrap();
	for (name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		write!(w, ", {}: {}", name, conv.uniffi_ty()).unwrap();
	}
	writeln!(w, ") -> Result<crate::{}, {}> {{", native_path, decode_err.uniffi_ty()).unwrap();
	for (prelude_arg, prelude_conv) in args.iter() {
		if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(w, "\t{}", stmt).unwrap(); }
	}
	// (Reference arguments borrow temporaries, which live as long as `args` does)
	let arg_exprs = args.iter().map(|(name, conv)| conv.conv_expr(name)).collect::<Vec<_>>().join(", ");
	if let syn::Type::Tuple(_) = args_ty {
		writeln!(w, "\tlet args = ({});", arg_exprs).unwrap();
	} else {
		writeln!(w, "\tlet args = {};", arg_exprs).unwrap();
	}
	writeln!(w, "\tlet res: Result<{}, _> = lightning::util::ser::ReadableArgs::read(&mut &ser[..], args);", native_path).unwrap();
	writeln!(w, "\tmatch res {{").unwrap();
	writeln!(w, "\t\tOk(res) => Ok(crate::{}::from_native(&res)),", native_path).unwrap();
	writeln!(w, "\t\t{}", decode_err.arm()).unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out a `{snake_case_object}_read` free function for a value object whose native type
/// is only `MaybeReadable` (eg MonitorEvent): its bytes may decode to nothing (a value this
/// version does not understand but may skip), which a uniffi constructor - always returning
/// the object - cannot express. This matches the `MaybeReadable` reads of mirrored enums (see
/// write_enum_free_fns).
fn write_object_maybe_read_fn<W: Write>(w: &mut W, ident: &syn::Ident, native_path: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	let impl_list = match crate_types.trait_impls.get(native_path) { Some(impl_list) => impl_list, None => return };
	if impl_list.iter().any(|t| t == SER_READABLE || t == SER_LENGTH_READABLE) || !impl_list.iter().any(|t| t == SER_MAYBE_READABLE) { return; }
	let conv = match map_resolved_simple(native_path, crate_types, uniffi, false) {
		Some(conv @ FieldConv::Obj(_, _))|Some(conv @ FieldConv::TakeableObj(_)) => conv,
		_ => return,
	};
	let fn_name = format!("{}_read", snake_case(&format!("{}", ident)));
	if !claimed_fn_names.insert(fn_name.clone()) { return; }
	let decode_err = decode_err_ret(crate_types, uniffi);
	writeln!(w, "").unwrap();
	writeln!(w, "/// Read a {} from a byte array, created by {}::write. Returns None if the bytes", ident, ident).unwrap();
	writeln!(w, "/// decode to a value which this version does not understand (but may skip).").unwrap();
	writeln!(w, "#[uniffi::export]").unwrap();
	writeln!(w, "pub fn {}(ser: Vec<u8>) -> Result<Option<{}>, {}> {{", fn_name, conv.uniffi_ty(), decode_err.uniffi_ty()).unwrap();
	writeln!(w, "\tmatch <{} as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {{", native_path).unwrap();
	writeln!(w, "\t\tOk(res) => Ok(res.map(|res| {})),", conv.to_owned_expr("res")).unwrap();
	writeln!(w, "\t\t{}", decode_err.arm()).unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out a consumable-aggregate object (eg MessageHandler): a one-shot holder of the
/// native type, constructed from its (substituted) fields and moved out of when passed to a
/// native consumer (mirroring the C bindings' take_inner move semantics).
fn writeln_uniffi_consumable<W: Write>(w: &mut W, s: &syn::ItemStruct, instantiation: &str, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, s.ident);
	let generics = with_inferred_bounds(&s.generics, uniffi.inferred_param_bounds.get(&native_path));
	let substs: HashMap<String, ParamSubst> =
		resolve_generic_params(&generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true)
			.expect("consumable aggregates have resolvable parameters").into_iter().collect();
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &s.attrs, "", 4000);
	writeln!(w, "///").unwrap();
	writeln!(w, "/// Note that this object is consumed (and cannot be used again) when passed to a").unwrap();
	writeln!(w, "/// native function taking it.").unwrap();
	if substs.values().any(|subst| subst.is_trait_handle()) {
		writeln!(w, "///").unwrap();
		writeln_holder_lifetime_docs(w, &format!("{}", s.ident));
	}
	writeln!(w, "#[derive(uniffi::Object)]").unwrap();
	writeln!(w, "pub struct {} {{", s.ident).unwrap();
	writeln!(w, "\t/// The underlying native Rust object, taken when consumed").unwrap();
	writeln!(w, "\tpub(crate) inner: std::sync::Mutex<Option<{}>>,", instantiation).unwrap();
	writeln!(w, "}}").unwrap();
	writeln!(w, "#[uniffi::export]").unwrap();
	writeln!(w, "impl {} {{", s.ident).unwrap();
	let fields = if let syn::Fields::Named(fields) = &s.fields { fields } else {
		unreachable!("consumable aggregates have named fields");
	};
	let field_subst = |field: &syn::Field| {
		let param = if let syn::Type::Path(p) = &field.ty {
			format!("{}", p.path.get_ident().expect("consumable aggregate fields are param-typed"))
		} else { unreachable!(); };
		substs.get(&param).expect("consumable aggregate fields are param-typed").clone()
	};
	writeln!(w, "\t/// Constructs a new {} given each field", s.ident).unwrap();
	let kept: Vec<String> = fields.named.iter().filter(|field| field_subst(field).is_trait_handle())
		.map(|field| format!("{}", field.ident.as_ref().unwrap())).collect();
	if !kept.is_empty() {
		writeln!(w, "\t///").unwrap();
		writeln_kept_alive_docs(w, "\t", &format!("The returned {}", s.ident), &kept, true);
	}
	writeln!(w, "\t#[uniffi::constructor]").unwrap();
	write!(w, "\tpub fn new(").unwrap();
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
	// Each field is readable and replaceable until the object is consumed, like any object's
	// public fields (see write_getters)
	let moved_msg = format!("{} was already moved into a consumer", s.ident);
	for field in fields.named.iter() {
		if export_status(&field.attrs) != ExportStatus::Export { continue; }
		let name = format!("{}", field.ident.as_ref().unwrap());
		let subst = field_subst(field);
		writeln_docs_capped(w, &field.attrs, "\t", 1000);
		writeln!(w, "\tpub fn get_{}(&self) -> {} {{", name, subst.arg_uniffi_ty()).unwrap();
		writeln!(w, "\t\tlet inner_lock = self.inner.lock().unwrap();").unwrap();
		writeln!(w, "\t\tlet inner_val = &inner_lock.as_ref().expect(\"{}\").{};", moved_msg, name).unwrap();
		writeln!(w, "\t\t{}", subst.field_ref_conv("inner_val")).unwrap();
		writeln!(w, "\t}}").unwrap();
		let mut note = Vec::new();
		if subst.is_trait_handle() { writeln_kept_alive_docs(&mut note, "\t", &format!("This {}", s.ident), &["val".to_owned()], true); }
		writeln_docs_with_note(w, &field.attrs, "\t", 1000, &note);
		writeln!(w, "\tpub fn set_{}(&self, val: {}) {{", name, subst.arg_uniffi_ty()).unwrap();
		writeln!(w, "\t\tself.inner.lock().unwrap().as_mut().expect(\"{}\").{} = {};", moved_msg, name, subst.arg_conv_expr("val")).unwrap();
		writeln!(w, "\t}}").unwrap();
	}
	writeln!(w, "}}").unwrap();
}

/// The substitutions of the type parameters of the generic struct `ident` of the given module
/// (see resolve_generic_params), by parameter name: empty if it has none (or is no struct).
fn struct_param_substs(ident: &syn::Ident, module: &str, libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> HashMap<String, ParamSubst> {
	let s = libast.modules.get(module).and_then(|astmod| astmod.items.iter().find_map(|item| match item {
		syn::Item::Struct(s) if s.ident == *ident => Some(s),
		_ => None,
	}));
	let s = match s { Some(s) => s, None => return HashMap::new() };
	let generics = with_inferred_bounds(&s.generics, uniffi.inferred_param_bounds.get(&format!("{}::{}", module, ident)));
	resolve_generic_params(&generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true)
		.map(|substs| substs.into_iter().collect()).unwrap_or_default()
}

/// Writes out a uniffi Object wrapping the native type at module::ident, with (de)serialization
/// methods (if the native type is serializable), getters for any mappable fields, and any
/// mappable inherent methods.
///
/// For generic native types, shared_instantiation is the concrete instantiation of the native
/// type, which the object holds via an Arc (so it can be shared with other machinery).
fn writeln_uniffi_object<W: Write>(w: &mut W, native_ident: &syn::Ident, attrs: &[syn::Attribute], fields: Option<&syn::Fields>, enum_variants: Option<&syn::punctuated::Punctuated<syn::Variant, syn::token::Comma>>, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], readable_args: Option<&(&syn::Type, HashMap<String, ParamSubst>, HashSet<String>)>, has_manual_default: bool, std_impls: &HashSet<String>, shared_instantiation: Option<&str>, module: &str, libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	let native_path = format!("{}::{}", module, native_ident);
	let self_native_ty = shared_instantiation.unwrap_or(&native_path).to_owned();
	let ident_str = format!("{}", native_ident);
	// The object is written into a buffer of its own: whether its type is documented as holding
	// trait implementations (see writeln_holder_lifetime_docs) depends on what is written on
	// its constructors and methods, after the type itself
	let (w_out, mut obj_buf, kept_alive_before) = (w, Vec::new(), kept_alive_notes());
	let w = &mut obj_buf;
	// A mapped lock wrapper's object (see LockWrapper) is the handle of the trait bounding the
	// wrapper's parameter, and is named like every other trait's handle (see handle_ident). The
	// generated code refers to each object by its native path, which is kept as an alias.
	let wrapper = uniffi.lock_wrappers.get(&native_path).filter(|lw| lw.active);
	let handle_name = wrapper.map(|lw| syn::Ident::new(&handle_ident(path_ident(&lw.bound)), proc_macro2::Span::call_site()));
	let ident = handle_name.as_ref().unwrap_or(native_ident);
	// (Generic types which need not share their native value hold it like non-generic ones do)
	let shared = shared_instantiation.is_some() && value_inst_ty(&native_path).is_none();
	// Whether the native type is simply the (non-generic) type at the object's path, whose
	// literal construction and non-generic trait impls (From, Readable, FromStr) apply as written
	// (which also holds for a value object moved into a lock wrapper, see UniffiTypes::held_in)
	let plain = shared_instantiation.map(|instantiation| instantiation == native_path).unwrap_or(true);
	let locked = uniffi.held_in.get(&native_path);
	let held = uniffi.option_held.contains(&native_path);
	let cow = uniffi.cow_objects.contains(&native_path);
	let has_fromstr = uniffi.fromstr_impls.contains_key(&native_path);
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, attrs, "", 4000);
	if let Some(lw) = wrapper {
		let variants = uniffi.dispatch_variants(&native_path);
		let bound_ident = path_ident(&lw.bound);
		writeln!(w, "///").unwrap();
		writeln!(w, "/// In these bindings this is rust-lightning's `{}`, named as what it is used as: some", native_ident).unwrap();
		writeln!(w, "/// implementation of {}, which is what is passed wherever one is needed. rust-lightning's own", bound_ident).unwrap();
		writeln!(w, "/// implementations live inside one from the start: get it from their `{}` method", view_fn_name(bound_ident)).unwrap();
		writeln!(w, "/// ({}), after which the two", variants.iter().map(|(variant, _, _)| format!("[`{}`]", variant)).collect::<Vec<_>>().join(", ")).unwrap();
		writeln!(w, "/// objects share the one implementation and its lock.{}", if uniffi.dispatch_has_foreign(lw) {
			format!(" An implementation of the [`{}`] trait (eg one\n/// written in a foreign language) is wrapped by the `{}` constructor. It is always called with this\n/// object's lock held - exclusively, in the methods which natively take `&mut self` - and must not\n/// use this object (or anything which does) from within those methods, which would deadlock.",
				bound_ident, lw.ctor)
		} else { String::new() }).unwrap();
		writeln!(w, "///").unwrap();
		writeln!(w, "/// The methods are the native struct's and those of the trait, each of the latter taking the").unwrap();
		writeln!(w, "/// lock for the call and forwarded to the implementation held.").unwrap();
		writeln!(w, "///").unwrap();
		writeln_handle_lifetime_docs(w, &format!("{}", ident), uniffi.dispatch_has_foreign(lw), true);
	}
	let holder_docs_at = w.len();
	writeln!(w, "#[derive(uniffi::Object)]").unwrap();
	// The native type's Display/Debug/PartialEq/Hash impls are exported as uniffi's
	// Display/Debug/Eq/Hash traits (foreign-language string conversion, equality and hashing)
	// via the impls on the wrapper written below. (Objects held inside a lock wrapper have none.)
	let exported_std: Vec<&str> = if locked.is_some() { Vec::new() } else {
		[("Debug", "Debug"), ("Display", "Display"), ("PartialEq", "Eq"), ("Hash", "Hash")].iter()
			.filter(|(native, _)| std_impls.contains(*native)).map(|(_, uniffi_trait)| *uniffi_trait).collect()
	};
	if !exported_std.is_empty() {
		writeln!(w, "#[uniffi::export({})]", exported_std.join(", ")).unwrap();
	}
	writeln!(w, "pub struct {} {{", ident).unwrap();
	let handle_alias = if handle_name.is_some() {
		format!("/// The native name of [`{}`], which the generated code refers to it by\npub type {} = {};\n", ident, native_ident, ident)
	} else { String::new() };
	if let Some(held_in) = locked {
		// Objects whose native value lives inside a lock wrapper (see UniffiTypes::held_in)
		writeln!(w, "\t/// The {} holding the underlying native Rust object (as its variant of the", path_ident(&held_in.wrapper)).unwrap();
		writeln!(w, "\t/// wrapped dispatch enum), shared with the {} object [`Self::{}`] returns", handle_ident(path_ident(&held_in.bound)), view_fn_name(path_ident(&held_in.bound))).unwrap();
		writeln!(w, "\tpub(crate) inner: std::sync::Arc<{}>,", held_in.inner_ty).unwrap();
	} else if shared {
		writeln!(w, "\t/// The underlying native Rust object").unwrap();
		writeln!(w, "\tpub(crate) inner: std::sync::Arc<{}>,", self_native_ty).unwrap();
	} else if held {
		// Non-Clone value objects with consuming methods hold the native object in an Option
		// which those methods take it out of (see UniffiTypes::option_held)
		writeln!(w, "\t/// The underlying native Rust object, taken (leaving None) by consuming methods, after").unwrap();
		writeln!(w, "\t/// which any use of this object panics").unwrap();
		writeln!(w, "\tpub(crate) inner: std::sync::RwLock<Option<{}>>,", self_native_ty).unwrap();
	} else if cow {
		// Value objects which views borrow from (see UniffiTypes::cow_objects) share their
		// native value with those views, and replace it copy-on-write when mutated
		if unshare_kind(&native_path, crate_types, uniffi) == Unshare::Refuse {
			writeln!(w, "\t/// The underlying native Rust object, shared with the views borrowing from it. It cannot").unwrap();
			writeln!(w, "\t/// be copied, so what mutates this object needs the value to itself: it panics while a").unwrap();
			writeln!(w, "\t/// view of this object is alive (see `crate::write_unshared`)").unwrap();
		} else {
			writeln!(w, "\t/// The underlying native Rust object, shared with the views borrowing from it: whatever").unwrap();
			writeln!(w, "\t/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under").unwrap();
			writeln!(w, "\t/// a live view").unwrap();
		}
		writeln!(w, "\tpub(crate) inner: std::sync::RwLock<std::sync::Arc<{}>>,", self_native_ty).unwrap();
	} else {
		// Value objects are held behind a lock so that native &mut self methods (and field
		// setters) can be mapped despite uniffi objects always being shared references.
		writeln!(w, "\t/// The underlying native Rust object").unwrap();
		writeln!(w, "\tpub(crate) inner: std::sync::RwLock<{}>,", self_native_ty).unwrap();
	}
	writeln!(w, "}}").unwrap();
	write!(w, "{}", handle_alias).unwrap();
	// The native value, borrowed for the std trait impls
	let native_ref = |var: &str| if let Some(held_in) = locked {
		held_in.read_ref(var)
	} else if shared {
		format!("&*{}.inner", var)
	} else {
		value_ref_expr(held, cow, &ident_str, &format!("{}.inner.read().unwrap()", var))
	};
	let mut fallback_std: Vec<&str> = Vec::new();
	if uniffi.error_types.contains(&native_path) && locked.is_none() {
		for needed in ["Debug", "Display"] {
			if !exported_std.contains(&needed) { fallback_std.push(needed); }
		}
	}
	for std_trait in fallback_std.iter() {
		writeln!(w, "// (Raised types must implement {}, which the native type does not)", std_trait).unwrap();
		writeln!(w, "impl core::fmt::{} for {} {{", std_trait, ident).unwrap();
		writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
		if *std_trait == "Display" && exported_std.contains(&"Debug") {
			writeln!(w, "\t\tcore::fmt::Debug::fmt({}, f)", native_ref("self")).unwrap();
		} else {
			writeln!(w, "\t\tf.write_str(\"{}\")", ident).unwrap();
		}
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
	}
	for std_trait in exported_std.iter() {
		match *std_trait {
			"Debug"|"Display" => {
				writeln!(w, "impl core::fmt::{} for {} {{", std_trait, ident).unwrap();
				writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
				writeln!(w, "\t\tcore::fmt::{}::fmt({}, f)", std_trait, native_ref("self")).unwrap();
				writeln!(w, "\t}}").unwrap();
				writeln!(w, "}}").unwrap();
			},
			"Eq" => {
				writeln!(w, "impl core::cmp::PartialEq for {} {{", ident).unwrap();
				writeln!(w, "\tfn eq(&self, other: &Self) -> bool {{").unwrap();
				// (Comparing an object with itself must not take its read lock twice)
				writeln!(w, "\t\tif std::ptr::eq(self, other) {{ return true; }}").unwrap();
				writeln!(w, "\t\tcore::cmp::PartialEq::eq({}, {})", native_ref("self"), native_ref("other")).unwrap();
				writeln!(w, "\t}}").unwrap();
				writeln!(w, "}}").unwrap();
			},
			"Hash" => {
				writeln!(w, "impl core::hash::Hash for {} {{", ident).unwrap();
				writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{").unwrap();
				writeln!(w, "\t\tcore::hash::Hash::hash({}, hasher)", native_ref("self")).unwrap();
				writeln!(w, "\t}}").unwrap();
				writeln!(w, "}}").unwrap();
			},
			_ => unreachable!(),
		}
	}

	// Map the native inherent methods first - where a native method's name conflicts with the
	// methods we synthesize (the `new` constructor, `write`/`read`, or `get_*` getters), the
	// native method wins.
	let mut used_names = HashSet::new();
	let mut native_methods = Vec::new();
	// Public methods which no mapping covers are reported with the reason the plain mapping
	// gave them up for.
	let mut unmapped_methods: Vec<Option<String>> = Vec::new();
	for (m, param_substs) in impl_methods.iter() {
		if let Some(name) = write_native_method(&mut native_methods, m, &native_path, &self_native_ty, shared, locked, held, None, param_substs, resolver, crate_types, uniffi, &used_names) {
			used_names.insert(name);
			unmapped_methods.push(None);
		} else if matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export {
			unmapped_methods.push(Some(take_skip_reason()));
		} else {
			unmapped_methods.push(None);
		}
	}
	// Methods returning lifetime-bound structs exported as view objects (see UniffiTypes::views)
	// return the view
	for (idx, (m, param_substs)) in impl_methods.iter().enumerate() {
		if unmapped_methods[idx].is_none() || !returns_view(m, resolver, uniffi) { continue; }
		match write_view_producer(&mut native_methods, m, &native_path, &self_native_ty, shared, param_substs, resolver, crate_types, uniffi, &used_names) {
			Some(name) => {
				used_names.insert(name);
				unmapped_methods[idx] = None;
			},
			None => unmapped_methods[idx] = Some(take_skip_reason()),
		}
	}
	for ((m, _), reason) in impl_methods.iter().zip(unmapped_methods.into_iter()) {
		if let Some(reason) = reason {
			let (type_module, type_ident) = split_type_path(&native_path);
			note_unmapped(type_module, format!("{}::{}", type_ident, m.sig.ident), reason);
		}
	}

	let mut methods = Vec::new();

	// The public fields of a generic struct which are typed as one of its parameters (eg
	// KVStoreSyncWrapper's store) map per the parameter's substitution (see
	// FieldConv::ParamObj), which is put in scope while the struct's fields are mapped
	let field_substs = if shared_instantiation.is_some() && fields.is_some() {
		struct_param_substs(native_ident, module, libast, resolver, crate_types, uniffi)
	} else { HashMap::new() };
	// An object whose native value lives inside a lock wrapper (see UniffiTypes::held_in) hands
	// out that wrapper's object - the handle of the trait the object is an implementation of,
	// like the `as_{trait}` method of any other trait's implementors does (see
	// write_object_trait_views) - which is what native code generic over an implementation of
	// the wrapped trait takes. The two share the wrapper, and so the one native value.
	if let Some(held_in) = locked {
		let wrapper_ident = handle_ident(path_ident(&held_in.bound));
		let name = view_fn_name(path_ident(&held_in.bound));
		if used_names.contains(&name) {
			let (type_module, type_ident) = split_type_path(&native_path);
			note_unmapped(type_module, format!("{}::{}", type_ident, name), format!("a native method named `{}` exists, so the object cannot hand out the `{}` it lives in", name, wrapper_ident));
		} else {
			writeln!(&mut methods, "\t/// This {} as an implementation of {}: the [`{}`] it lives in, which is what the", ident, path_ident(&held_in.bound), wrapper_ident).unwrap();
			writeln!(&mut methods, "\t/// APIs taking one take (rust-lightning's own implementations are thus called directly by").unwrap();
			writeln!(&mut methods, "\t/// native code, never through a foreign-language trait object). The two objects share one").unwrap();
			writeln!(&mut methods, "\t/// native value and one lock: whatever goes through the returned object is visible through").unwrap();
			writeln!(&mut methods, "\t/// this one, and vice versa.").unwrap();
			writeln!(&mut methods, "\tpub fn {}(&self) -> std::sync::Arc<crate::{}> {{", name, held_in.wrapper).unwrap();
			if !held_in.clonable {
				// (A consumed object has no value to share)
				writeln!(&mut methods, "\t\tlet _ = {};", held_in.read_ref("self")).unwrap();
			}
			writeln!(&mut methods, "\t\tstd::sync::Arc::new(crate::{} {{ inner: std::sync::Arc::clone(&self.inner) }})", held_in.wrapper).unwrap();
			writeln!(&mut methods, "\t}}").unwrap();
		}
	}

	if let Some(fields) = fields {
		// (Objects held inside a lock wrapper are only ever built by their native constructors,
		// and the object of one instantiation of a generic struct - see
		// UniffiTypes::instantiations - is not at the struct's path, which the constructor
		// would name)
		let instantiation_obj = shared_instantiation.is_some() && matches!(uniffi.objects.get(&native_path), Some((None, _)));
		if locked.is_none() && !instantiation_obj && !used_names.contains("new") {
			*uniffi.current_param_substs.borrow_mut() = field_substs.clone();
			write_constructor(&mut methods, ident, attrs, fields, &native_path, held, resolver, crate_types, uniffi);
			uniffi.current_param_substs.borrow_mut().clear();
		}
	}

	let impl_list = crate_types.trait_impls.get(&native_path);
	// Types implementing Default get a default() constructor
	let impls_default = has_manual_default || impl_list.map(|traits|
		traits.iter().any(|t| t == "core::default::Default" || t == "std::default::Default")).unwrap_or(false);
	if impls_default && !used_names.contains("default") {
		writeln!(&mut methods, "\t/// Constructs a {} with sane defaults", ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn default() -> Self {{").unwrap();
		writeln!(&mut methods, "\t\t{}", wrap_self_expr(shared, locked, held, cow, "Default::default()")).unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	// `impl From<X> for Self` impls become from_x constructors (for value objects)
	if plain {
		if let Some(from_impls) = uniffi.from_impls.get(&native_path) {
			for (_, src_ty) in from_impls.iter() {
				let conv = match map_arg_ty(src_ty, resolver, crate_types, uniffi, &HashMap::new()) {
					Some(conv) => conv,
					None => continue,
				};
				let token = match &conv {
					ArgConv::Owned(field_conv) => field_conv.name_token(),
					_ => continue,
				};
				let name = keyword_safe(format!("from_{}", snake_case(&token)));
				if used_names.contains(&name) || methods_has_fn(&methods, &name) { continue; }
				writeln!(&mut methods, "\t/// Constructs a {} from a {}", ident, token).unwrap();
				writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
				let from_expr = format!("{}::from({})", native_path, conv.conv_expr("value"));
				writeln!(&mut methods, "\tpub fn {}(value: {}) -> Self {{", name, conv.uniffi_ty()).unwrap();
				writeln!(&mut methods, "\t\t{}", wrap_self_expr(shared, locked, held, cow, &from_expr)).unwrap();
				writeln!(&mut methods, "\t}}").unwrap();
			}
		}
	}
	let impls_writeable = impl_list.map(|traits|
		traits.iter().any(|t| t == SER_WRITEABLE)).unwrap_or(false);
	// Note that LengthReadable has a blanket impl for all Readable types, so we can always
	// deserialize via LengthReadable::read_from_fixed_length_buffer.
	let impls_readable = impl_list.map(|traits|
		traits.iter().any(|t| t == SER_READABLE || t == SER_LENGTH_READABLE)).unwrap_or(false);

	if impls_writeable && !used_names.contains("write") {
		writeln!(&mut methods, "\t/// Serialize the {} object into a byte array which can be read by {}::read", ident, ident).unwrap();
		writeln!(&mut methods, "\tpub fn write(&self) -> Vec<u8> {{").unwrap();
		writeln!(&mut methods, "\t\tlightning::util::ser::Writeable::encode({})", native_ref("self")).unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	let plain_read = impls_readable && plain && !used_names.contains("read");
	if plain_read {
		let decode_err = decode_err_ret(crate_types, uniffi);
		writeln!(&mut methods, "\t/// Read a {} from a byte array, created by {}::write", ident, ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn read(ser: Vec<u8>) -> Result<Self, {}> {{", decode_err.uniffi_ty()).unwrap();
		writeln!(&mut methods, "\t\tmatch <{} as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {{", native_path).unwrap();
		writeln!(&mut methods, "\t\t\tOk(res) => Ok({}),", wrap_self_expr(shared, locked, held, cow, "res")).unwrap();
		writeln!(&mut methods, "\t\t\t{}", decode_err.arm()).unwrap();
		writeln!(&mut methods, "\t\t}}").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	} else if !used_names.contains("read") {
		if let Some((args_ty, param_substs, only_used)) = readable_args {
			write_readable_args_ctor(&mut methods, ident, &self_native_ty, shared, locked, held, cow, args_ty, param_substs, only_used, resolver, crate_types, uniffi);
		}
	}
	let parse_err = if has_fromstr && plain && !used_names.contains("from_str") { fromstr_err_ret(&native_path, resolver, crate_types, uniffi) } else { None };
	if has_fromstr && plain && !used_names.contains("from_str") && parse_err.is_none() {
		let (module, type_ident) = split_type_path(&native_path);
		note_unmapped(module, format!("{} as FromStr", type_ident), "its error type has no mapping".to_owned());
	}
	if let Some(parse_err) = parse_err {
		writeln!(&mut methods, "\t/// Parse a {} from its string representation", ident).unwrap();
		writeln!(&mut methods, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut methods, "\tpub fn from_str(s: String) -> Result<Self, {}> {{", parse_err.uniffi_ty()).unwrap();
		writeln!(&mut methods, "\t\tmatch <{} as core::str::FromStr>::from_str(&s) {{", native_path).unwrap();
		writeln!(&mut methods, "\t\t\tOk(res) => Ok({}),", wrap_self_expr(shared, locked, held, cow, "res")).unwrap();
		writeln!(&mut methods, "\t\t\t{}", parse_err.arm()).unwrap();
		writeln!(&mut methods, "\t\t}}").unwrap();
		writeln!(&mut methods, "\t}}").unwrap();
	}
	if let Some(fields) = fields {
		*uniffi.current_param_substs.borrow_mut() = field_substs;
		write_getters(&mut methods, &native_path, &ident_str, fields, shared, held, &used_names, resolver, crate_types, uniffi);
		uniffi.current_param_substs.borrow_mut().clear();
	}
	if let Some(variants) = enum_variants {
		write_enum_accessors(&mut methods, &native_path, variants, &used_names, resolver, crate_types, uniffi);
		if !shared {
			write_enum_variant_ctors(&mut methods, attrs, &native_path, variants, &used_names, resolver, crate_types, uniffi);
		}
	}

	write_clone_method(&mut methods, ident, &native_path, shared, locked, held, cow, &used_names, crate_types);

	methods.extend_from_slice(&native_methods);
	write_try_from_ctors(&mut methods, ident, &native_path, plain, shared, locked, held, resolver, crate_types, uniffi);
	write_as_ref_accessors(&mut methods, ident, &native_path, &self_native_ty, shared, locked, held, None, module, resolver, crate_types, uniffi);
	write_deref_methods(&mut methods, &ident_str, &native_path, &self_native_ty, shared, locked, held, None, module, libast, crate_types, uniffi);
	// A lock wrapper's object is the handle of the trait bounding its parameter, and like any
	// trait's handle (see writeln_trait_dispatch) exports the trait's methods, each forwarded
	// to the implementation held - here through the wrapper's lock, taken for the call
	if let Some(lw) = wrapper {
		let mt = uniffi.traits.get(&lw.bound).expect("active lock wrappers have a mapped bounding trait");
		let mut names = used_names.clone();
		for name in generated_fn_names(&methods) { names.insert(name); }
		for (method, _) in trait_methods(mt, libast, crate_types, uniffi) {
			let item = format!("{}::{}", ident, method.name);
			if !delegable_trait_args(&method.args) {
				note_unmapped(module, item, format!("`{}::{}` takes an argument which cannot be built from a foreign value, so it cannot be called on the handle from foreign code (native code calls it on whatever the handle holds, and foreign implementations of `{}` are called with it)",
					mt.chain[method.chain_idx].2.ident, method.name, path_ident(&lw.bound)));
				continue;
			}
			// (The serialization the trait requires is the wrapper's own `write`)
			if !names.insert(method.name.clone()) { continue; }
			writeln_docs_capped(&mut methods, method.attrs, "\t", 1000);
			writeln_renamed_method_docs(&mut methods, &format!("{}", method.ident), &method.name);
			method.write_uniffi_sig(&mut methods, "\tpub ");
			writeln!(&mut methods, " {{").unwrap();
			let receiver_expr = if method.mut_self {
				format!("&mut *{}(&*self.inner)", lw.write_fn)
			} else {
				format!("&*{}(&*self.inner)", lw.read_fn)
			};
			write_native_trait_call(&mut methods, &mt.chain[method.chain_idx].0, method.ident, &receiver_expr, &method.args, &method.ret);
			writeln!(&mut methods, "\t}}").unwrap();
		}
	}

	// An object which is raised as an error has its named constructors exported as functions
	// instead (see split_error_object_ctors)
	let (plain_ctors, ctor_fns) = if uniffi.error_types.contains(&native_path) {
		split_error_object_ctors(&mut methods, &ident_str, module, claimed_fn_names)
	} else { (Vec::new(), Vec::new()) };
	if !methods.is_empty() {
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} {{", ident).unwrap();
		w.write_all(&methods).unwrap();
		writeln!(w, "}}").unwrap();
	}
	if !plain_ctors.is_empty() {
		writeln!(w, "// (Exported as functions below)").unwrap();
		writeln!(w, "impl {} {{", ident).unwrap();
		w.write_all(&plain_ctors).unwrap();
		writeln!(w, "}}").unwrap();
	}
	w.write_all(&ctor_fns).unwrap();
	methods.extend_from_slice(&plain_ctors);

	// (The synthesized methods - constructors, write/read, getters - count as used names too)
	let mut all_used_names = used_names.clone();
	for name in generated_fn_names(&methods) { all_used_names.insert(name); }
	write_object_trait_views(w, ident, &native_path, module, &all_used_names, libast, crate_types, uniffi, None);

	// An object holds trait implementations if its native type has a parameter filled with a
	// trait's handle, or if one of its constructors, setters or methods was just documented as
	// keeping what it is passed alive. (A lock wrapper's object is a handle, documented as one.)
	let holds_implementations = struct_param_substs(native_ident, module, libast, resolver, crate_types, uniffi).values().any(|subst| subst.is_trait_handle())
		|| kept_alive_notes() != kept_alive_before;
	if holds_implementations && wrapper.is_none() {
		let mut docs = Vec::new();
		writeln!(&mut docs, "///").unwrap();
		writeln_holder_lifetime_docs(&mut docs, &ident_str);
		obj_buf.splice(holder_docs_at..holder_docs_at, docs);
	}
	w_out.write_all(&obj_buf).unwrap();
}

thread_local! {
	/// The `impl Deref for X` impls on local types, by X's path (see DerefImpl). These are
	/// collected alongside UniffiTypes::as_ref_impls, and mapped by the same code.
	static DEREF_IMPLS: std::cell::RefCell<HashMap<String, Vec<DerefImpl>>> = std::cell::RefCell::new(HashMap::new());
	/// The paths of the local types which implement `DerefMut`
	static DEREF_MUT_IMPLS: std::cell::RefCell<HashSet<String>> = std::cell::RefCell::new(HashSet::new());
}

/// An `impl Deref for X { type Target = T; }` on a local type X: what native code holding an X
/// gets by dereferencing it, mapped as an `as_{t}` accessor on X's object like an `impl AsRef<T>
/// for X` is (see write_as_ref_accessors).
#[derive(Clone)]
struct DerefImpl {
	/// T as written
	target: syn::Type,
	/// T as spelled for X's module, where the accessor is written (see
	/// UniffiTypes::as_ref_impls), or None if it cannot be spelled there
	spelled: Option<syn::Type>,
	/// The impl's generics, where it is written in X's own module (whose resolver resolves
	/// their bounds) - an impl elsewhere can only name a target without type parameters
	generics: Option<syn::Generics>,
}

/// Records an `impl Deref for X` (or, if `mutable`, an `impl DerefMut for X`) found in the given
/// module, for the type which X resolved to there.
fn note_deref_impl(i: &syn::ItemImpl, mutable: bool, self_path: String, module: &str, resolver: &ImportResolver) {
	if mutable {
		DEREF_MUT_IMPLS.with(|impls| { impls.borrow_mut().insert(self_path); });
		return;
	}
	let target = match i.items.iter().find_map(|item| match item {
		syn::ImplItem::Type(t) if t.ident == "Target" => Some(&t.ty),
		_ => None,
	}) { Some(target) => target, None => return };
	let same_module = split_type_path(&self_path).0 == module;
	let spelled = if same_module { Some(target.clone()) } else { absolute_ty(target, resolver) };
	let generics = if same_module { Some(i.generics.clone()) } else { None };
	DEREF_IMPLS.with(|impls| impls.borrow_mut().entry(self_path).or_insert_with(Vec::new)
		.push(DerefImpl { target: target.clone(), spelled, generics }));
}

/// The `Deref` impl of the type at the given path, if it has one: an error (the reason it is not
/// mapped) if it has several, which are impls for different specializations of a generic type.
fn deref_impl_of(path: &str) -> Option<Result<DerefImpl, String>> {
	DEREF_IMPLS.with(|impls| impls.borrow().get(path).map(|impls| if impls.len() == 1 {
		Ok(impls[0].clone())
	} else {
		Err("the type has several `Deref` impls (for different specializations), of which the object could only stand for one".to_owned())
	}))
}

/// Returns true if the given type names one of the given identifiers (eg type parameters)
/// anywhere.
fn ty_mentions_ident(ty: &syn::Type, idents: &[String]) -> bool {
	use quote::ToTokens;
	fn scan(tokens: proc_macro2::TokenStream, idents: &[String]) -> bool {
		tokens.into_iter().any(|tt| match tt {
			TokenTree::Ident(i) => idents.contains(&format!("{}", i)),
			TokenTree::Group(g) => scan(g.stream(), idents),
			_ => false,
		})
	}
	scan(ty.to_token_stream(), idents)
}

/// The mapped object which the object (or view object) at `native_path` derefs to through the
/// given impl, as (the object's path, the native type it wraps), or why there is none: the
/// target is not a mapped object, or it is another instantiation of a generic type than the one
/// that type's object is mapped at (and so not a value the object could stand for).
fn deref_target_object(d: &DerefImpl, native_path: &str, self_native_ty: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Result<(String, String), String> {
	let no_mapping = || format!("the target type `{}` has no mapping", src_str(&d.target));
	let target_ty = subst_self(d.spelled.as_ref().ok_or_else(no_mapping)?, self_native_ty);
	let target_p = match &target_ty {
		syn::Type::Path(p) if p.qself.is_none() => p,
		_ => return Err(format!("the target type `{}` is not a mapped object", src_str(&d.target))),
	};
	// (The impl's own type parameters stand for what the object's are substituted with)
	let param_substs: HashMap<String, ParamSubst> = match &d.generics {
		Some(generics) if type_param_names(generics).next().is_some() => {
			let generics = with_inferred_bounds(generics, uniffi.inferred_param_bounds.get(native_path));
			resolve_generic_params(&generics, resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true)
				.ok_or_else(|| format!("the generic parameters `{}` of the `Deref` impl cannot be resolved", src_str(&generics.params)))?
				.into_iter().collect()
		},
		_ => HashMap::new(),
	};
	let target_native = substituted_native_ty(&target_ty, resolver, &param_substs).ok_or_else(no_mapping)?;
	let resolved = resolver.maybe_resolve_path(&target_p.path).ok_or_else(no_mapping)?;
	let obj_path = if uniffi.objects.contains_key(&resolved) {
		resolved
	} else if let Some(obj_path) = uniffi.instantiation_obj(&target_p.path, &resolved, resolver) {
		obj_path
	} else {
		return Err(format!("the target type `{}` is not a mapped object", src_str(&d.target)));
	};
	let obj_native = match uniffi.objects.get(&obj_path) {
		Some((Some(instantiation), _)) => instantiation.clone(),
		_ => value_inst_ty(&obj_path).unwrap_or_else(|| obj_path.clone()),
	};
	if target_native.replace(" ", "") != obj_native.replace(" ", "") {
		return Err(format!("the target type `{}` is not the instantiation which the `{}` object is mapped at", src_str(&d.target), path_ident(&obj_path)));
	}
	Ok((obj_path, obj_native))
}

/// Writes out (into the given method block buffer) the statements binding the native value of
/// the object - or, given `view`, the native guard of the view object (see
/// UniffiTypes::views) - whose method is being written, for reading, and returns the expression
/// referring to it.
fn write_self_ref(methods: &mut Vec<u8>, indent: &str, ident: &str, native_path: &str, shared: bool, locked: Option<&HeldIn>, held: bool, view: Option<&ViewRecv>, uniffi: &UniffiTypes) -> String {
	if let Some(view) = view {
		for stmt in view.bind_stmts(native_path, "self", "this_guard") {
			writeln!(methods, "{}{}", indent, stmt).unwrap();
		}
		view.guard_ref("this_guard")
	} else if let Some(held_in) = locked {
		// (The native value of an object held inside a lock wrapper is reached through its lock)
		writeln!(methods, "{}let this_guard = {};", indent, held_in.read_guard("self")).unwrap();
		held_in.variant_ref("&*this_guard")
	} else if shared {
		"&*self.inner".to_owned()
	} else {
		writeln!(methods, "{}let this_guard = self.inner.read().unwrap();", indent).unwrap();
		value_ref_expr(held, uniffi.cow_objects.contains(native_path), ident, "this_guard")
	}
}

/// Writes out (into the given method block buffer, which already holds the object's synthesized
/// methods) a `clone` method for an object whose native type is `Clone`: uniffi objects are
/// shared handles (assigning one in a foreign language aliases it), so this is the only way for
/// foreign code to get a second, independent object - eg a copy of a `UserConfig` to modify. The
/// copy is a new wrapper of the object's own kind around a clone of the native value, whichever
/// way that is held: behind a lock, in an `Arc` of its own (for objects views borrow from, and
/// for generic objects whose `Arc` is what native code shares - the copy shares neither), or
/// inside a lock wrapper of its own. A native method or another synthesized method of that name
/// wins, as always.
///
/// uniffi's scaffolding calls exported methods with method-call syntax on the object's `Arc`,
/// where a `&self` method named `clone` would lose to `Arc::clone` (and silently hand back the
/// very object it was called on). The method thus takes `self: Arc<Self>`, the one receiver for
/// which method resolution picks the inherent method first.
fn write_clone_method(methods: &mut Vec<u8>, ident: &syn::Ident, native_path: &str, shared: bool, locked: Option<&HeldIn>, held: bool, cow: bool, used_names: &HashSet<String>, crate_types: &CrateTypes) {
	if !crate_types.is_clonable(&format!("crate::{}", native_path)) { return; }
	if used_names.contains("clone") || methods_has_fn(methods, "clone") { return; }
	writeln!(methods, "\t/// Creates a copy of this {}: a new, independent object holding a clone of the native", ident).unwrap();
	writeln!(methods, "\t/// value. Later changes to either object do not affect the other.").unwrap();
	writeln!(methods, "\tpub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {{").unwrap();
	// (Any lock is only held while the native value is cloned)
	let native_ref = if let Some(held_in) = locked {
		held_in.read_ref("self")
	} else if shared {
		"&*self.inner".to_owned()
	} else {
		value_ref_expr(held, cow, &format!("{}", ident), "self.inner.read().unwrap()")
	};
	writeln!(methods, "\t\tlet native_copy = Clone::clone({});", native_ref).unwrap();
	writeln!(methods, "\t\tstd::sync::Arc::new({})", wrap_self_expr(shared, locked, held, cow, "native_copy")).unwrap();
	writeln!(methods, "\t}}").unwrap();
}

/// Writes out (into the given method block buffer, which already holds the object's other
/// methods) an `as_{t}` accessor for each `impl AsRef<T> for` the object's native type whose
/// target `T` is mapped, returning the (cloned) `T` - the name being derived from the mapped
/// type's, as for `from_{x}` constructors (`as_tagged_hash`, or `as_bytes` for `AsRef<[u8]>`).
/// The accessor is mapped like a `&self` method returning `&T`. Impls which cannot become an
/// accessor are reported as unmapped: those whose target is not mapped, or is the type itself,
/// and those whose accessor's name is taken by another method or by one of the object's
/// `as_{trait}` methods (see write_object_trait_views).
///
/// An `impl Deref for` the native type (see DerefImpl) is one more way to borrow it as its
/// `Target`, and maps as just such an accessor (`as_commitment_transaction` on a
/// HolderCommitmentTransaction): a type which is both `AsRef<T>` and `Deref<Target = T>` gets
/// the one accessor. View objects (for which `view` is given) carry the accessor of what their
/// guard derefs to, but none for `AsRef` impls.
fn write_as_ref_accessors(methods: &mut Vec<u8>, ident: &syn::Ident, native_path: &str, self_native_ty: &str, shared: bool, locked: Option<&HeldIn>, held: bool, view: Option<&ViewRecv>, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	// The impls to map, as (target, target as spelled for this module, the Deref impl if it is one)
	let mut borrow_impls: Vec<(syn::Type, Option<syn::Type>, Option<DerefImpl>)> = Vec::new();
	if view.is_none() {
		if let Some(as_ref_impls) = uniffi.as_ref_impls.get(native_path) {
			borrow_impls.extend(as_ref_impls.iter().map(|(target, spelled)| (target.clone(), spelled.clone(), None)));
		}
	}
	match deref_impl_of(native_path) {
		Some(Ok(d)) => borrow_impls.push((d.target.clone(), d.spelled.clone(), Some(d))),
		Some(Err(reason)) => note_unmapped(module, format!("{} as Deref", ident), reason),
		None => {},
	}
	// The names of the `as_{trait}` methods the object may get, whether or not each ends up written
	let view_names: HashMap<String, &String> = crate_types.trait_impls.get(native_path).map(|traits|
		traits.iter().filter(|t| uniffi.traits.contains_key(*t))
			.map(|t| (view_fn_name(path_ident(t)), t)).collect()).unwrap_or_default();
	// The accessors written here, by name, with the native type each returns
	let mut written: HashMap<String, String> = HashMap::new();
	for (target, spelled, deref) in borrow_impls.iter() {
		let label = match deref {
			Some(_) => format!("{} as Deref<Target = {}>", ident, src_str(target)),
			None => format!("{} as AsRef<{}>", ident, src_str(target)),
		};
		let unmapped = |reason: String| note_unmapped(module, label.clone(), reason);
		// A target spelled with the type parameters of its (generic) `Deref` impl is only what
		// its mapping stands for if it is the very instantiation that object is mapped at
		if let Some(d) = deref {
			let type_params: Vec<String> = d.generics.iter().flat_map(|generics| type_param_names(generics)).collect();
			if ty_mentions_ident(target, &type_params) {
				if let Err(reason) = deref_target_object(d, native_path, self_native_ty, resolver, crate_types, uniffi) {
					unmapped(reason);
					continue;
				}
			}
		}
		let spelled = match spelled {
			Some(spelled) => spelled,
			None => { unmapped(format!("the target type `{}` has no mapping", src_str(target))); continue; },
		};
		let target_ty = subst_self(spelled, self_native_ty);
		// (`Target = Self`, which lets a type stand in for a `Deref` to itself, whether or not a
		// copy of it could be returned)
		let derefs_to_self = deref.is_some() && match (spelled, &target_ty) {
			(syn::Type::Path(spelled_p), syn::Type::Path(target_p)) => spelled_p.path.is_ident("Self") ||
				(target_p.qself.is_none() && resolver.maybe_resolve_path(&target_p.path).as_deref() == Some(native_path)),
			_ => false,
		};
		if derefs_to_self {
			unmapped("the impl is reflexive: the accessor would return a copy of the object itself".to_owned());
			continue;
		}
		let ref_ty: syn::Type = syn::parse_quote!(&#target_ty);
		let ret = map_ret_ty_intern(&ref_ty, resolver, crate_types, uniffi, false);
		// (The mapped type's name, and the native spelling of the target)
		let (token, native_target) = match &ret {
			Some(RetKind::RefClone(conv)) => (conv.name_token(), conv.native_ty()),
			Some(RetKind::RefSlice(FieldConv::Prim(prim))) if prim == "u8" => (FieldConv::Bytes.name_token(), "[u8]".to_owned()),
			Some(RetKind::RefSlice(conv)) => (FieldConv::List(Box::new(conv.clone())).name_token(), format!("[{}]", conv.native_ty())),
			Some(RetKind::RefToOwned(conv)) => {
				let borrowed = if let syn::Type::Path(p) = &target_ty { resolver.maybe_resolve_path(&p.path) } else { None };
				match borrowed {
					Some(borrowed) => (conv.name_token(), borrowed),
					None => { unmapped(format!("the target type `{}` has no mapping", src_str(target))); continue; },
				}
			},
			_ => {
				// (A mapped object which cannot be copied still lends out its methods, see
				// write_deref_methods)
				match deref.as_ref().and_then(|d| deref_target_object(d, native_path, self_native_ty, resolver, crate_types, uniffi).ok()) {
					Some((obj_path, _)) => unmapped(format!("no copy of the `{}` it derefs to can be made for an accessor to return (it is not `Clone`, or its native value is shared)", path_ident(&obj_path))),
					None => unmapped(format!("the target type `{}` has no mapping", src_str(target))),
				}
				continue;
			},
		};
		if ret.as_ref().map(|ret| match ret {
			RetKind::RefClone(FieldConv::Obj(path, _))|RetKind::RefClone(FieldConv::TakeableObj(path))|
			RetKind::RefClone(FieldConv::SharedObj(path, _, _)) => path == native_path,
			_ => false,
		}).unwrap_or(false) {
			unmapped("the impl is reflexive: the accessor would return a copy of the object itself".to_owned());
			continue;
		}
		let ret = ret.expect("unmapped targets were skipped above");
		let name = keyword_safe(format!("as_{}", snake_case(&token)));
		// (One accessor serves an `AsRef<T>` and a `Deref<Target = T>` impl alike)
		if written.get(&name) == Some(&native_target) { continue; }
		if methods_has_fn(methods, &name) {
			unmapped(format!("its accessor would be named `{}`, which another method of the object is already named", name));
			continue;
		}
		if let Some(trait_path) = view_names.get(&name) {
			unmapped(format!("its accessor would be named `{}`, the name of the object's view as a `{}`", name, path_ident(trait_path)));
			continue;
		}
		if deref.is_some() {
			writeln!(methods, "\t/// The `{}` which this {} dereferences to (the native type's `Deref`", src_str(target), ident).unwrap();
			writeln!(methods, "\t/// implementation).").unwrap();
		} else {
			writeln!(methods, "\t/// The `{}` which this {} can be borrowed as (the native type's", src_str(target), ident).unwrap();
			writeln!(methods, "\t/// `AsRef<{}>` implementation).", src_str(target)).unwrap();
		}
		if ret.copies_objects_out() {
			writeln!(methods, "\t///").unwrap();
			write_copy_out_docs(methods, "\t", &format!("{}", ident), None);
		}
		writeln!(methods, "\tpub fn {}(&self) -> {} {{", name, ret.uniffi_ok_ty().expect("reference returns have a type")).unwrap();
		let receiver_expr = write_self_ref(methods, "\t\t", &format!("{}", ident), native_path, shared, locked, held, view, uniffi);
		if deref.is_some() {
			writeln!(methods, "\t\tlet mut ret = <{} as core::ops::Deref>::deref({});", self_native_ty, receiver_expr).unwrap();
		} else {
			writeln!(methods, "\t\tlet mut ret = <{} as core::convert::AsRef<{}>>::as_ref({});", self_native_ty, native_target, receiver_expr).unwrap();
		}
		ret.write_ret_conv(methods, "\t\t", None);
		writeln!(methods, "\t}}").unwrap();
		written.insert(name, native_target);
	}
}

/// One `impl TryFrom<X> for Y` on a local type `Y` (see UniffiTypes::try_from_impls): the
/// fallible counterpart of an `impl From<X> for Y`, mapped the same way - as a `try_from_{x}`
/// constructor of Y's object (see write_try_from_ctors) or a `{snake}_try_from_{x}` free
/// function returning Y's mirrored enum (see write_try_from_fns), `{x}` being named after the
/// mapped source type as for `from_{x}` - but raising the impl's `Error` type, mapped like
/// the error of any other function (see map_err_ty). The source may be taken by reference,
/// and a conversion from a tuple (how a conversion from several values is spelled, eg
/// `TryFrom<(ScriptBuf, &InitFeatures)>`) takes one argument per element and is named after
/// all of them.
///
/// Only impls written out as such are mapped: the blanket `TryFrom` which every `From` impl
/// provides would only repeat that impl's `from_{x}` as a conversion which cannot fail (and
/// because of that blanket impl no type has both a `From` and a `TryFrom` impl for one source,
/// so `from_{x}` and `try_from_{x}` never stand for the same conversion). `TryInto` needs no
/// mapping of its own, being what `TryFrom` impls provide.
pub struct TryFromImpl {
	/// The source type `X`, as written
	src: syn::Type,
	/// `X` and the impl's `Error` type, spelled with absolute paths (see absolute_ty) so that
	/// they resolve in Y's module, where the conversion is written, wherever the impl is - or
	/// why the impl cannot be mapped whatever Y is mapped as.
	spelled: Result<(syn::Type, syn::Type), String>,
}

impl TryFromImpl {
	/// Reads the given `impl TryFrom<src> for` block of the type at self_path, written in the
	/// module of the given resolver
	fn new(i: &syn::ItemImpl, src: &syn::Type, self_path: &str, resolver: &ImportResolver) -> TryFromImpl {
		let err_ty = i.items.iter().find_map(|item| match item {
			syn::ImplItem::Type(t) if format!("{}", t.ident) == "Error" => Some(&t.ty),
			_ => None,
		});
		let absolute = |ty: &syn::Type| absolute_ty(&subst_self(ty, self_path), resolver);
		let spelled = if !i.generics.params.is_empty() {
			Err(format!("the impl is generic (over `{}`)", src_str(&i.generics.params)))
		} else {
			match (absolute(src), err_ty.map(|err_ty| (err_ty, absolute(err_ty)))) {
				(Some(src), Some((_, Some(err)))) => Ok((src, err)),
				(None, _) => Err(format!("the source type `{}` has no mapping", src_str(src))),
				(_, Some((err_ty, None))) => Err(format!("its error type `{}` has no mapping", src_str(err_ty))),
				(_, None) => Err("its error type is not given".to_owned()),
			}
		};
		TryFromImpl { src: src.clone(), spelled }
	}

	/// The name the impl of the type of the given name goes by where it is noted as not mapped
	fn item(&self, ident: &str) -> String {
		format!("{} as TryFrom<{}>", ident, src_str(&self.src))
	}
}

/// Returns true if the given type, written among the given items of a module (which the
/// resolver is of), names a type of the mapped crates which is not public (or lives in a
/// private module), and which thus only appears in API the crates keep to themselves
fn names_non_public_type(ty: &syn::Type, items: &[syn::Item], resolver: &ImportResolver, ast_storage: &FullLibraryAST) -> bool {
	let declared_non_public = |items: &[syn::Item], ident: &str| items.iter().any(|item| {
		let (item_ident, vis) = match item {
			syn::Item::Struct(s) => (&s.ident, &s.vis),
			syn::Item::Enum(e) => (&e.ident, &e.vis),
			syn::Item::Type(t) => (&t.ident, &t.vis),
			_ => return false,
		};
		item_ident == ident && !matches!(vis, syn::Visibility::Public(_))
	});
	match ty {
		syn::Type::Path(p) => {
			let non_public_arg = p.path.segments.iter().any(|seg| match &seg.arguments {
				syn::PathArguments::AngleBracketed(args) => args.args.iter().any(|arg|
					matches!(arg, syn::GenericArgument::Type(arg_ty) if names_non_public_type(arg_ty, items, resolver, ast_storage))),
				_ => false,
			});
			if non_public_arg { return true; }
			let resolved = match resolver.maybe_resolve_path(&p.path) {
				Some(resolved) => resolved,
				// (The module's own private types do not resolve)
				None => return p.path.get_ident().map(|ident| declared_non_public(items, &format!("{}", ident))).unwrap_or(false),
			};
			let (module, ident) = split_type_path(&resolved);
			match ast_storage.modules.get(module) {
				Some(astmod) => declared_non_public(&astmod.items, ident),
				// (Only public modules of the mapped crates are loaded)
				None => ast_storage.modules.contains_key(resolved.splitn(2, "::").next().unwrap()),
			}
		},
		syn::Type::Reference(r) => names_non_public_type(&r.elem, items, resolver, ast_storage),
		syn::Type::Slice(s) => names_non_public_type(&s.elem, items, resolver, ast_storage),
		syn::Type::Array(a) => names_non_public_type(&a.elem, items, resolver, ast_storage),
		syn::Type::Tuple(t) => t.elems.iter().any(|elem| names_non_public_type(elem, items, resolver, ast_storage)),
		_ => false,
	}
}

/// Renders a type spelled with absolute paths (see absolute_ty) as it is named in the generated
/// crate, which reaches the `alloc` crate's items through `std`'s re-exports of them.
fn generated_ty_str(ty: &syn::Type) -> String {
	let mut res = String::new();
	for (idx, part) in src_str(ty).split("alloc::").enumerate() {
		if idx != 0 {
			let path_start = !res.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ':');
			res.push_str(if path_start { "std::" } else { "alloc::" });
		}
		res.push_str(part);
	}
	res
}

/// Why types whose native type is generic carry no `TryFrom` conversions (see TryFromImpl)
const TRY_FROM_GENERIC_TARGET: &'static str = "the native type is generic, which an impl for one of its instantiations need not apply to";

/// The (resolved) paths of the `Error` types of the `TryFrom` impls of types which may carry
/// the conversion (see UniffiTypes::error_types)
fn try_from_error_paths(uniffi: &UniffiTypes) -> Vec<String> {
	let mut paths = Vec::new();
	for (target, try_from_impls) in uniffi.try_from_impls.iter() {
		let carrier = (uniffi.objects.contains_key(target) && well_known_custom_type(target).is_none()) ||
			uniffi.mirror_enums.contains(target) || uniffi.unit_enums.contains_key(target);
		if !carrier { continue; }
		for try_from_impl in try_from_impls.iter() {
			if let Ok((_, syn::Type::Path(err))) = &try_from_impl.spelled {
				paths.push(err.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect::<Vec<_>>().join("::"));
			}
		}
	}
	paths
}

/// A `TryFrom` impl whose source and error types map, ready to be written out as a function
/// (see TryFromImpl)
struct TryFromConv {
	/// The name the impl goes by where it is noted as not mapped
	item: String,
	/// The function's name within its type: `try_from_{x}`
	name: String,
	/// The source type, as written and as named in the generated crate
	src: String,
	src_native: String,
	/// The function's arguments - the source value, or the elements of a source tuple (if
	/// `tuple` is set) - each with its name, the name of its mapped type and its conversion
	args: Vec<(String, String, ArgConv)>,
	tuple: bool,
	/// The mapping of the impl's `Error` type
	err: ErrRet,
}

impl TryFromConv {
	/// Writes the conversion out as the function `fn_name` returning `ret_ty` (or raising the
	/// impl's error), which `ok_expr` builds from the native value `res`
	fn write<W: Write>(&self, w: &mut W, indent: &str, export_attr: &str, fn_name: &str, ident: &syn::Ident, native_path: &str, ret_ty: &str, ok_expr: &str) {
		let tokens = self.args.iter().map(|(_, token, _)| &token[..]).collect::<Vec<_>>().join(" and a ");
		let params = self.args.iter().map(|(name, _, arg)| format!("{}: {}", name, arg.uniffi_ty())).collect::<Vec<_>>().join(", ");
		let mut value = self.args.iter().map(|(name, _, arg)| arg.conv_expr(name)).collect::<Vec<_>>().join(", ");
		if self.tuple { value = format!("({},)", value); }
		writeln!(w, "{}/// Tries to convert a {} into a {} (the native type's `TryFrom<{}>` implementation)", indent, tokens, ident, self.src).unwrap();
		writeln!(w, "{}{}", indent, export_attr).unwrap();
		writeln!(w, "{}pub fn {}({}) -> Result<{}, {}> {{", indent, fn_name, params, ret_ty, self.err.uniffi_ty()).unwrap();
		writeln!(w, "{}\tmatch <{} as core::convert::TryFrom<{}>>::try_from({}) {{", indent, native_path, self.src_native, value).unwrap();
		writeln!(w, "{}\t\tOk(res) => Ok({}),", indent, ok_expr).unwrap();
		writeln!(w, "{}\t\t{}", indent, self.err.arm()).unwrap();
		writeln!(w, "{}\t}}", indent).unwrap();
		writeln!(w, "{}}}", indent).unwrap();
	}

	/// Records the impl as not mapped because the function it maps to would have a name which
	/// is taken
	fn note_name_taken(&self, module: &str, fn_name: &str, taken_by: &str) {
		note_unmapped(module, self.item.clone(), format!("its conversion would be named `{}`, which {} is already named", fn_name, taken_by));
	}
}

/// Maps the `TryFrom` impls of the type at native_path (see TryFromImpl) whose source and error
/// types map, in the type's module (which the resolver is of). The others are recorded as not
/// mapped, as all of them are if `unplaced` gives a reason the type cannot carry conversions.
fn map_try_from_impls(native_path: &str, unplaced: Option<&str>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Vec<TryFromConv> {
	let (module, ident) = split_type_path(native_path);
	let mut convs = Vec::new();
	for try_from_impl in uniffi.try_from_impls.get(native_path).map(|impls| &impls[..]).unwrap_or(&[]) {
		let item = try_from_impl.item(ident);
		let (src_ty, err_ty) = match (&try_from_impl.spelled, unplaced) {
			(_, Some(reason)) => { note_unmapped(module, item, reason.to_owned()); continue; },
			(Err(reason), _) => { note_unmapped(module, item, reason.clone()); continue; },
			(Ok((src_ty, err_ty)), None) => (src_ty, err_ty),
		};
		let src = src_str(&try_from_impl.src);
		let err = match map_err_ty(err_ty, resolver, crate_types, uniffi) {
			Some(err) => err,
			None => { note_unmapped(module, item, format!("its error type `{}` has no mapping", src_str(err_ty))); continue; },
		};
		let (elems, tuple): (Vec<&syn::Type>, bool) = match src_ty {
			syn::Type::Tuple(t) if !t.elems.is_empty() => (t.elems.iter().collect(), true),
			_ => (vec![src_ty], false),
		};
		// (Like `from_{x}`, the function is named after the mapped types of its arguments)
		let mut args = Vec::new();
		for (idx, elem) in elems.iter().enumerate() {
			let arg = map_arg_ty(elem, resolver, crate_types, uniffi, &HashMap::new());
			let token = match &arg {
				Some(ArgConv::Owned(conv))|Some(ArgConv::Ref(conv)) => Some(conv.name_token()),
				Some(ArgConv::RefSlice(conv)) => Some(FieldConv::List(Box::new(conv.clone())).name_token()),
				Some(ArgConv::OwnedRebuild(path, _)) => Some(path_ident(path).to_owned()),
				_ => None,
			};
			let name = if tuple { format!("{}", tuple_field_name(idx)) } else { "value".to_owned() };
			if let (Some(arg), Some(token)) = (arg, token) { args.push((name, token, arg)); }
		}
		if args.len() != elems.len() {
			note_unmapped(module, item, format!("the source type `{}` has no mapping", src));
			continue;
		}
		let tokens: String = args.iter().map(|(_, token, _)| &token[..]).collect();
		let name = format!("try_from_{}", snake_case(&tokens));
		convs.push(TryFromConv { item, name, src, src_native: generated_ty_str(src_ty), args, tuple, err });
	}
	convs
}

/// Writes out (into the given method block buffer, which already holds the object's other
/// methods) a `try_from_{x}` constructor for each mappable `impl TryFrom<X> for` the object's
/// native type (see TryFromImpl). Like the `from_{x}` constructors, these exist for objects
/// whose native type is simply the type at their path (`plain`). Impls which do not become a
/// constructor are recorded as not mapped, including those whose constructor's name is that of
/// another method of the object - a native method, or an earlier conversion from another
/// source type which maps to the same type (an object's `as_{trait}` views cannot clash).
fn write_try_from_ctors(methods: &mut Vec<u8>, ident: &syn::Ident, native_path: &str, plain: bool, shared: bool, locked: Option<&HeldIn>, held: bool, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let cow = uniffi.cow_objects.contains(native_path);
	let module = split_type_path(native_path).0;
	let unplaced = if plain { None } else { Some(TRY_FROM_GENERIC_TARGET) };
	for conv in map_try_from_impls(native_path, unplaced, resolver, crate_types, uniffi) {
		if methods_has_fn(methods, &conv.name) {
			conv.note_name_taken(module, &conv.name, "another method of the object");
			continue;
		}
		conv.write(methods, "\t", "#[uniffi::constructor]", &conv.name, ident, native_path, "Self", &wrap_self_expr(shared, locked, held, cow, "res"));
		note_mapped(module, conv.item.clone());
	}
}

/// Writes out a `{snake}_try_from_{x}` free function for each mappable `impl TryFrom<X> for`
/// the given mirrored (or unit) enum (see TryFromImpl), next to its `{snake}_from_{x}`
/// functions (generic enums get none, like generic objects). Impls which do not become a
/// function are recorded as not mapped, including those whose function's name is that of
/// another exported function.
fn write_try_from_fns<W: Write>(w: &mut W, ident: &syn::Ident, native_path: &str, name_snake: &str, claimed_fn_names: &mut HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let module = split_type_path(native_path).0;
	let unplaced = if uniffi.generic_enums.contains_key(native_path) { Some(TRY_FROM_GENERIC_TARGET) } else { None };
	for conv in map_try_from_impls(native_path, unplaced, resolver, crate_types, uniffi) {
		let fn_name = format!("{}_{}", name_snake, conv.name);
		if !claimed_fn_names.insert(fn_name.clone()) {
			conv.note_name_taken(module, &fn_name, "another exported function");
			continue;
		}
		writeln!(w, "").unwrap();
		conv.write(w, "", "#[uniffi::export]", &fn_name, ident, native_path, &format!("crate::{}", native_path), &format!("crate::{}::from_native(&res)", native_path));
		note_mapped(module, conv.item.clone());
	}
}

/// Records as not mapped the `TryFrom` impls of mapped types which neither
/// write_try_from_ctors nor write_try_from_fns saw: those of types which are mapped neither as
/// an object nor as a mirrored enum at their own path (views, structs mirrored as error enums,
/// generic structs mapped per instantiation), and thus have nothing to carry a conversion.
fn note_unplaced_try_from_impls(uniffi: &UniffiTypes) {
	for (path, try_from_impls) in uniffi.try_from_impls.iter() {
		let reason = if uniffi.views.contains_key(path) {
			"the type is exported as a view object, which carries the guard's own `&self` methods only"
		} else if (uniffi.objects.contains_key(path) && well_known_custom_type(path).is_none()) ||
				uniffi.mirror_enums.contains(path) || uniffi.unit_enums.contains_key(path) ||
				uniffi.mirror_structs.contains_key(path) || uniffi.instantiations.contains_key(path) {
			"the type is mapped neither as an object nor as a mirrored enum at its own path, which would carry the conversion"
		} else { continue; };
		let (module, ident) = split_type_path(path);
		for try_from_impl in try_from_impls.iter() {
			let key = (module.to_owned(), try_from_impl.item(ident));
			let seen = UNMAPPED.with(|unmapped| unmapped.borrow().contains_key(&key)) || MAPPED.with(|mapped| mapped.borrow().contains(&key));
			if !seen { note_unmapped(module, key.1, reason.to_owned()); }
		}
	}
}

/// The names of the public inherent methods (associated functions taking some form of `self`)
/// of the type at the given path: what a method call on a value of that type resolves to
/// before auto-deref looks at whatever the type `Deref`s to. (Methods which are not public are
/// not candidates for callers outside of the type's crate, like the bindings.)
fn pub_method_names(path: &str, libast: &FullLibraryAST) -> HashSet<String> {
	let (module, ident) = split_type_path(path);
	let mut names = HashSet::new();
	for item in libast.modules.get(module).map(|astmod| &astmod.items[..]).unwrap_or(&[]).iter() {
		let i = if let syn::Item::Impl(i) = item { i } else { continue; };
		if i.trait_.is_some() { continue; }
		match &*i.self_ty {
			syn::Type::Path(self_p) if self_p.path.segments.last().map(|seg| seg.ident == ident).unwrap_or(false) => {},
			_ => continue,
		}
		for impl_item in i.items.iter() {
			if let syn::ImplItem::Method(m) = impl_item {
				if matches!(m.vis, syn::Visibility::Public(_)) && m.sig.inputs.iter().any(|inp| receiver_of(inp).is_some()) {
					names.insert(format!("{}", m.sig.ident));
				}
			}
		}
	}
	names
}

/// Writes out (into the given method block buffer, which already holds the object's other
/// methods) the methods which the object at native_path - or, given `view`, the view object of
/// the guard at native_path - has through `Deref`: where its native type derefs to (see
/// DerefImpl) a mapped object, native code calls that object's methods on it through
/// auto-deref, so they are exported on it as well, under their own names
/// (`holder_commitment_tx.trust()`, `trusted_commitment_tx.commitment_number()`).
///
/// What is inherited is what auto-deref offers: the target's public `&self` methods, and its
/// `&mut self` methods where `DerefMut` is implemented, but neither consuming methods nor
/// associated functions - and nothing which is the mapping's own rather than the target's
/// native API (field accessors, serialization, trait views). The methods are called on the
/// object's own native value, exactly as its own methods are (see write_native_method), and so
/// resolve as the native call does, through as many `Deref`s as it takes: a target which itself
/// derefs to a mapped object passes that object's methods on as well.
///
/// As in Rust, a method of the object itself wins over one of a target of the same name, and
/// a nearer target's over a farther one's. Such shadowed methods are skipped silently; a
/// method which cannot be exported for another reason - its name is that of something else
/// the object exports (a field accessor, a constructor, ..), or it does not map - is reported
/// as unmapped.
///
/// A method returning a view of the target (see UniffiTypes::views) cannot hand out a view of
/// this object's own native value, as a view type borrows from objects of its one parent type.
/// It returns a view of a copy of the target instead (see write_deref_view_producer).
fn write_deref_methods(methods: &mut Vec<u8>, ident: &str, native_path: &str, self_native_ty: &str, shared: bool, locked: Option<&HeldIn>, held: bool, view: Option<&ViewRecv>, module: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	if deref_impl_of(native_path).is_none() { return; }
	// Everything the object exports already, or will (the names of its `as_{trait}` methods,
	// see write_object_trait_views)
	let mut exported: HashSet<String> = generated_fn_names(methods).into_iter().collect();
	if let Some(traits) = crate_types.trait_impls.get(native_path) {
		exported.extend(traits.iter().filter(|t| uniffi.traits.contains_key(*t)).map(|t| view_fn_name(path_ident(t))));
	}
	// The native methods a call resolves to before it gets to the target being looked at
	let mut shadowing = pub_method_names(native_path, libast);
	let mut inherent_impls = None;
	// The type whose `Deref` impl is followed next, and the native types followed so far
	let mut step = (native_path.to_owned(), self_native_ty.to_owned());
	let mut steps: Vec<String> = Vec::new();
	let mut visited: HashSet<String> = HashSet::new();
	visited.insert(native_path.to_owned());
	let mut mutable = true;
	loop {
		let (step_path, step_native_ty) = step;
		let step_module = split_type_path(&step_path).0;
		let step_items = match libast.modules.get(step_module) { Some(astmod) => &astmod.items, None => break };
		let step_resolver = ImportResolver::new(step_module.splitn(2, "::").next().unwrap(), libast, step_module, step_items);
		// (Targets which are not mapped objects have an accessor only, and a type with several
		// `Deref` impls not even that, see write_as_ref_accessors)
		let (target_path, target_native) = match deref_impl_of(&step_path) {
			Some(Ok(d)) => match deref_target_object(&d, &step_path, &step_native_ty, &step_resolver, crate_types, uniffi) {
				Ok(target) => target,
				Err(_) => break,
			},
			_ => break,
		};
		// (A type which derefs to itself, or back to a type already seen, offers nothing more)
		if !visited.insert(target_path.clone()) { break; }
		mutable &= DEREF_MUT_IMPLS.with(|impls| impls.borrow().contains(&step_path));
		steps.push(step_native_ty);
		let (target_module, target_ident) = split_type_path(&target_path);
		// The target's methods are those of the inherent impl blocks written for its own type:
		// objects of type aliases and of single instantiations of generic structs (see
		// UniffiTypes::instantiations) collect theirs otherwise.
		let declared = libast.modules.get(target_module).map(|astmod| astmod.items.iter().any(|item| match item {
			syn::Item::Struct(s) => s.ident == target_ident,
			syn::Item::Enum(e) => e.ident == target_ident,
			_ => false,
		})).unwrap_or(false);
		if !declared {
			note_unmapped(module, format!("{} (the methods of {})", ident, target_ident),
				format!("`{}` derefs to `{}`, which is mapped through a type alias or as one instantiation of a generic struct: the methods of such objects are not passed on through `Deref`", ident, target_ident));
			break;
		}
		let target_impls = inherent_impls.get_or_insert_with(|| mapped_inherent_impls(libast, crate_types, uniffi));
		for (_, impl_module, i, param_substs) in target_impls.iter().filter(|(impl_path, _, _, _)| *impl_path == target_path) {
			let impl_items = &libast.modules.get(*impl_module).expect("impls come from the library's modules").items;
			let impl_resolver = ImportResolver::new(impl_module.splitn(2, "::").next().unwrap(), libast, impl_module, impl_items);
			for impl_item in i.items.iter() {
				let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
				if !matches!(m.vis, syn::Visibility::Public(_)) || export_status(&m.attrs) != ExportStatus::Export { continue; }
				// Auto-deref lends the target out by reference: mutably only through DerefMut
				// (all the way), and never by value
				match m.sig.inputs.iter().find_map(|inp| receiver_of(inp)) {
					Some((true, false)) => {},
					Some((true, true)) if mutable => {},
					_ => continue,
				}
				let name = format!("{}", m.sig.ident);
				if shadowing.contains(&name) { continue; }
				let unmapped = |reason: String| note_unmapped(module, format!("{}::{}", ident, name),
					format!("(a method of `{}`, which `{}` derefs to) {}", target_ident, ident, reason));
				if exported.contains(&name) {
					unmapped(format!("the object already exports a `{}` which is not one of its own native methods (those simply shadow the target's) but a constructor, an accessor or another method of the mapping, in whose place this one cannot be exported", name));
					continue;
				}
				if PRELUDE_TRAIT_METHODS.contains(&&name[..]) {
					unmapped(format!("a call of `{}` on the object may resolve to the std prelude trait method of that name instead of reaching this one", name));
					continue;
				}
				let mut method = Vec::new();
				// (The method is called on this object's own native value, reached as for any of
				// its own methods, with the target as the method's `Self`)
				// (The method is exported under the name it has on the target, which is not its
				// native one if that is reserved in some target language, see exported_method_name)
				if let Some(name) = write_native_method(&mut method, m, native_path, &target_native, shared, locked, held, view, param_substs, &impl_resolver, crate_types, uniffi, &exported) {
					// The method's docs say where it comes from (after the native docs, which may
					// have been cut short)
					let text = String::from_utf8(method).expect("generated code is UTF-8");
					let decl = text.find(&format!("\tpub fn {}(", name)).expect("the method was written");
					methods.extend_from_slice(text[..decl].as_bytes());
					if decl != 0 { writeln!(methods, "\t///").unwrap(); }
					writeln!(methods, "\t/// (A method of `{}`, which this {} dereferences to.)", target_ident, ident).unwrap();
					methods.extend_from_slice(text[decl..].as_bytes());
					exported.insert(name);
					continue;
				}
				let reason = take_skip_reason();
				if !returns_view(m, &impl_resolver, uniffi) {
					unmapped(reason);
					continue;
				}
				match write_deref_view_producer(methods, m, ident, native_path, shared, locked, held, view, &steps, &target_path, &target_native, param_substs, &impl_resolver, crate_types, uniffi) {
					Some(name) => { exported.insert(name); },
					None => unmapped(take_skip_reason()),
				}
			}
		}
		shadowing.extend(pub_method_names(&target_path, libast));
		step = (target_path, target_native);
	}
}

/// Writes out (into the given method block buffer) a method which the object (or view object)
/// at native_path has through `Deref` (see write_deref_methods) and which produces a view of
/// the mapped object it derefs to. A view borrows from the native value held by an object of
/// its one parent type, which this object's own native value is not, so the method returns a
/// view of a copy of the target as it is now: it makes the copy as the target's own object,
/// just like the `Deref` accessor does (see write_as_ref_accessors), and calls that object's
/// producer. This costs one clone of the target per view created, and takes a target which is
/// `Clone` and a view which borrows rather than re-locks (see ViewKind). `steps` are the native
/// types dereferenced to get to the target, starting with the object's own. Returns the
/// method's name if it was written, or None with the reason (see skip).
fn write_deref_view_producer(out: &mut Vec<u8>, m: &syn::ImplItemMethod, ident: &str, native_path: &str, shared: bool, locked: Option<&HeldIn>, held: bool, view: Option<&ViewRecv>, steps: &[String], target_path: &str, target_native: &str, param_substs: &HashMap<String, ParamSubst>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<String> {
	let ViewProducer { name, args, shape, owners: _ } = analyze_view_producer(m, target_path, target_native, param_substs, resolver, crate_types, uniffi)?;
	// (The target's object exports the producer, which is called below, under this name as well,
	// see write_view_producer)
	let native_name = name;
	let name = exported_method_name(&native_name, args.iter().filter(|(_, conv)| !matches!(conv, ArgConv::SkipSecp(_))).count(), false, &HashSet::new());
	let view_ident = path_ident(shape.view_path());
	let target_ident = path_ident(target_path);
	if uniffi.views.get(shape.view_path()).map(|info| info.kind != ViewKind::Borrow).unwrap_or(true) {
		return skip(format!("returns a `{}`, which takes its lock through a `{}` object on each call, while the `{}` this is called on is not an object of its own", view_ident, target_ident, target_ident));
	}
	let target_ty: syn::Type = syn::parse_str(target_native).expect("native types are valid types");
	let target_ref: syn::Type = syn::parse_quote!(&#target_ty);
	let copy = match map_ret_ty_intern(&target_ref, resolver, crate_types, uniffi, false) {
		Some(RetKind::RefClone(FieldConv::Obj(path, clonable))) if path == target_path => RetKind::RefClone(FieldConv::Obj(path, clonable)),
		_ => return skip(format!("returns a `{}`, which would have to borrow from a copy of the `{}`, which cannot be made", view_ident, target_ident)),
	};
	shape.register_tuples(uniffi);

	writeln_docs_capped(out, &m.attrs, "\t", 1500);
	writeln_renamed_method_docs(out, &native_name, &name);
	writeln!(out, "\t///").unwrap();
	writeln!(out, "\t/// (A method of `{}`, which this {} dereferences to.", target_ident, ident).unwrap();
	writeln!(out, "\t/// The returned {} is a view of a copy of that {}", view_ident, target_ident).unwrap();
	writeln!(out, "\t/// as it is now: later changes to this object do not show through it.)").unwrap();
	write!(out, "\tpub fn {}(&self", name).unwrap();
	let mut call_args = String::new();
	for (arg_name, conv) in args.iter() {
		if let ArgConv::SkipSecp(_) = conv { continue; }
		write!(out, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
		call_args.push_str(&format!(", {}", arg_name));
	}
	if let ViewShape::Res(_, err) = &shape {
		writeln!(out, ") -> Result<{}, {}> {{", shape.uniffi_ty(), err.uniffi_ty()).unwrap();
	} else {
		writeln!(out, ") -> {} {{", shape.uniffi_ty()).unwrap();
	}
	writeln!(out, "\t\tlet view_owner = {{").unwrap();
	let mut target_expr = write_self_ref(out, "\t\t\t", ident, native_path, shared, locked, held, view, uniffi);
	for step_native_ty in steps.iter() {
		target_expr = format!("<{} as core::ops::Deref>::deref({})", step_native_ty, target_expr);
	}
	writeln!(out, "\t\t\tlet mut ret = {};", target_expr).unwrap();
	copy.write_ret_conv(out, "\t\t\t", None);
	writeln!(out, "\t\t}};").unwrap();
	// (The target's own object runs the native method, and keeps the copy alive for the view)
	writeln!(out, "\t\tcrate::{}::{}(&view_owner{})", target_path, name, call_args).unwrap();
	writeln!(out, "\t}}").unwrap();
	Some(name)
}

/// Writes out the object of one concrete instantiation of a generic struct mapped per
/// instantiation (see UniffiTypes::instantiations): a value object like that of a non-generic
/// struct, with the methods of the impl blocks which apply to the instantiation (see
/// instantiation_impls). Types spelled with the struct's (or an impl block's) type parameters
/// map as the instantiation's arguments.
fn writeln_uniffi_instantiation<W: Write>(w: &mut W, s: &syn::ItemStruct, args: &[String], obj_path: &str, items: &[syn::Item], module: &str, libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	let struct_path = format!("{}::{}", module, s.ident);
	let ident = uniffi.objects.get(obj_path).expect("instantiations are mapped as objects").1;
	let native_ty = value_inst_ty(obj_path).expect("instantiations have a native type");
	let arg_ty = |arg: &String| -> syn::Type { syn::parse_str(arg).expect("resolved paths are valid types") };
	let mut type_substs: HashMap<String, syn::Type> = type_param_names(&s.generics).zip(args.iter().map(arg_ty)).collect();
	let mut methods = Vec::new();
	for (i, bindings) in instantiation_impls(items, &struct_path, args, resolver, crate_types) {
		// Types are substituted by parameter name for the object as a whole, so an impl block
		// using one of the names for a different argument cannot be mapped alongside the rest
		let renames = bindings.iter().any(|(name, concrete)|
			type_substs.get(name).map(|bound| src_str(bound) != *concrete).unwrap_or(false));
		for impl_item in i.items.iter() {
			let m = if let syn::ImplItem::Method(m) = impl_item { m } else { continue; };
			if renames {
				if matches!(m.vis, syn::Visibility::Public(_)) && export_status(&m.attrs) == ExportStatus::Export {
					note_unmapped(module, format!("{}::{}", ident, m.sig.ident),
						"its impl block reuses the name of another of the type's parameters for a different argument".to_owned());
				}
				continue;
			}
			methods.push((m, HashMap::new()));
		}
		if !renames {
			for (name, concrete) in bindings.iter() { type_substs.insert(name.clone(), arg_ty(concrete)); }
		}
	}
	let mut attrs = s.attrs.clone();
	let arg_idents: Vec<&str> = args.iter().map(|arg| split_type_path(arg).1).collect();
	let note = format!(" (This is the native `{}<{}>`: each instantiation of the generic", s.ident, arg_idents.join(", "));
	let note_cont = format!(" `{}` in use is mapped as an object of its own.)", s.ident);
	attrs.push(syn::parse_quote!(#[doc = ""]));
	attrs.push(syn::parse_quote!(#[doc = #note]));
	attrs.push(syn::parse_quote!(#[doc = #note_cont]));
	*uniffi.current_type_substs.borrow_mut() = type_substs;
	writeln_uniffi_object(w, ident, &attrs, Some(&s.fields), None, &methods, None, false, &HashSet::new(), Some(&native_ty), module, libast, resolver, crate_types, uniffi, claimed_fn_names);
	uniffi.current_type_substs.borrow_mut().clear();
}

/// An expression converting the owned uniffi argument `arg` into what a native trait method
/// expects, used when delegating a uniffi trait implementation to an object's native one. Only
/// usable when the conversion is not TraitArgConv::RefSliceOfRefs.
fn delegate_arg_expr(conv: &TraitArgConv, arg: &str) -> String {
	match conv {
		TraitArgConv::Owned(FieldConv::MirrorEnum(_, true)) => format!("owned_{}.as_native()", arg),
		TraitArgConv::Owned(conv) => conv.from_conv_expr(arg),
		TraitArgConv::Ref(conv) => match conv {
			FieldConv::Obj(_, cow) => format!("{}{}.inner.read().unwrap()", value_deref(*cow), arg),
			FieldConv::TakeableObj(path) => format!("{}.inner.read().unwrap().as_ref().expect(\"{} was consumed by an earlier call and can no longer be used\")", arg, path_ident(path)),
			FieldConv::SharedObj(_, _, held_in) => {
				if let Some(held_in) = held_in {
					held_in.read_ref(arg)
				} else {
					format!("&*{}.inner", arg)
				}
			},
			FieldConv::Prim(_)|FieldConv::Str|FieldConv::Bytes|FieldConv::CloneNative(_) =>
				format!("&{}", arg),
			_ => format!("&({})", conv.from_conv_expr(arg)),
		},
		// Slices of tuples holding references are built in two stages (owned tuples, then the
		// references into them); all the temporaries live until the end of the call statement
		TraitArgConv::RefSlice(FieldConv::Tuple(elems, _)) if elems.iter().any(|e| e.contains_by_ref()) => {
			let tuple_conv = FieldConv::Tuple(elems.clone(), String::new());
			format!("&{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>().iter().map(|inner_tuple| {}).collect::<Vec<_>>()[..]",
				arg, tuple_conv.from_conv_expr("inner_arg"), tuple_refs_expr(elems, "inner_tuple"))
		},
		TraitArgConv::RefSlice(conv) =>
			format!("&{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>()[..]", arg, conv.from_conv_expr("inner_arg")),
		TraitArgConv::OptRef(conv) => match conv {
			FieldConv::Obj(_, cow) => format!("{}.as_ref().map(|inner_arg| Clone::clone({}inner_arg.inner.read().unwrap())).as_ref()", arg, value_deref(*cow)),
			FieldConv::SharedObj(_, _, None) => format!("{}.as_ref().map(|inner_arg| &*inner_arg.inner)", arg),
			FieldConv::Prim(_)|FieldConv::CloneNative(_) => format!("{}.as_ref()", arg),
			_ => unreachable!(),
		},
		// Chained temporaries all live until the end of the call statement
		TraitArgConv::RefSliceOfRefs(conv) =>
			format!("&{}.into_iter().map(|inner_arg| {}).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..]", arg, conv.from_conv_expr("inner_arg")),
		// Chained temporaries all live until the end of the call statement
		TraitArgConv::OptRefSlice(conv, elem_refs) => {
			if *elem_refs {
				format!("{}.as_ref().map(|v| v.iter().map(|inner_arg| {}).collect::<Vec<_>>()).as_ref().map(|v| v.iter().collect::<Vec<_>>()).as_ref().map(|v| &v[..])", arg, conv.from_conv_expr("inner_arg"))
			} else {
				format!("{}.as_ref().map(|v| v.iter().map(|inner_arg| {}).collect::<Vec<_>>()).as_ref().map(|v| &v[..])", arg, conv.from_conv_expr("inner_arg"))
			}
		},
		// &String coerces to &str and &ScriptBuf to &Script
		TraitArgConv::RefBorrowed(_, _) => format!("&{}", arg),
		// (&[u8] implements both Read and LengthLimitedRead)
		TraitArgConv::ReadBuf(_) => format!("&mut &{}[..]", arg),
		// The global context stands in for skipped secp context arguments
		TraitArgConv::SkipSecp(_) => "&bitcoin::secp256k1::global::SECP256K1".to_owned(),
		TraitArgConv::Param(subst, _) => subst.arg_conv_expr(arg),
		TraitArgConv::Snapshot(_) => unreachable!("methods taking a snapshot Record are not delegable (see delegable_trait_args)"),
	}
}

/// Returns true if arguments of the given conversions can be converted from their uniffi
/// values into what the native trait method takes (see delegate_arg_expr), ie if a uniffi-side
/// caller can be forwarded to a native implementation of the method.
fn delegable_trait_args(args: &[(String, TraitArgConv)]) -> bool {
	!args.iter().any(|(_, conv)| match conv {
		// (No native value can be built from a snapshot Record)
		TraitArgConv::Snapshot(_) => true,
		TraitArgConv::RefSliceOfRefs(_) => false,
		TraitArgConv::OptRef(inner) => match inner {
			FieldConv::Obj(_, _)|FieldConv::SharedObj(_, _, None)|
			FieldConv::Prim(_)|FieldConv::CloneNative(_) => false,
			_ => true,
		},
		_ => false,
	})
}

/// Writes the body of a function forwarding a uniffi-side call of a mapped trait's method to a
/// native implementation of it: calls `{native_call_path}::{method}` on `receiver_expr` with
/// the (uniffi-typed, same-named) arguments converted, and converts what it returns back.
fn write_native_trait_call<W: Write>(w: &mut W, native_call_path: &str, method_ident: &syn::Ident, receiver_expr: &str, impl_args: &[(String, TraitArgConv)], impl_ret: &TraitRet) {
	// Reference-holding enum arguments are built from an owned holder which must outlive
	// the call
	for (arg_name, conv) in impl_args.iter() {
		if let TraitArgConv::Owned(FieldConv::MirrorEnum(_, true)) = conv {
			writeln!(w, "\t\tlet owned_{} = {}.into_native_owned();", arg_name, arg_name).unwrap();
		}
	}
	write!(w, "\t\tlet mut ret = {}::{}({}", native_call_path, method_ident, receiver_expr).unwrap();
	for (arg_name, conv) in impl_args.iter() {
		write!(w, ", {}", delegate_arg_expr(conv, arg_name)).unwrap();
	}
	writeln!(w, ");").unwrap();
	match impl_ret {
		TraitRet::Unit => writeln!(w, "\t\tret").unwrap(),
		TraitRet::Plain(conv) => writeln!(w, "\t\t{}", conv.to_owned_expr("ret")).unwrap(),
		TraitRet::ResultRet(ok, err) => {
			writeln!(w, "\t\tmatch ret {{").unwrap();
			match ok {
				Some(conv) => writeln!(w, "\t\t\tOk(res) => Ok({}),", conv.to_owned_expr("res")).unwrap(),
				None => writeln!(w, "\t\t\tOk(res) => Ok(res),").unwrap(),
			}
			writeln!(w, "\t\t\t{}", err.from_native_arm()).unwrap();
			writeln!(w, "\t\t}}").unwrap();
		},
	}
}

/// The name which the value a variant of a dispatch enum holds is bound to in the match arms
/// of the enum's trait implementations (see TraitVariant::read_ref)
const VARIANT_BINDING: &str = "this_impl";

/// How a mapped type's native implementation of a mapped trait is held in, and reached through,
/// its variant of the trait's dispatch enum (see trait_variant and writeln_trait_dispatch).
struct TraitVariant {
	/// The implementing type's path
	path: String,
	/// The variant's name: that of the implementing type
	name: String,
	/// The type of what the variant holds: the type's mapped object (an `Arc` of the wrapper
	/// foreign code holds, so the object and whatever is given its handle share one native
	/// value), or, for a mirrored enum, which is a plain value, an `Arc` of the native value
	payload_ty: String,
	/// An expression yielding a reference to the native value, given what the variant holds
	/// bound as VARIANT_BINDING: through the lock of an object which has one, held until the end
	/// of the enclosing statement
	read_ref: String,
	/// The same for a mutable reference, where there is a way to get one: through the write lock
	/// of an object which has a lock
	write_ref: Option<String>,
	/// The associated types which this implementation binds to something else than the trait's
	/// dispatch enum does, by the path of the trait bounding the associated type (which the
	/// enum binds it to the handle of), with the conversion of the implementation's own binding
	/// (see FieldConv::ObjAsTrait and FieldConv::Never)
	bindings: Vec<(String, FieldConv)>,
	/// Whether the implementing type is a mirrored enum rather than an object
	is_enum: bool,
}

/// Decides whether (and how) the dispatch enum of the mapped trait at `trait_path` holds the
/// native implementation of the trait by the mapped type at `obj_path`. This is the one rule
/// both the enum's variants (see trait_variants) and each type's `as_{trait}` method (see
/// write_object_trait_views) follow, so the two always agree.
///
/// Returns `Ok(None)` if the type is no implementation of the trait to begin with (or the trait
/// has no dispatch enum of its own, see trait_has_handle), and `Err` with the reason if it is
/// one which the enum cannot hold:
///  * a native method taking `&mut self` needs exclusive access, which only objects holding
///    their native value behind a lock (their own, or that of the lock wrapper they live in,
///    see UniffiTypes::held_in) can give,
///  * an associated type which the implementation binds to a concrete type must be convertible
///    to and from the handle the enum binds it to: it must be uninhabited, or a mapped value
///    object held by the bounding trait's own dispatch enum (and, where values of it are taken
///    as arguments, readable back from what any other implementation serializes as).
///
/// The native value is reached through the object's own storage, whatever that is (see
/// TraitVariant::read_ref): calls through an object holding its value behind a lock take that
/// lock for the duration of the call, like the object's own methods do.
fn trait_variant(obj_path: &str, trait_path: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, depth: usize) -> Result<Option<TraitVariant>, String> {
	if depth > 4 || !trait_has_handle(trait_path, uniffi) { return Ok(None); }
	let mt = uniffi.traits.get(trait_path).expect("traits with a handle are mapped");
	let (module, ident_str) = split_type_path(obj_path);
	let is_enum = uniffi.mirror_enums.contains(obj_path) || uniffi.unit_enums.contains_key(obj_path);
	let object = uniffi.objects.get(obj_path);
	if is_enum {
		// (Reference-holding enums only convert to their native form via an owned holder)
		if uniffi.borrowing_enums.contains(obj_path) { return Ok(None); }
	} else if object.is_none() || uniffi.consumable.contains(obj_path) {
		return Ok(None);
	}
	let implements = crate_types.trait_impls.get(obj_path).map(|impls| impls.iter().any(|t| t == trait_path)).unwrap_or(false);
	// A lock wrapper's object (see LockWrapper) is also an implementation of each trait of the
	// wrapped interface, through its lock and whichever implementation it holds
	let via_wrapper = uniffi.lock_wrappers.get(obj_path)
		.filter(|lw| !implements && lw.active && lw.chain.iter().any(|member| member == trait_path));
	if !implements && via_wrapper.is_none() { return Ok(None); }
	let obj_items = match libast.modules.get(module) { Some(astmod) => &astmod.items, None => return Ok(None) };
	let obj_crate = module.splitn(2, "::").next().unwrap();
	let obj_resolver = ImportResolver::new(obj_crate, libast, module, obj_items);
	let ident = syn::Ident::new(ident_str, proc_macro2::Span::call_site());
	let trait_ident = path_ident(trait_path);

	// Traits with injected eq/hash methods compare and hash implementations through methods
	// of the uniffi trait, which a native implementation has no way to answer for a foreign one
	if mt.has_eq || mt.has_hash {
		return Err(format!("implementations of `{}` are compared and hashed through methods of the mapped trait, which a native implementation could not answer for a foreign one", trait_ident));
	}
	// A generic enum is mirrored at one instantiation, which the native impl must cover
	if let Some((_, substs)) = uniffi.generic_enums.get(obj_path) {
		if !generic_enum_impl_applies(&ident, trait_path, substs, obj_items, &obj_resolver, crate_types, uniffi) {
			return Err(format!("its implementation of `{}` does not cover the instantiation the enum is mirrored at", trait_ident));
		}
	}

	let shared = object.map(|(instantiation, _)| instantiation.is_some()).unwrap_or(false) && value_inst_ty(obj_path).is_none();
	let held = uniffi.option_held.contains(obj_path);
	let cow = uniffi.cow_objects.contains(obj_path);
	let var = VARIANT_BINDING;
	let (payload_ty, read_ref, write_ref) = if is_enum {
		let native_ty = uniffi.generic_enums.get(obj_path).map(|(instantiation, _)| instantiation.clone()).unwrap_or_else(|| obj_path.to_owned());
		(format!("std::sync::Arc<{}>", native_ty), format!("&**{}", var), None)
	} else {
		let payload_ty = format!("std::sync::Arc<crate::{}>", obj_path);
		if let Some(held_in) = uniffi.held_in.get(obj_path) {
			(payload_ty, held_in.read_ref(var), Some(held_in.write_ref(var)))
		} else if let Some(lw) = via_wrapper {
			(payload_ty, format!("&*{}(&*{}.inner)", lw.read_fn, var), Some(format!("&mut *{}(&*{}.inner)", lw.write_fn, var)))
		} else if shared {
			(payload_ty, format!("&*{}.inner", var), None)
		} else {
			let write_ref = if held {
				format!("{}.inner.write().unwrap().as_mut().expect(\"{} was consumed by an earlier call and can no longer be used\")", var, ident_str)
			} else { value_mut_expr(obj_path, &format!("{}.inner.write().unwrap()", var), crate_types, uniffi) };
			(payload_ty, value_ref_expr(held, cow, ident_str, &format!("{}.inner.read().unwrap()", var)), Some(write_ref))
		}
	};

	let mut bindings: Vec<(String, FieldConv)> = Vec::new();
	// The chain members' method signatures must be mapped with their own modules' imports
	for (chain_idx, (_, chain_module, chain_t)) in mt.chain.iter().enumerate() {
		let chain_items = &libast.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
		for item in chain_t.items.iter() {
			let m = match item {
				syn::TraitItem::Method(m) => m,
				_ => continue,
			};
			// (Provided methods which are not part of the mapped trait are left to their native
			// default by the dispatch enum, like by any foreign implementation)
			if m.default.is_some() && mt.hidden_provided.contains_key(&(chain_idx, format!("{}", m.sig.ident))) { continue; }
			let (args, ret, _, _, mut_self) = map_trait_method(&m.sig, &mt.assoc_substs, &resolver, crate_types, uniffi)
				.expect("mapped traits have mappable methods");
			if mut_self && write_ref.is_none() {
				return Err(format!("`{}::{}` takes `&mut self`, and {}", chain_t.ident, m.sig.ident, if is_enum {
					"a mirrored enum is a plain value, which nothing could keep the mutation of"
				} else {
					"the object shares its native value with other native objects (in an `Arc`), so nothing has exclusive access to it"
				}));
			}
			// Associated types projected to a trait's handle are bound to a type of its own by
			// the implementation, which values are converted to and from
			for ((assoc_name, concrete), owner) in mt.assoc_substs.iter().zip(mt.assoc_owners.iter()) {
				let bound_trait = match handle_trait(concrete, uniffi) { Some(bound_trait) => bound_trait, None => continue };
				let taken = args.iter().any(|(_, conv)| conv.contains_trait_obj(&bound_trait));
				if !taken && !ret.contains_trait_obj(&bound_trait) { continue; }
				let unconvertible = |why: &str| format!("it binds `{}::{}` (which `{}::{}` {}) to a type which {}",
					path_ident(owner), assoc_name, chain_t.ident, m.sig.ident, if taken { "takes" } else { "returns" }, why);
				if via_wrapper.is_some() { return Err(unconvertible("is whatever the implementation it holds binds it to")); }
				let binding = match impl_assoc_conv(&ident, owner, assoc_name, obj_items, &obj_resolver, crate_types, uniffi) {
					Some(binding) => binding,
					None => return Err(unconvertible("is not mapped")),
				};
				let binding = match binding {
					FieldConv::Never => binding,
					// (Bound to the handle itself: nothing to convert)
					FieldConv::TraitObj(ref bound_to) if *bound_to == bound_trait => continue,
					FieldConv::Obj(ref binding_path, _) => {
						let binding_impls = crate_types.trait_impls.get(binding_path);
						let impls = |path: &str| binding_impls.map(|l| l.iter().any(|t| t == path)).unwrap_or(false);
						// Values handed out are held by the bounding trait's dispatch enum, as
						// their own variant of it
						match trait_variant(binding_path, &bound_trait, libast, crate_types, uniffi, depth + 1) {
							Ok(Some(_)) => {},
							_ => return Err(unconvertible(&format!("no `{}` can hold", handle_ident(path_ident(&bound_trait))))),
						}
						// ... and values taken are those held by such a variant or, for any
						// other implementation, read back from what it serializes as
						let serializes = uniffi.traits.get(&bound_trait).map(|bound_mt| bound_mt.has_writeable).unwrap_or(false);
						if taken && !(serializes && (impls(SER_READABLE) || impls(SER_LENGTH_READABLE))) {
							return Err(unconvertible(&format!("cannot be read back from the serialization of an arbitrary `{}`", path_ident(&bound_trait))));
						}
						let clonable = crate_types.is_clonable(&format!("crate::{}", binding_path));
						FieldConv::ObjAsTrait(bound_trait.clone(), Box::new(binding.clone()), clonable)
					},
					_ => return Err(unconvertible("is neither a mapped value object nor uninhabited")),
				};
				// (The conversion of an argument goes through its mapped form, see
				// write_dispatch_arm, which must thus be convertible to the native one)
				let bound_args: Vec<(String, TraitArgConv)> = args.iter().filter(|(_, conv)| conv.contains_trait_obj(&bound_trait))
					.map(|(name, conv)| (name.clone(), conv.subst_trait_obj(&bound_trait, &binding))).collect();
				if !delegable_trait_args(&bound_args) || bound_args.iter().any(|(_, conv)| matches!(conv, TraitArgConv::RefSliceOfRefs(_))) {
					return Err(unconvertible("cannot be built for the argument's shape"));
				}
				if !bindings.iter().any(|(bound, _)| *bound == bound_trait) { bindings.push((bound_trait, binding)); }
			}
		}
	}
	Ok(Some(TraitVariant { path: obj_path.to_owned(), name: ident_str.to_owned(), payload_ty, read_ref, write_ref, bindings, is_enum }))
}

/// The variants of the dispatch enum of the mapped trait at the given path which hold native
/// implementations: one per mapped type implementing the trait natively which the enum can
/// hold (see trait_variant), in the order of their names.
fn trait_variants(trait_path: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Vec<TraitVariant> {
	let mut candidates: Vec<&String> = crate_types.traits_impld.get(trait_path).map(|implementors| implementors.iter().collect()).unwrap_or_default();
	for (wrapper_path, lw) in uniffi.lock_wrappers.iter() {
		if lw.active && lw.chain.iter().any(|member| member == trait_path) { candidates.push(wrapper_path); }
	}
	let mut seen = HashSet::new();
	let mut res = Vec::new();
	for candidate in candidates {
		if !seen.insert(candidate.clone()) { continue; }
		if let Ok(Some(variant)) = trait_variant(candidate, trait_path, libast, crate_types, uniffi, 0) {
			res.push(variant);
		}
	}
	res.sort_by(|a, b| a.name.cmp(&b.name));
	res
}

/// Writes out an exported `as_{trait}` method for each mapped trait which the native type at
/// native_path implements natively, returning the trait's handle (see handle_ident) holding the
/// object - as the object's variant of the trait's dispatch enum, see trait_variant - like the C
/// bindings' `as_Trait` accessors. The handle is what is passed wherever "some implementation"
/// of the trait is taken, and carries the trait's methods: the object's own namespace stays
/// free of them, and objects implementing several traits with overlapping method names (eg
/// ChannelManager's ChannelMessageHandler and BaseMessageHandler, or InMemorySigner's
/// ChannelSigner and EcdsaChannelSigner) expose every one of them. Whatever calls the handle is
/// given to make reach the object's native implementation directly, never through a uniffi
/// trait object. An implementation which the dispatch enum cannot hold is reported as unmapped.
///
/// `enum_fns` is given (with the crate-wide set of claimed function names) when the type is a
/// mirrored enum rather than an object: the handle then holds the value converted to the native
/// enum, and is returned by an exported `{snake_case_enum}_as_{trait}` free function taking the
/// value, as uniffi enums carry no methods (eg `offers_message_as_onion_message_contents`).
fn write_object_trait_views<W: Write>(w: &mut W, ident: &syn::Ident, native_path: &str, module: &str, used_names: &HashSet<String>, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, mut enum_fns: Option<&mut HashSet<String>>) {
	let is_enum = enum_fns.is_some();
	let mut order: Vec<&String> = Vec::new();
	let mut seen_traits = HashSet::new();
	if let Some(impl_list) = crate_types.trait_impls.get(native_path) {
		for trait_path in impl_list.iter() {
			if uniffi.traits.contains_key(trait_path) && seen_traits.insert(trait_path.clone()) {
				order.push(trait_path);
			}
		}
	}
	// A lock wrapper's object (see LockWrapper) is also an implementation of each mapped trait
	// of the wrapped interface, through its lock and whichever implementation it holds (the
	// trait bounding its parameter aside, which it is the handle of itself, see trait_has_handle)
	let wrapper = uniffi.lock_wrappers.get(native_path).filter(|lw| lw.active);
	if let Some(lw) = wrapper {
		for trait_path in lw.chain.iter() {
			if uniffi.traits.contains_key(trait_path) && seen_traits.insert(trait_path.clone()) {
				order.push(trait_path);
			}
		}
	}
	// (trait path, trait name, view name, variant)
	let mut views: Vec<(String, String, String, TraitVariant)> = Vec::new();
	for trait_path in order {
		let trait_name = path_ident(trait_path);
		let view_name = view_fn_name(trait_name);
		let unmapped = |reason: String| {
			note_unmapped(module, format!("{} as {}", ident, trait_name),
				format!("the native implementation of `{}` is not available as an `{}`: {}", trait_name, handle_ident(trait_name), reason));
		};
		let variant = match trait_variant(native_path, trait_path, libast, crate_types, uniffi, 0) {
			Ok(Some(variant)) => variant,
			Ok(None) => continue,
			Err(reason) => { unmapped(reason); continue; },
		};
		let view_name = if let Some(claimed_fn_names) = enum_fns.as_deref_mut() {
			let fn_name = format!("{}_{}", snake_case(&format!("{}", ident)), view_name);
			if !claimed_fn_names.insert(fn_name.clone()) {
				unmapped(format!("another function named `{}` is already exported", fn_name));
				continue;
			}
			fn_name
		} else {
			if used_names.contains(&view_name) {
				unmapped(format!("the object has another method named `{}`", view_name));
				continue;
			}
			view_name
		};
		views.push((trait_path.clone(), trait_name.to_owned(), view_name, variant));
	}
	if is_enum {
		for (trait_path, trait_name, view_name, variant) in views.iter() {
			writeln!(w, "").unwrap();
			writeln!(w, "/// The given {} as an implementation of {} (its native implementation of the trait): an", ident, trait_name).unwrap();
			writeln!(w, "/// [`{}`] holding the value, usable wherever one is expected.", handle_ident(trait_name)).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(this: crate::{}) -> std::sync::Arc<crate::{}> {{", view_name, native_path, handle_path(trait_path)).unwrap();
			writeln!(w, "\tstd::sync::Arc::new(crate::{} {{ inner: crate::{}::{}(std::sync::Arc::new(this.into_native())) }})",
				handle_path(trait_path), dispatch_path(trait_path), variant.name).unwrap();
			writeln!(w, "}}").unwrap();
		}
	} else if !views.is_empty() {
		writeln!(w, "").unwrap();
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} {{", ident).unwrap();
		for (trait_path, trait_name, view_name, variant) in views.iter() {
			if wrapper.map(|lw| lw.chain.contains(trait_path)).unwrap_or(false) && variant.bindings.is_empty() &&
					!crate_types.trait_impls.get(native_path).map(|impls| impls.contains(trait_path)).unwrap_or(false) {
				writeln!(w, "\t/// The implementation this {} holds, as an implementation of {}: an [`{}`]", ident, trait_name, handle_ident(trait_name)).unwrap();
				writeln!(w, "\t/// through which each call takes this object's lock for its duration (the write lock, for the").unwrap();
				writeln!(w, "\t/// methods which natively take `&mut self`) and is passed on to the implementation.").unwrap();
			} else {
				writeln!(w, "\t/// This {} as an implementation of {} (its native implementation of the trait): an", ident, trait_name).unwrap();
				writeln!(w, "\t/// [`{}`] holding this object, usable wherever one is expected. Calls made through it", handle_ident(trait_name)).unwrap();
				writeln!(w, "\t/// (by native code it was given to, or through its own methods) reach this object directly.").unwrap();
			}
			writeln!(w, "\tpub fn {}(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::{}> {{", view_name, handle_path(trait_path)).unwrap();
			writeln!(w, "\t\tstd::sync::Arc::new(crate::{} {{ inner: crate::{}::{}(self) }})", handle_path(trait_path), dispatch_path(trait_path), variant.name).unwrap();
			writeln!(w, "\t}}").unwrap();
		}
		writeln!(w, "}}").unwrap();
	}
}

/// Returns true if the native impl of the given trait for a generic enum (found in the enum's
/// module) covers the instantiation the enum is mirrored at (see UniffiTypes::generic_enums):
/// the impl must be for the enum over its own parameters, which must substitute as the enum's.
fn generic_enum_impl_applies(ident: &syn::Ident, trait_path: &str, substs: &[(String, ParamSubst)], obj_items: &[syn::Item], obj_resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> bool {
	for item in obj_items.iter() {
		let i = if let syn::Item::Impl(i) = item { i } else { continue; };
		let trait_p = match &i.trait_ { Some((_, trait_p, _)) => trait_p, None => continue };
		if obj_resolver.maybe_resolve_path(trait_p).as_deref() != Some(trait_path) { continue; }
		let self_seg = match &*i.self_ty {
			syn::Type::Path(self_p) if self_p.qself.is_none() => self_p.path.segments.last().unwrap(),
			_ => continue,
		};
		if self_seg.ident != *ident { continue; }
		let impl_substs: HashMap<String, ParamSubst> =
			match resolve_generic_params(&i.generics, obj_resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
				Some(impl_substs) => impl_substs.into_iter().collect(),
				None => continue,
			};
		let args: Vec<&syn::GenericArgument> = match &self_seg.arguments {
			syn::PathArguments::AngleBracketed(args) => args.args.iter().collect(),
			_ => continue,
		};
		if args.len() == substs.len() && args.iter().zip(substs.iter()).all(|(arg, (_, subst))| match arg {
			syn::GenericArgument::Type(syn::Type::Path(p)) => p.path.get_ident()
				.and_then(|param| impl_substs.get(&format!("{}", param)))
				.map(|impl_subst| impl_subst.native_ty() == subst.native_ty()).unwrap_or(false),
			_ => false,
		}) { return true; }
	}
	false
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
			if obj_resolver.maybe_resolve_path(trait_p).as_deref() != Some(trait_path) { continue; }
			match &*i.self_ty {
				syn::Type::Path(self_p)
					if self_p.path.segments.last().map(|seg| seg.ident == *obj_ident).unwrap_or(false) => {},
				_ => continue,
			}
			for impl_item in i.items.iter() {
				if let syn::ImplItem::Type(at) = impl_item {
					if format!("{}", at.ident) == assoc_name {
						if let syn::Type::Path(p) = &at.ty {
							if p.qself.is_none() && matches!(obj_resolver.maybe_resolve_path(&p.path).as_deref(),
									Some("core::convert::Infallible")|Some("std::convert::Infallible")) {
								return Some(FieldConv::Never);
							}
						}
						return map_field_ty(&at.ty, obj_resolver, crate_types, uniffi, false);
					}
				}
			}
		}
	}
	None
}

/// A method of a mapped trait's flattened chain, as mapped (see map_trait_method)
struct TraitMethod<'a> {
	/// The index (in MappedTrait::chain) of the trait declaring the method
	chain_idx: usize,
	/// The method's native name
	ident: &'a syn::Ident,
	/// The name the method is exported under (see exported_trait_method_name)
	name: String,
	attrs: &'a [syn::Attribute],
	args: Vec<(String, TraitArgConv)>,
	ret: TraitRet,
	/// The method's generics and where clause as printed in native implementations of it
	generics: String,
	where_clause: String,
	mut_self: bool,
}

impl<'a> TraitMethod<'a> {
	/// Writes the head of a native implementation of the method, up to its opening brace
	fn write_native_sig<W: Write>(&self, w: &mut W, indent: &str) {
		write!(w, "{}fn {}{}(&{}self", indent, self.ident, self.generics, if self.mut_self { "mut " } else { "" }).unwrap();
		for (arg_name, conv) in self.args.iter() {
			write!(w, ", {}: {}", arg_name, conv.native_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if let Some(ty) = self.ret.native_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
		if !self.where_clause.is_empty() {
			write!(w, " {}", self.where_clause).unwrap();
		}
		writeln!(w, " {{").unwrap();
	}
	/// Writes the head of the method as exported to uniffi, up to (and excluding) whatever
	/// follows the return type
	fn write_uniffi_sig<W: Write>(&self, w: &mut W, prefix: &str) {
		write!(w, "{}fn {}(&self", prefix, self.name).unwrap();
		for (arg_name, conv) in self.args.iter() {
			if let TraitArgConv::SkipSecp(_) = conv { continue; }
			write!(w, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if let Some(ty) = self.ret.uniffi_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
	}
	/// The native arguments, passed on as they came
	fn passed_args(&self) -> String {
		self.args.iter().map(|(arg_name, _)| format!(", {}", arg_name)).collect::<Vec<_>>().join("")
	}
}

/// A provided method of a mapped trait's chain which is not part of the trait's mapping (see
/// MappedTrait::hidden_provided) but whose native signature can be spelled out in the generated
/// crate all the same (see hidden_methods)
struct HiddenMethod {
	chain_idx: usize,
	ident: String,
	/// The head of a native implementation of the method, up to (excluding) its opening brace
	sig: String,
	/// The arguments, passed on as they came
	passed_args: String,
	mut_self: bool,
}

/// The provided methods of the mapped trait's chain which stay hidden from its mapping (every
/// foreign implementation uses the native default) but which a native implementation may
/// still override: where such a method's signature can be spelled out - it is not generic (nor
/// is the trait), and every type in it resolves and involves no associated type - the trait's
/// dispatch enum forwards it to whatever it holds like any other method (see
/// writeln_trait_dispatch), so that a native override is what native code reaches. Otherwise
/// everything held is left to the native default.
fn hidden_methods(mt: &MappedTrait, libast: &FullLibraryAST) -> Vec<HiddenMethod> {
	let mut res = Vec::new();
	if !mt.subst_tys.is_empty() { return res; }
	for (chain_idx, (_, chain_module, chain_t)) in mt.chain.iter().enumerate() {
		let chain_items = &libast.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
		'methods: for item in chain_t.items.iter() {
			let m = if let syn::TraitItem::Method(m) = item { m } else { continue; };
			let sig = &m.sig;
			if m.default.is_none() || !mt.hidden_provided.contains_key(&(chain_idx, format!("{}", sig.ident))) { continue; }
			if sig.asyncness.is_some() || sig.unsafety.is_some() || sig.abi.is_some() || sig.variadic.is_some() { continue; }
			if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() { continue; }
			let mut mut_self = None;
			let mut args = Vec::new();
			let mut passed_args = String::new();
			for inp in sig.inputs.iter() {
				if let Some((by_ref, mutable)) = receiver_of(inp) {
					if !by_ref { continue 'methods; }
					mut_self = Some(mutable);
					continue;
				}
				let arg = if let syn::FnArg::Typed(arg) = inp { arg } else { continue 'methods; };
				let name = if let syn::Pat::Ident(id) = &*arg.pat { format!("{}", id.ident) } else { continue 'methods; };
				let ty = match absolute_ty(&arg.ty, &resolver) { Some(ty) => ty, None => continue 'methods };
				args.push(format!("{}: {}", name, src_str(&ty)));
				passed_args.push_str(&format!(", {}", name));
			}
			let mut_self = match mut_self { Some(mut_self) => mut_self, None => continue };
			let ret = match &sig.output {
				syn::ReturnType::Default => String::new(),
				syn::ReturnType::Type(_, ty) => match absolute_ty(ty, &resolver) {
					Some(ty) => format!(" -> {}", src_str(&ty)),
					None => continue,
				},
			};
			res.push(HiddenMethod {
				chain_idx, ident: format!("{}", sig.ident), passed_args, mut_self,
				sig: format!("fn {}(&{}self{}){}", sig.ident, if mut_self { "mut " } else { "" },
					args.iter().map(|arg| format!(", {}", arg)).collect::<Vec<_>>().join(""), ret),
			});
		}
	}
	res
}

/// The methods of the flattened chain of the mapped trait (see MappedTrait::chain) which are
/// part of its mapping: all but the provided methods which stay hidden (see
/// decide_provided_methods). Each chain member's signatures are resolved with its own defining
/// module's imports.
fn trait_methods<'a>(mt: &MappedTrait<'a>, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Vec<(TraitMethod<'a>, bool)> {
	let mut methods = Vec::new();
	for (chain_idx, (_, chain_module, chain_t)) in mt.chain.iter().enumerate() {
		let chain_items = &libast.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let chain_resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
		for item in chain_t.items.iter() {
			match item {
				syn::TraitItem::Method(m) => {
					// Provided methods are regular methods of the uniffi trait unless their
					// signature does not map (see decide_provided_methods)
					let name = format!("{}", m.sig.ident);
					if m.default.is_some() && mt.hidden_provided.contains_key(&(chain_idx, name.clone())) { continue; }
					let (args, ret, generics_str, uses_param, mut_self) = map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, uniffi)
						.expect("mapped traits have mappable methods");
					let (generics, where_clause) = if uses_param {
						method_generics_str(&m.sig.generics, &chain_resolver).expect("mapped traits' generic methods can be spelled out")
					} else { (generics_str, String::new()) };
					// (The method is exported under another name where target languages' objects
					// already have one of its own, see exported_method_name)
					let name = exported_trait_method_name(mt, &name, &args);
					methods.push((TraitMethod { chain_idx, ident: &m.sig.ident, name, attrs: &m.attrs, args, ret, generics, where_clause, mut_self }, m.default.is_some()));
				},
				syn::TraitItem::Type(_) => {},
				_ => unreachable!("mapped traits only contain methods and associated types"),
			}
		}
	}
	methods
}

/// Writes out the mapping of the native trait at module::(t.ident):
///  * where foreign code may implement the trait, a uniffi callback interface trait mirroring
///    it, under the trait's own name, plus an adapter struct implementing the native trait for
///    (possibly foreign) implementations of the uniffi trait, and a function exporting the
///    native default of each provided method to them,
///  * the trait's dispatch enum and its handle (see writeln_trait_dispatch), which is what
///    stands for "some implementation of the trait" everywhere else.
fn writeln_uniffi_trait<W: Write>(w: &mut W, t: &syn::ItemTrait, module: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes, claimed_fn_names: &mut HashSet<String>) {
	let trait_name = format!("{}", t.ident);
	let native_path = format!("{}::{}", module, trait_name);
	let mt = uniffi.traits.get(&native_path).expect("mapped traits are tracked");
	// Whether foreign code can provide implementations: the trait is meant to be implemented,
	// and an adapter can pass every method on to such an implementation
	let foreign = mt.has_adapter && mt.foreign_implementable;

	let methods_provided = trait_methods(mt, libast, crate_types, uniffi);
	// Whether each of `methods` is a provided method, and the name of its default function (see
	// below), if one can be written
	let mut provided: Vec<Option<Option<String>>> = Vec::new();
	let mut methods = Vec::new();
	for (method, is_provided) in methods_provided {
		provided.push(if !is_provided {
			None
		} else if !foreign {
			// (Traits foreign code cannot implement have no use for default functions)
			Some(None)
		} else {
			let fn_name = format!("{}_{}_default", snake_case(&trait_name), method.ident);
			let missing = if !delegable_trait_args(&method.args) {
				Some("its arguments cannot be converted back into what the native default takes".to_owned())
			} else if !claimed_fn_names.insert(fn_name.clone()) {
				Some("another function of the same name is already exported".to_owned())
			} else { None };
			match missing {
				Some(reason) => {
					note_unmapped(module, fn_name, format!("the default of `{}::{}` cannot be exported for foreign implementations to call: {}", mt.chain[method.chain_idx].2.ident, method.ident, reason));
					Some(None)
				},
				None => Some(Some(fn_name)),
			}
		});
		methods.push(method);
	}
	let native_target = |chain_idx: usize| {
		let chain_path = &mt.chain[chain_idx].0;
		if chain_idx == mt.chain.len() - 1 && !mt.subst_tys.is_empty() {
			format!("{}<{}>", chain_path, mt.subst_tys.join(", "))
		} else {
			chain_path.clone()
		}
	};

	if foreign {
		writeln!(w, "").unwrap();
		writeln_docs_capped(w, &t.attrs, "", 3000);
		writeln!(w, "///").unwrap();
		writeln!(w, "/// (This is the interface implementations of {} written against these bindings implement. An", trait_name).unwrap();
		writeln!(w, "/// implementation is wrapped in an [`{}`] to be handed to anything which takes one.)", handle_ident(&trait_name)).unwrap();
		writeln!(w, "///").unwrap();
		writeln_impl_lifetime_docs(w, &trait_name);
		writeln!(w, "#[uniffi::export(with_foreign)]").unwrap();
		writeln!(w, "pub trait {}: Send + Sync {{", trait_name).unwrap();
		for (method, provided) in methods.iter().zip(provided.iter()) {
			writeln_docs_capped(w, method.attrs, "\t", 1000);
			writeln_renamed_method_docs(w, &format!("{}", method.ident), &method.name);
			if let Some(Some(default_fn)) = provided {
				writeln!(w, "\t///").unwrap();
				writeln!(w, "\t/// (rust-lightning provides a default for this method: an implementation which does not").unwrap();
				writeln!(w, "\t/// need its own calls `{}` with itself and its arguments.)", default_fn).unwrap();
			}
			method.write_uniffi_sig(w, "\t");
			writeln!(w, ";").unwrap();
		}
		// Eq/Hash supertraits are satisfied by injecting eq/hash methods, mirroring the C
		// bindings' eq/hash jump table fields
		if mt.has_eq {
			writeln!(w, "\t/// Checks if two objects are equal given this object and another {}", trait_name).unwrap();
			writeln!(w, "\tfn eq(&self, other: std::sync::Arc<dyn {}>) -> bool;", trait_name).unwrap();
		}
		if mt.has_hash {
			writeln!(w, "\t/// Calculate a succinct non-cryptographic hash for the object.").unwrap();
			writeln!(w, "\t/// This is used, for example, for inclusion of this object in a hash map.").unwrap();
			writeln!(w, "\tfn hash(&self) -> u64;").unwrap();
		}
		// Writeable supertraits are satisfied by injecting a write method, which the adapter's
		// native Writeable impl calls
		if mt.has_writeable {
			writeln!(w, "\t/// Serialize the object into a byte array (its native serialized form)").unwrap();
			writeln!(w, "\tfn write(&self) -> Vec<u8>;").unwrap();
		}
		writeln!(w, "}}").unwrap();

		writeln!(w, "").unwrap();
		writeln!(w, "/// A holder for a (possibly foreign-language) implementation of {}, implementing the", trait_name).unwrap();
		writeln!(w, "/// native rust-lightning trait for it by converting each call's arguments and return value.").unwrap();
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
		// The adapter implements each chain member's native trait separately (the flattened
		// uniffi trait has no inheritance structure to mirror). It is no `Deref` (the trait's
		// handle is what fills parameters bounded through one, see writeln_trait_dispatch), so
		// these never conflict with a blanket impl upstream has for `Deref`s to implementors.
		for (chain_idx, (chain_path, _, _)) in mt.chain.iter().enumerate() {
			let is_root = chain_idx == mt.chain.len() - 1;
			writeln!(w, "impl {} for {}Adapter {{", native_target(chain_idx), trait_name).unwrap();
			for ((assoc_name, concrete), owner) in mt.assoc_substs.iter().zip(mt.assoc_owners.iter()) {
				if owner == chain_path {
					writeln!(w, "\ttype {} = {};", assoc_name, concrete).unwrap();
				}
			}
			for method in methods.iter() {
				if method.chain_idx != chain_idx { continue; }
				method.write_native_sig(w, "\t");
				write!(w, "\t\tlet mut ret = self.inner.{}(", method.name).unwrap();
				let mut first_arg = true;
				for (arg_name, conv) in method.args.iter() {
					if let TraitArgConv::SkipSecp(_) = conv { continue; }
					if !first_arg { write!(w, ", ").unwrap(); }
					first_arg = false;
					write!(w, "{}", conv.conv_expr(arg_name)).unwrap();
				}
				writeln!(w, ");").unwrap();
				match &method.ret {
					TraitRet::Unit => writeln!(w, "\t\tret").unwrap(),
					TraitRet::Plain(conv) => writeln!(w, "\t\t{}", conv.from_conv_expr("ret")).unwrap(),
					TraitRet::ResultRet(ok, err) => {
						writeln!(w, "\t\tmatch ret {{").unwrap();
						match ok {
							Some(conv) => writeln!(w, "\t\t\tOk(res) => Ok({}),", conv.from_conv_expr("res")).unwrap(),
							None => writeln!(w, "\t\t\tOk(res) => Ok(res),").unwrap(),
						}
						writeln!(w, "\t\t\t{}", err.to_native_arm()).unwrap();
						writeln!(w, "\t\t}}").unwrap();
					},
				}
				writeln!(w, "\t}}").unwrap();
			}
			writeln!(w, "}}").unwrap();
			if is_root && mt.has_writeable {
				writeln!(w, "impl lightning::util::ser::Writeable for {}Adapter {{", trait_name).unwrap();
				writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {{").unwrap();
				writeln!(w, "\t\tw.write_all(&self.inner.write())").unwrap();
				writeln!(w, "\t}}").unwrap();
				writeln!(w, "}}").unwrap();
			}
		}
	}

	if trait_has_handle(&native_path, uniffi) {
		writeln_trait_dispatch(w, t, &native_path, mt, &methods, foreign, libast, crate_types, uniffi);
	}

	// The native default of each provided method, for foreign implementations to call
	for (target_idx, provided) in provided.iter().enumerate() {
		let fn_name = if let Some(Some(fn_name)) = provided { fn_name } else { continue; };
		let target = &methods[target_idx];
		let this = if target.args.iter().any(|(arg_name, _)| arg_name == "this") { "this_impl" } else { "this" };
		writeln!(w, "").unwrap();
		writeln!(w, "/// rust-lightning's default implementation of `{}::{}`, for implementations of {} which", mt.chain[target.chain_idx].2.ident, target.ident, trait_name).unwrap();
		writeln!(w, "/// do not need their own: it runs the native default against `{}` (whatever other methods", this).unwrap();
		writeln!(w, "/// of the trait the default calls reach `{}` as usual, while its own `{}` is not called).", this, target.name).unwrap();
		writeln!(w, "///").unwrap();
		writeln_docs_capped(w, target.attrs, "", 1000);
		writeln!(w, "#[uniffi::export]").unwrap();
		write!(w, "pub fn {}({}: std::sync::Arc<dyn {}>", fn_name, this, trait_name).unwrap();
		for (arg_name, conv) in target.args.iter() {
			if let TraitArgConv::SkipSecp(_) = conv { continue; }
			write!(w, ", {}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if let Some(ty) = target.ret.uniffi_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
		writeln!(w, " {{").unwrap();
		// The native default is reached through a private implementation of the native trait(s)
		// which forwards every other method to `this` (via its adapter) and leaves just this one
		// method to its default
		writeln!(w, "\t// Implements the native trait (and its supertraits) by forwarding everything but").unwrap();
		writeln!(w, "\t// `{}` to `{}`, leaving that one method to the native default", target.name, this).unwrap();
		writeln!(w, "\t#[derive(Clone)]").unwrap();
		writeln!(w, "\tstruct DefaultOnly({}Adapter);", trait_name).unwrap();
		if mt.has_debug {
			writeln!(w, "\timpl core::fmt::Debug for DefaultOnly {{").unwrap();
			writeln!(w, "\t\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{ core::fmt::Debug::fmt(&self.0, f) }}").unwrap();
			writeln!(w, "\t}}").unwrap();
		}
		if mt.has_eq {
			writeln!(w, "\timpl core::cmp::PartialEq for DefaultOnly {{").unwrap();
			writeln!(w, "\t\tfn eq(&self, other: &Self) -> bool {{ self.0.eq(&other.0) }}").unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "\timpl core::cmp::Eq for DefaultOnly {{}}").unwrap();
		}
		if mt.has_hash {
			writeln!(w, "\timpl core::hash::Hash for DefaultOnly {{").unwrap();
			writeln!(w, "\t\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{ self.0.hash(hasher) }}").unwrap();
			writeln!(w, "\t}}").unwrap();
		}
		// (The chain is in supertraits-first order, so the members up to the one declaring the
		// method include all of its supertraits)
		for chain_idx in 0..=target.chain_idx {
			let chain_path = &mt.chain[chain_idx].0;
			let is_root = chain_idx == mt.chain.len() - 1;
			writeln!(w, "\timpl {} for DefaultOnly {{", native_target(chain_idx)).unwrap();
			for ((assoc_name, concrete), owner) in mt.assoc_substs.iter().zip(mt.assoc_owners.iter()) {
				if owner == chain_path {
					writeln!(w, "\t\ttype {} = {};", assoc_name, concrete).unwrap();
				}
			}
			for (method_idx, method) in methods.iter().enumerate() {
				if method.chain_idx != chain_idx || method_idx == target_idx { continue; }
				method.write_native_sig(w, "\t\t");
				writeln!(w, "\t\t\t<{}Adapter as {}>::{}(&{}self.0{})", trait_name, native_target(chain_idx), method.ident, if method.mut_self { "mut " } else { "" }, method.passed_args()).unwrap();
				writeln!(w, "\t\t}}").unwrap();
			}
			writeln!(w, "\t}}").unwrap();
			if is_root && mt.has_writeable {
				writeln!(w, "\timpl lightning::util::ser::Writeable for DefaultOnly {{").unwrap();
				writeln!(w, "\t\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {{").unwrap();
				writeln!(w, "\t\t\tlightning::util::ser::Writeable::write(&self.0, w)").unwrap();
				writeln!(w, "\t\t}}").unwrap();
				writeln!(w, "\t}}").unwrap();
			}
		}
		writeln!(w, "\tlet mut default_only = DefaultOnly({}Adapter {{ inner: {} }});", trait_name, this).unwrap();
		let receiver_expr = if target.mut_self { "&mut default_only" } else { "&default_only" };
		let mut body = Vec::new();
		write_native_trait_call(&mut body, &format!("<DefaultOnly as {}>", native_target(target.chain_idx)), target.ident, receiver_expr, &target.args, &target.ret);
		// (write_native_trait_call indents for a method body)
		for line in String::from_utf8(body).unwrap().lines() {
			writeln!(w, "{}", line.strip_prefix("\t").unwrap_or(line)).unwrap();
		}
		writeln!(w, "}}").unwrap();
	}
}

/// Writes one arm of a dispatch enum's implementation of a native trait method (see
/// writeln_trait_dispatch): the call of the variant's native implementation with the arguments
/// as they came. Only where the implementation binds an associated type appearing in the
/// method's signature to a type of its own (see TraitVariant::bindings) are the arguments and
/// the return value of that type converted - through their mapped form, the handle of the
/// associated type's bounding trait.
fn write_dispatch_arm<W: Write>(w: &mut W, enum_ident: &str, variant: &TraitVariant, method: &TraitMethod, native_call_path: &str) {
	let receiver = if method.mut_self {
		variant.write_ref.as_ref().expect("variants of traits with `&mut self` methods have exclusive access")
	} else { &variant.read_ref };
	let bound = |conv: &TraitArgConv| variant.bindings.iter().any(|(bound_trait, _)| conv.contains_trait_obj(bound_trait));
	let ret_bound = variant.bindings.iter().any(|(bound_trait, _)| method.ret.contains_trait_obj(bound_trait));
	if !ret_bound && !method.args.iter().any(|(_, conv)| bound(conv)) {
		writeln!(w, "\t\t\t{}::{}({}) => {}::{}({}{}),", enum_ident, variant.name, VARIANT_BINDING, native_call_path, method.ident, receiver, method.passed_args()).unwrap();
		return;
	}
	let subst = |conv: &TraitArgConv| variant.bindings.iter().fold(conv.clone(), |conv, (bound_trait, binding)| conv.subst_trait_obj(bound_trait, binding));
	let impl_ret = variant.bindings.iter().fold(method.ret.clone(), |ret, (bound_trait, binding)| ret.subst_trait_obj(bound_trait, binding));
	writeln!(w, "\t\t\t{}::{}({}) => {{", enum_ident, variant.name, VARIANT_BINDING).unwrap();
	for (arg_name, conv) in method.args.iter() {
		if bound(conv) {
			writeln!(w, "\t\t\t\tlet {}: {} = {};", arg_name, conv.uniffi_ty(), conv.conv_expr(arg_name)).unwrap();
		}
	}
	write!(w, "\t\t\t\tlet ret = {}::{}({}", native_call_path, method.ident, receiver).unwrap();
	for (arg_name, conv) in method.args.iter() {
		if bound(conv) {
			write!(w, ", {}", delegate_arg_expr(&subst(conv), arg_name)).unwrap();
		} else {
			write!(w, ", {}", arg_name).unwrap();
		}
	}
	writeln!(w, ");").unwrap();
	match (&method.ret, &impl_ret) {
		(TraitRet::Plain(conv), TraitRet::Plain(impl_conv)) if ret_bound =>
			writeln!(w, "\t\t\t\tlet ret: {} = {};\n\t\t\t\t{}", conv.uniffi_ty(), impl_conv.to_owned_expr("ret"), conv.from_conv_expr("ret")).unwrap(),
		(TraitRet::ResultRet(Some(conv), _), TraitRet::ResultRet(Some(impl_conv), _)) if ret_bound =>
			writeln!(w, "\t\t\t\tmatch ret {{ Ok(res) => Ok({{ let res: {} = {}; {} }}), Err(e) => Err(e) }}", conv.uniffi_ty(), impl_conv.to_owned_expr("res"), conv.from_conv_expr("res")).unwrap(),
		_ => writeln!(w, "\t\t\t\tret").unwrap(),
	}
	writeln!(w, "\t\t\t}},").unwrap();
}

/// Writes out what stands for "some implementation" of the mapped trait at trait_path wherever
/// one is passed, held or returned - the same for every mapped trait:
///
///  * The *dispatch enum* (see dispatch_ident), a plain Rust type which foreign code never
///    sees: one variant per mapped type implementing the trait natively (see trait_variant),
///    plus a `Foreign` variant holding the trait's adapter where foreign code can implement the
///    trait. It implements each native trait of the flattened chain by matching on itself and
///    calling the variant's implementation with the arguments as they came: calls reaching a
///    native implementation never leave native code or convert anything (they cost the match
///    and, for objects holding their native value behind a lock, taking that lock), and only
///    the `Foreign` variant goes through the adapter's conversions and the foreign language.
///  * The *handle* (see handle_ident), a uniffi object holding a value of the enum, which is
///    what crosses the FFI: native implementors return it from their `as_{trait}` method (see
///    write_object_trait_views), an implementation of the uniffi trait is wrapped by its
///    constructor, and it exports the trait's methods (those whose arguments can be built from
///    foreign values), forwarding each to whatever it holds. The handle's struct is also what
///    generic parameters bounded by the trait are substituted with (see ParamSubst::TraitHandle):
///    it implements the native traits itself (unless upstream's blanket impl for `Deref`s to an
///    implementor already provides that) and derefs to the dispatch enum, for parameters
///    bounded through `Deref`. Cloning it shares the implementation, never copies it.
fn writeln_trait_dispatch<W: Write>(w: &mut W, t: &syn::ItemTrait, trait_path: &str, mt: &MappedTrait, methods: &[TraitMethod], foreign: bool, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let trait_name = format!("{}", t.ident);
	let (trait_module, _) = split_type_path(trait_path);
	let enum_ident = dispatch_ident(&trait_name);
	let handle = handle_ident(&trait_name);
	let variants = trait_variants(trait_path, libast, crate_types, uniffi);
	// (A hidden method taking `&mut self` is only forwarded if everything held can be mutated)
	let hidden: Vec<HiddenMethod> = hidden_methods(mt, libast).into_iter()
		.filter(|method| !method.mut_self || variants.iter().all(|variant| variant.write_ref.is_some())).collect();
	let native_target = |chain_idx: usize| {
		let chain_path = &mt.chain[chain_idx].0;
		if chain_idx == mt.chain.len() - 1 && !mt.subst_tys.is_empty() {
			format!("{}<{}>", chain_path, mt.subst_tys.join(", "))
		} else {
			chain_path.clone()
		}
	};
	// Native trait methods are called fully-qualified, via the chain member which declares
	// them; generic native traits must be called with their substituted parameters, which
	// cannot be inferred for methods whose signatures don't mention them.
	let native_call_path = |chain_idx: usize| {
		let chain_path = &mt.chain[chain_idx].0;
		if chain_idx == mt.chain.len() - 1 && !mt.subst_tys.is_empty() {
			format!("{}::<{}>", chain_path, mt.subst_tys.join(", "))
		} else {
			chain_path.clone()
		}
	};
	let empty = variants.is_empty() && !foreign;

	writeln!(w, "").unwrap();
	writeln!(w, "/// The implementation of {} an [`{}`] holds: {}{}.", trait_name, handle,
		if variants.is_empty() { String::new() } else {
			format!("one of rust-lightning's own (held as the\n/// mapped object, whose native implementation is called directly, a `match` away){}", if foreign { ", or " } else { "" })
		},
		if foreign { format!("a (possibly foreign-language) implementation\n/// of the [`{}`] trait, called through its adapter", trait_name) } else { String::new() }).unwrap();
	writeln!(w, "/// This is what native code generic over a {} is instantiated with (through the [`{}`]", trait_name, handle).unwrap();
	writeln!(w, "/// struct); it is not exposed to foreign languages.").unwrap();
	writeln!(w, "#[derive(Clone)]").unwrap();
	writeln!(w, "pub enum {} {{", enum_ident).unwrap();
	for variant in variants.iter() {
		if variant.is_enum {
			writeln!(w, "\t/// A native [`{}`]", variant.path).unwrap();
		} else {
			writeln!(w, "\t/// A [`crate::{}`]", variant.path).unwrap();
		}
		writeln!(w, "\t{}({}),", variant.name, variant.payload_ty).unwrap();
	}
	if foreign {
		writeln!(w, "\t/// A (possibly foreign-language) implementation of [`{}`]", trait_name).unwrap();
		writeln!(w, "\tForeign({}Adapter),", trait_name).unwrap();
	}
	writeln!(w, "}}").unwrap();

	// The std traits the native trait requires of its implementations (see the adapter's)
	for self_ty in [&enum_ident, &handle] {
		if mt.has_debug {
			writeln!(w, "impl core::fmt::Debug for {} {{", self_ty).unwrap();
			writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
			writeln!(w, "\t\tf.write_str(\"{}\")", self_ty).unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	if mt.has_eq {
		// (Only foreign implementations exist of traits with injected eq/hash, see trait_variant)
		writeln!(w, "impl core::cmp::PartialEq for {} {{", enum_ident).unwrap();
		writeln!(w, "\tfn eq(&self, other: &Self) -> bool {{").unwrap();
		if foreign {
			writeln!(w, "\t\tmatch (self, other) {{ ({}::Foreign(a), {}::Foreign(b)) => a == b }}", enum_ident, enum_ident).unwrap();
		} else {
			writeln!(w, "\t\tmatch *self {{}}").unwrap();
		}
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
		writeln!(w, "impl core::cmp::Eq for {} {{}}", enum_ident).unwrap();
		writeln!(w, "impl core::cmp::PartialEq for {} {{", handle).unwrap();
		writeln!(w, "\tfn eq(&self, other: &Self) -> bool {{ self.inner == other.inner }}").unwrap();
		writeln!(w, "}}").unwrap();
		writeln!(w, "impl core::cmp::Eq for {} {{}}", handle).unwrap();
	}
	if mt.has_hash {
		writeln!(w, "impl core::hash::Hash for {} {{", enum_ident).unwrap();
		writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{").unwrap();
		if foreign {
			writeln!(w, "\t\tmatch self {{ {}::Foreign(a) => a.hash(hasher) }}", enum_ident).unwrap();
		} else {
			writeln!(w, "\t\tmatch *self {{}}").unwrap();
		}
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
		writeln!(w, "impl core::hash::Hash for {} {{", handle).unwrap();
		writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{ self.inner.hash(hasher) }}").unwrap();
		writeln!(w, "}}").unwrap();
	}

	// The enum's implementation of each chain member's native trait
	for (chain_idx, (chain_path, _, _)) in mt.chain.iter().enumerate() {
		let is_root = chain_idx == mt.chain.len() - 1;
		writeln!(w, "impl {} for {} {{", native_target(chain_idx), enum_ident).unwrap();
		for ((assoc_name, concrete), owner) in mt.assoc_substs.iter().zip(mt.assoc_owners.iter()) {
			if owner == chain_path {
				writeln!(w, "\ttype {} = {};", assoc_name, concrete).unwrap();
			}
		}
		for method in methods.iter() {
			if method.chain_idx != chain_idx { continue; }
			// (Arguments an implementation binds to an uninhabited type, eg
			// IgnoringMessageHandler's custom messages, can never be converted to it)
			if variants.iter().any(|variant| variant.bindings.iter().any(|(_, binding)| binding.contains_never())) {
				writeln!(w, "\t#[allow(unreachable_code)]").unwrap();
			}
			writeln!(w, "\t#[inline]").unwrap();
			method.write_native_sig(w, "\t");
			if empty {
				writeln!(w, "\t\tmatch *self {{}}").unwrap();
			} else {
				writeln!(w, "\t\tmatch self {{").unwrap();
				for variant in variants.iter() {
					write_dispatch_arm(w, &enum_ident, variant, method, &native_call_path(chain_idx));
				}
				if foreign {
					writeln!(w, "\t\t\t{}::Foreign({}) => {}::{}({}{}),", enum_ident, VARIANT_BINDING, native_call_path(chain_idx), method.ident, VARIANT_BINDING, method.passed_args()).unwrap();
				}
				writeln!(w, "\t\t}}").unwrap();
			}
			writeln!(w, "\t}}").unwrap();
		}
		// Provided methods which are not part of the mapping are forwarded as well, where they
		// can be (see hidden_methods), so that native overrides of them are reached. The adapter
		// does not implement them: the native default runs against a foreign implementation.
		for method in hidden.iter() {
			if method.chain_idx != chain_idx { continue; }
			writeln!(w, "\t#[inline]").unwrap();
			writeln!(w, "\t{} {{", method.sig).unwrap();
			if empty {
				writeln!(w, "\t\tmatch *self {{}}").unwrap();
			} else {
				writeln!(w, "\t\tmatch self {{").unwrap();
				for variant in variants.iter() {
					let receiver = if method.mut_self { variant.write_ref.as_ref().expect("checked above") } else { &variant.read_ref };
					writeln!(w, "\t\t\t{}::{}({}) => {}::{}({}{}),", enum_ident, variant.name, VARIANT_BINDING, native_call_path(chain_idx), method.ident, receiver, method.passed_args).unwrap();
				}
				if foreign {
					writeln!(w, "\t\t\t{}::Foreign({}) => {}::{}({}{}),", enum_ident, VARIANT_BINDING, native_call_path(chain_idx), method.ident, VARIANT_BINDING, method.passed_args).unwrap();
				}
				writeln!(w, "\t\t}}").unwrap();
			}
			writeln!(w, "\t}}").unwrap();
		}
		writeln!(w, "}}").unwrap();
		if is_root && mt.has_writeable {
			writeln!(w, "impl lightning::util::ser::Writeable for {} {{", enum_ident).unwrap();
			writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {{").unwrap();
			if empty {
				writeln!(w, "\t\tmatch *self {{}}").unwrap();
			} else {
				writeln!(w, "\t\tmatch self {{").unwrap();
				for variant in variants.iter() {
					writeln!(w, "\t\t\t{}::{}({}) => lightning::util::ser::Writeable::write({}, w),", enum_ident, variant.name, VARIANT_BINDING, variant.read_ref).unwrap();
				}
				if foreign {
					writeln!(w, "\t\t\t{}::Foreign({}) => lightning::util::ser::Writeable::write({}, w),", enum_ident, VARIANT_BINDING, VARIANT_BINDING).unwrap();
				}
				writeln!(w, "\t\t}}").unwrap();
			}
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}

	// The handle
	writeln!(w, "").unwrap();
	writeln!(w, "/// Some implementation of {}: what is passed (and returned) wherever one is needed.", trait_name).unwrap();
	if !variants.is_empty() {
		let objs: Vec<String> = variants.iter().map(|variant| format!("[`{}`]", variant.name)).collect();
		writeln!(w, "///").unwrap();
		writeln!(w, "/// rust-lightning's own implementations ({}) return this from", objs.join(", ")).unwrap();
		writeln!(w, "/// their `{}` method{}: the handle then shares the object it came from, and whatever", view_fn_name(&trait_name),
			if variants.iter().any(|variant| variant.is_enum) { " (or `{enum}_as_..` function)" } else { "" }).unwrap();
		writeln!(w, "/// native code calls on it reaches that object's native implementation directly.").unwrap();
	}
	if foreign {
		writeln!(w, "///").unwrap();
		writeln!(w, "/// An implementation of the [`{}`] trait (eg one written in a foreign language) is wrapped by the", trait_name).unwrap();
		writeln!(w, "/// constructor, and is then called through that trait with every argument converted.").unwrap();
	}
	writeln!(w, "///").unwrap();
	writeln!(w, "/// The methods are those of the trait, each forwarded to the implementation held.").unwrap();
	writeln!(w, "///").unwrap();
	writeln_handle_lifetime_docs(w, &handle, foreign, false);
	writeln!(w, "#[derive(uniffi::Object, Clone)]").unwrap();
	let mut exported_std = Vec::new();
	if mt.has_eq { exported_std.push("Eq"); }
	if mt.has_hash { exported_std.push("Hash"); }
	if !exported_std.is_empty() {
		writeln!(w, "#[uniffi::export({})]", exported_std.join(", ")).unwrap();
	}
	writeln!(w, "pub struct {} {{", handle).unwrap();
	writeln!(w, "\t/// The implementation held").unwrap();
	writeln!(w, "\tpub(crate) inner: {},", enum_ident).unwrap();
	writeln!(w, "}}").unwrap();
	writeln!(w, "impl core::ops::Deref for {} {{", handle).unwrap();
	writeln!(w, "\ttype Target = {};", enum_ident).unwrap();
	writeln!(w, "\tfn deref(&self) -> &{} {{ &self.inner }}", enum_ident).unwrap();
	writeln!(w, "}}").unwrap();
	for (chain_idx, (chain_path, _, _)) in mt.chain.iter().enumerate() {
		let is_root = chain_idx == mt.chain.len() - 1;
		// (For traits which upstream blanket-implements for any `Deref` to an implementor, the
		// handle gets its impl through that blanket impl, and defining one would conflict)
		if !crate_types.is_deref_impld(chain_path) {
			writeln!(w, "impl {} for {} {{", native_target(chain_idx), handle).unwrap();
			for ((assoc_name, concrete), owner) in mt.assoc_substs.iter().zip(mt.assoc_owners.iter()) {
				if owner == chain_path {
					writeln!(w, "\ttype {} = {};", assoc_name, concrete).unwrap();
				}
			}
			for method in methods.iter() {
				if method.chain_idx != chain_idx { continue; }
				writeln!(w, "\t#[inline]").unwrap();
				method.write_native_sig(w, "\t");
				writeln!(w, "\t\t{}::{}(&{}self.inner{})", native_call_path(chain_idx), method.ident, if method.mut_self { "mut " } else { "" }, method.passed_args()).unwrap();
				writeln!(w, "\t}}").unwrap();
			}
			for method in hidden.iter() {
				if method.chain_idx != chain_idx { continue; }
				writeln!(w, "\t#[inline]").unwrap();
				writeln!(w, "\t{} {{", method.sig).unwrap();
				writeln!(w, "\t\t{}::{}(&{}self.inner{})", native_call_path(chain_idx), method.ident, if method.mut_self { "mut " } else { "" }, method.passed_args).unwrap();
				writeln!(w, "\t}}").unwrap();
			}
			writeln!(w, "}}").unwrap();
		}
		if is_root && mt.has_writeable {
			writeln!(w, "impl lightning::util::ser::Writeable for {} {{", handle).unwrap();
			writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {{").unwrap();
			writeln!(w, "\t\tlightning::util::ser::Writeable::write(&self.inner, w)").unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}

	// What the handle exports: its constructor from an implementation of the uniffi trait, and
	// the trait's methods
	let mut exported = Vec::new();
	let mut names: HashSet<String> = HashSet::new();
	if foreign {
		names.insert("new".to_owned());
		writeln!(&mut exported, "\t/// Wraps an implementation of the [`{}`] trait (eg one written in a foreign language), which is", trait_name).unwrap();
		writeln!(&mut exported, "\t/// then called through that trait, with every argument and return value converted.").unwrap();
		writeln!(&mut exported, "\t///").unwrap();
		writeln_handle_ctor_lifetime_docs(&mut exported, &handle, "implementation", false);
		writeln!(&mut exported, "\t#[uniffi::constructor]").unwrap();
		writeln!(&mut exported, "\tpub fn new(implementation: std::sync::Arc<dyn {}>) -> Self {{", trait_name).unwrap();
		writeln!(&mut exported, "\t\tSelf {{ inner: {}::Foreign({}Adapter {{ inner: implementation }}) }}", enum_ident, trait_name).unwrap();
		writeln!(&mut exported, "\t}}").unwrap();
	}
	for method in methods.iter() {
		let item = format!("{}::{}", handle, method.name);
		if !delegable_trait_args(&method.args) {
			note_unmapped(trait_module, item, format!("`{}::{}` takes an argument which cannot be built from a foreign value, so it cannot be called on the handle from foreign code (native code calls it on whatever the handle holds, and foreign implementations of `{}` are called with it)",
				mt.chain[method.chain_idx].2.ident, method.name, trait_name));
			continue;
		}
		if !names.insert(method.name.clone()) {
			note_unmapped(trait_module, item, format!("the handle already has a `{}`, which is its constructor", method.name));
			continue;
		}
		writeln_docs_capped(&mut exported, method.attrs, "\t", 1000);
		writeln_renamed_method_docs(&mut exported, &format!("{}", method.ident), &method.name);
		method.write_uniffi_sig(&mut exported, "\tpub ");
		writeln!(&mut exported, " {{").unwrap();
		// (The enum's implementation of a `&mut self` method takes whatever exclusive access the
		// implementation held needs itself, so a copy of the enum - which shares that
		// implementation - does for the receiver)
		let receiver_expr = if method.mut_self {
			writeln!(&mut exported, "\t\tlet mut this = Clone::clone(&self.inner);").unwrap();
			"&mut this"
		} else { "&self.inner" };
		write_native_trait_call(&mut exported, &native_call_path(method.chain_idx), method.ident, receiver_expr, &method.args, &method.ret);
		writeln!(&mut exported, "\t}}").unwrap();
	}
	if mt.has_writeable && names.insert("write".to_owned()) {
		writeln!(&mut exported, "\t/// Serialize the object into a byte array (its native serialized form)").unwrap();
		writeln!(&mut exported, "\tpub fn write(&self) -> Vec<u8> {{").unwrap();
		writeln!(&mut exported, "\t\tlightning::util::ser::Writeable::encode(&self.inner)").unwrap();
		writeln!(&mut exported, "\t}}").unwrap();
	}
	if !exported.is_empty() {
		writeln!(w, "#[uniffi::export]").unwrap();
		writeln!(w, "impl {} {{", handle).unwrap();
		w.write_all(&exported).unwrap();
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out the uniffi Record which a lifetime-bound type is passed to trait implementations
/// as (see TraitArgConv::Snapshot): one field per accessor (see snapshot_getters), holding what
/// it returned when the Record was made.
fn writeln_uniffi_snapshot<W: Write>(w: &mut W, ident: &syn::Ident, attrs: &[syn::Attribute], module: &str, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, ident);
	let getters = snapshot_getters(&native_path, crate_types, uniffi);
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, attrs, "", 3000);
	writeln!(w, "///").unwrap();
	writeln!(w, "/// The native {} borrows from values which only live for the duration of the call it is", ident).unwrap();
	writeln!(w, "/// passed in, so implementations receive this copy of what its accessors return instead (taken").unwrap();
	writeln!(w, "/// when the call is made). It is never passed the other way.").unwrap();
	writeln!(w, "#[derive(uniffi::Record)]").unwrap();
	writeln!(w, "pub struct {} {{", ident).unwrap();
	for (m, ret) in getters.iter() {
		writeln_docs_capped(w, &m.attrs, "\t", 1000);
		writeln!(w, "\tpub {}: {},", keyword_safe(format!("{}", m.sig.ident)), ret.uniffi_ok_ty().expect("snapshot accessors return a value")).unwrap();
	}
	writeln!(w, "}}").unwrap();
	writeln!(w, "impl {} {{", ident).unwrap();
	writeln!(w, "\t/// Copies what the native value's accessors return").unwrap();
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_path).unwrap();
	writeln!(w, "\t\tSelf {{").unwrap();
	for (m, ret) in getters.iter() {
		writeln!(w, "\t\t\t{}: {{ let mut ret = native.{}(); {} }},", keyword_safe(format!("{}", m.sig.ident)), m.sig.ident, ret.ok_conv_expr("ret")).unwrap();
	}
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
}

/// Writes out the dispatch enum filling the parameter of the (active) lock wrapper at
/// wrapper_path (see LockWrapper): one variant per mapped native implementor of the bounding
/// trait's interface, holding the native value itself, plus one holding the trait's adapter
/// for (possibly foreign) implementations of the mapped uniffi trait. The enum implements each
/// trait of the bounding trait's flattened chain by matching on itself and calling the
/// variant's native implementation with the arguments as they came, so calls reaching a native
/// implementor never leave native code or convert anything.
fn writeln_dispatch_enum<W: Write>(w: &mut W, wrapper_path: &str, libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let lw = uniffi.lock_wrappers.get(wrapper_path).expect("lock wrappers are tracked");
	let mt = uniffi.traits.get(&lw.bound).expect("active lock wrappers have a mapped bounding trait");
	let enum_ident = path_ident(&lw.enum_path);
	let wrapper_ident = path_ident(wrapper_path);
	let bound_ident = path_ident(&lw.bound);
	let variants = uniffi.dispatch_variants(wrapper_path);
	let foreign = uniffi.dispatch_has_foreign(lw);
	// A native value which is not Clone can be moved out of its object (see HeldIn::owned),
	// which leaves the enum in a state of its own
	let consumable = variants.iter().any(|(_, obj_path, _)| !crate_types.is_clonable(&format!("crate::{}", obj_path)));
	let consumed_msg = |variant: &str| format!("{} was consumed by an earlier call and can no longer be used", variant);
	let consumed_arm = format!("{}::Consumed => panic!(\"The {} was consumed by an earlier call and can no longer be used\"),", enum_ident, bound_ident);

	writeln!(w, "").unwrap();
	writeln!(w, "/// The implementation of [`{}`] a [`{}`] holds: one of rust-lightning's own,", bound_ident, wrapper_ident).unwrap();
	writeln!(w, "/// held by value and called directly (a `match` away){}.", if foreign { ", or a (possibly foreign-language)\n/// implementation of the mapped trait, called through its adapter" } else { "" }).unwrap();
	writeln!(w, "/// This is what native code generic over a [`{}`] is instantiated with; it is not exposed to", bound_ident).unwrap();
	writeln!(w, "/// foreign languages, which hold the [`{}`] and the objects of the implementations in it.", wrapper_ident).unwrap();
	writeln!(w, "pub enum {} {{", enum_ident).unwrap();
	for (variant, obj_path, native_ty) in variants.iter() {
		writeln!(w, "\t/// The native value of a [`crate::{}`]", obj_path).unwrap();
		writeln!(w, "\t{}({}),", variant, native_ty).unwrap();
	}
	if foreign {
		writeln!(w, "\t/// A (possibly foreign-language) implementation of [`crate::{}`]", lw.bound).unwrap();
		writeln!(w, "\tForeign(crate::{}),", adapter_path(&lw.bound)).unwrap();
	}
	if consumable {
		writeln!(w, "\t/// The native value was moved out, into a native function taking it by value").unwrap();
		writeln!(w, "\tConsumed,").unwrap();
	}
	writeln!(w, "}}").unwrap();

	writeln!(w, "#[allow(unreachable_patterns)]").unwrap();
	writeln!(w, "impl {} {{", enum_ident).unwrap();
	for (variant, obj_path, native_ty) in variants.iter() {
		let snake = snake_case(variant);
		writeln!(w, "\t/// The native value of the [`crate::{}`] which holds this (which thus is of that variant,", obj_path).unwrap();
		writeln!(w, "\t/// unless the value was moved out)").unwrap();
		writeln!(w, "\tpub(crate) fn as_{}(&self) -> &{} {{", snake, native_ty).unwrap();
		writeln!(w, "\t\tmatch self {{ {}::{}(native) => native, _ => panic!(\"{}\") }}", enum_ident, variant, consumed_msg(variant)).unwrap();
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "\t/// The native value of the [`crate::{}`] which holds this, mutably", obj_path).unwrap();
		writeln!(w, "\tpub(crate) fn as_{}_mut(&mut self) -> &mut {} {{", snake, native_ty).unwrap();
		writeln!(w, "\t\tmatch self {{ {}::{}(native) => native, _ => panic!(\"{}\") }}", enum_ident, variant, consumed_msg(variant)).unwrap();
		writeln!(w, "\t}}").unwrap();
		if !crate_types.is_clonable(&format!("crate::{}", obj_path)) {
			writeln!(w, "\t/// Moves the native value of the [`crate::{}`] which holds this out", obj_path).unwrap();
			writeln!(w, "\tpub(crate) fn take_{}(&mut self) -> {} {{", snake, native_ty).unwrap();
			writeln!(w, "\t\tif let {}::{}(_) = self {{}} else {{ panic!(\"{}\"); }}", enum_ident, variant, consumed_msg(variant)).unwrap();
			writeln!(w, "\t\tmatch core::mem::replace(self, {}::Consumed) {{ {}::{}(native) => native, _ => unreachable!() }}", enum_ident, enum_ident, variant).unwrap();
			writeln!(w, "\t}}").unwrap();
		}
	}
	writeln!(w, "}}").unwrap();

	let mut variant_names: Vec<&str> = variants.iter().map(|(variant, _, _)| &variant[..]).collect();
	if foreign { variant_names.push("Foreign"); }
	for (chain_path, chain_module, chain_t) in mt.chain.iter() {
		let chain_items = &libast.modules.get(chain_module).unwrap().items;
		let chain_crate = chain_module.splitn(2, "::").next().unwrap();
		let chain_resolver = ImportResolver::new(chain_crate, libast, chain_module, chain_items);
		writeln!(w, "impl {} for {} {{", chain_path, enum_ident).unwrap();
		for item in chain_t.items.iter() {
			let m = if let syn::TraitItem::Method(m) = item { m } else { unreachable!("dispatched traits only have methods") };
			let (args, ret, generics_str, _, mut_self) = map_trait_method(&m.sig, &mt.assoc_substs, &chain_resolver, crate_types, uniffi)
				.expect("dispatched traits have mappable methods");
			writeln!(w, "\t#[inline]").unwrap();
			write!(w, "\tfn {}{}(&{}self", m.sig.ident, generics_str, if mut_self { "mut " } else { "" }).unwrap();
			for (arg_name, conv) in args.iter() {
				write!(w, ", {}: {}", arg_name, conv.native_ty()).unwrap();
			}
			write!(w, ")").unwrap();
			if let Some(ty) = ret.native_ty() {
				write!(w, " -> {}", ty).unwrap();
			}
			writeln!(w, " {{").unwrap();
			writeln!(w, "\t\tmatch self {{").unwrap();
			for variant in variant_names.iter() {
				write!(w, "\t\t\t{}::{}(inner) => {}::{}(inner", enum_ident, variant, chain_path, m.sig.ident).unwrap();
				for (arg_name, _) in args.iter() {
					write!(w, ", {}", arg_name).unwrap();
				}
				writeln!(w, "),").unwrap();
			}
			if consumable { writeln!(w, "\t\t\t{}", consumed_arm).unwrap(); }
			writeln!(w, "\t\t}}").unwrap();
			writeln!(w, "\t}}").unwrap();
		}
		writeln!(w, "}}").unwrap();
	}
	if mt.has_writeable {
		writeln!(w, "impl lightning::util::ser::Writeable for {} {{", enum_ident).unwrap();
		writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {{").unwrap();
		writeln!(w, "\t\tmatch self {{").unwrap();
		for variant in variant_names.iter() {
			writeln!(w, "\t\t\t{}::{}(inner) => lightning::util::ser::Writeable::write(inner, w),", enum_ident, variant).unwrap();
		}
		if consumable { writeln!(w, "\t\t\t{}", consumed_arm).unwrap(); }
		writeln!(w, "\t\t}}").unwrap();
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out a plain uniffi enum mirroring the native enum at module::(e.ident), with conversion
/// functions to and from the native type.
fn writeln_uniffi_unit_enum<W: Write>(w: &mut W, e: &syn::ItemEnum, module: &str, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], claimed_fn_names: &mut HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, e.ident);
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &e.attrs, "", 3000);
	// Enums which native functions or trait methods fail with are uniffi Errors (raisable and
	// catchable in foreign languages), which remain usable as plain values
	let is_error = uniffi.error_types.contains(&native_path);
	let uniffi_derive = if is_error { "uniffi::Error" } else { "uniffi::Enum" };
	// (Only errors nest their variants, see exported_variant_names)
	let native_names: Vec<(String, Vec<String>)> = e.variants.iter().map(|var| (format!("{}", var.ident), Vec::new())).collect();
	let var_names = exported_variant_names(&format!("{}", e.ident), &native_names, is_error);
	writeln!(w, "#[derive(Clone, Copy, Debug, PartialEq, Eq, {})]", uniffi_derive).unwrap();
	writeln!(w, "pub enum {} {{", e.ident).unwrap();
	for (var, var_name) in e.variants.iter().zip(var_names.iter()) {
		writeln_docs_capped(w, &var.attrs, "\t", 600);
		writeln_renamed_variant_docs(w, &format!("{}", var.ident), var_name);
		writeln!(w, "\t{},", var_name).unwrap();
	}
	writeln!(w, "}}").unwrap();
	writeln!(w, "impl {} {{", e.ident).unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_path).unwrap();
	writeln!(w, "\t\tmatch native {{").unwrap();
	for (var, var_name) in e.variants.iter().zip(var_names.iter()) {
		writeln!(w, "\t\t\t{}::{} => {}::{},", native_path, var.ident, e.ident, var_name).unwrap();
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
	for (var, var_name) in e.variants.iter().zip(var_names.iter()) {
		writeln!(w, "\t\t\t{}::{} => {}::{},", e.ident, var_name, native_path, var.ident).unwrap();
	}
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
	if is_error {
		let fmt_names: Vec<(String, String)> = native_names.into_iter().map(|(native_name, _)| native_name).zip(var_names.into_iter()).collect();
		write_error_fmt_impls(w, &format!("{}", e.ident), &native_path, Some(&fmt_names), &["Display"], uniffi);
	}
	write_enum_free_fns(w, e, &native_path, impl_methods, claimed_fn_names, resolver, crate_types, uniffi);
}

/// Writes Display (and, as requested, Debug) impls for a mirrored enum or struct used as an
/// error type (uniffi requires both of raised types), delegating to the native type's impl
/// where it has one (and the mirror converts back to it infallibly), else writing the variant
/// (or type) name. Also marks the type as a std Error.
fn write_error_fmt_impls<W: Write>(w: &mut W, ident: &str, native_path: &str, variants: Option<&[(String, String)]>, traits: &[&str], uniffi: &UniffiTypes) {
	let native_impls = uniffi.std_impls.get(native_path);
	for trait_name in traits.iter() {
		writeln!(w, "impl core::fmt::{} for {} {{", trait_name, ident).unwrap();
		writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
		if native_impls.map(|t| t.contains(*trait_name)).unwrap_or(false) {
			writeln!(w, "\t\tcore::fmt::{}::fmt(&Clone::clone(self).into_native(), f)", trait_name).unwrap();
		} else if let Some(variants) = variants {
			writeln!(w, "\t\tf.write_str(match self {{").unwrap();
			for (native_name, var_name) in variants.iter() {
				// (A braced `..` pattern matches variants of any kind, including those the
				// mirror turns into unit variants, see writeln_uniffi_mirror_enum)
				writeln!(w, "\t\t\t{}::{} {{ .. }} => \"{}\",", ident, var_name, native_name).unwrap();
			}
			writeln!(w, "\t\t}})").unwrap();
		} else {
			writeln!(w, "\t\tf.write_str(\"{}\")", ident).unwrap();
		}
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
	}
	writeln!(w, "impl std::error::Error for {} {{}}", ident).unwrap();
}

/// Writes out a uniffi enum with fields mirroring the native enum at module::(e.ident), with
/// conversion functions to and from the native type.
fn writeln_uniffi_mirror_enum<W: Write>(w: &mut W, e: &syn::ItemEnum, module: &str, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], claimed_fn_names: &mut HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, e.ident);
	// Generic enums are mirrored at their concrete instantiation (parameter-typed fields map
	// per the substitutions, which are put in scope here); the native path is still used for
	// variant patterns and constructors, which infer the instantiation.
	let generic = uniffi.generic_enums.get(&native_path);
	let native_ty = generic.map(|(instantiation, _)| instantiation.clone()).unwrap_or_else(|| native_path.clone());
	if let Some((_, substs)) = generic {
		*uniffi.current_param_substs.borrow_mut() = substs.iter().cloned().collect();
	}
	// (Impl blocks on generic enums may target other instantiations, so their methods are not
	// mapped)
	let impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)] = if generic.is_some() { &[] } else { impl_methods };

	let field_conv = |field: &syn::Field| {
		map_field_ty(&field.ty, resolver, crate_types, uniffi, true)
			.expect("mirror enum fields were checked to be mappable")
	};
	// Fields typed as a unit-instantiated parameter (see ParamSubst::Unit) carry nothing and
	// are dropped from the mirror; a variant left without fields becomes a unit variant.
	let is_unit_field = |field: &syn::Field| matches!(field_conv(field), FieldConv::ParamObj(subst) if subst.is_unit());
	// (The closures' borrowed returns need their signatures pinned)
	fn named_filter<F: for<'f> Fn(&'f syn::FieldsNamed) -> Vec<&'f syn::Field>>(f: F) -> F { f }
	fn unnamed_filter<F: for<'f> Fn(&'f syn::FieldsUnnamed) -> Vec<(usize, &'f syn::Field)>>(f: F) -> F { f }
	let kept_named = named_filter(|fields| fields.named.iter().filter(|f| !is_unit_field(f)).collect());
	let kept_unnamed = unnamed_filter(|fields| fields.unnamed.iter().enumerate().filter(|(_, f)| !is_unit_field(f)).collect());

	// Enums which native functions or trait methods fail with are uniffi Errors (raisable and
	// catchable in foreign languages), which remain usable as plain values.
	// (Reference-holding enums cannot be converted back to native values, so are never raised)
	let is_error = uniffi.error_types.contains(&native_path) && !uniffi.borrowing_enums.contains(&native_path);
	// Variants which would hide a type the enum's fields use are exported under another name
	// (see exported_variant_names)
	let native_names: Vec<(String, Vec<String>)> = e.variants.iter().map(|var| (format!("{}", var.ident), match &var.fields {
		syn::Fields::Named(fields) => kept_named(fields).into_iter().map(|field| field_conv(field).uniffi_ty()).collect(),
		syn::Fields::Unnamed(fields) => kept_unnamed(fields).into_iter().map(|(_, field)| field_conv(field).uniffi_ty()).collect(),
		syn::Fields::Unit => Vec::new(),
	})).collect();
	let has_fields = native_names.iter().any(|(_, field_tys)| !field_tys.is_empty());
	let var_names: HashMap<String, String> = native_names.iter().map(|(native_name, _)| native_name.clone())
		.zip(exported_variant_names(&format!("{}", e.ident), &native_names, is_error || has_fields).into_iter()).collect();
	let exported = |var: &syn::Variant| &var_names[&format!("{}", var.ident)];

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
	let uniffi_derive = if is_error { "uniffi::Error" } else { "uniffi::Enum" };
	writeln!(w, "#[derive(Clone, {})]", uniffi_derive).unwrap();
	writeln!(w, "pub enum {} {{", e.ident).unwrap();
	for var in e.variants.iter() {
		writeln_docs_capped(w, &var.attrs, "\t", variant_cap);
		writeln_renamed_variant_docs(w, &format!("{}", var.ident), exported(var));
		match &var.fields {
			syn::Fields::Unit => writeln!(w, "\t{},", exported(var)).unwrap(),
			syn::Fields::Named(fields) if kept_named(fields).is_empty() => writeln!(w, "\t{},", exported(var)).unwrap(),
			syn::Fields::Unnamed(fields) if kept_unnamed(fields).is_empty() => writeln!(w, "\t{},", exported(var)).unwrap(),
			syn::Fields::Named(fields) => {
				writeln!(w, "\t{} {{", exported(var)).unwrap();
				for field in kept_named(fields) {
					if field_cap > 0 {
						writeln_docs_capped(w, &field.attrs, "\t\t", field_cap);
					}
					writeln!(w, "\t\t{}: {},", field.ident.as_ref().unwrap(), field_conv(field).uniffi_ty()).unwrap();
				}
				writeln!(w, "\t}},").unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				write!(w, "\t{}(", exported(var)).unwrap();
				for (idx, (_, field)) in kept_unnamed(fields).iter().enumerate() {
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
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_ty).unwrap();
	writeln!(w, "\t\tmatch native {{").unwrap();
	for var in e.variants.iter() {
		match &var.fields {
			syn::Fields::Unit => {
				writeln!(w, "\t\t\t{}::{} => {}::{},", native_path, var.ident, e.ident, exported(var)).unwrap();
			},
			syn::Fields::Named(fields) => {
				// The native enum (or variant) may be marked non_exhaustive, so include a `..`
				// in the (otherwise-complete) pattern.
				let kept = kept_named(fields);
				write!(w, "\t\t\t{}::{} {{ ", native_path, var.ident).unwrap();
				for field in kept.iter() {
					write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
				}
				if kept.is_empty() {
					writeln!(w, ".. }} => {}::{},", e.ident, exported(var)).unwrap();
					continue;
				}
				writeln!(w, ".. }} => {}::{} {{", e.ident, exported(var)).unwrap();
				for field in kept.iter() {
					let ident = field.ident.as_ref().unwrap();
					writeln!(w, "\t\t\t\t{}: {},", ident, field_conv(field).conv_expr(&format!("{}", ident))).unwrap();
				}
				writeln!(w, "\t\t\t}},").unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				let kept = kept_unnamed(fields);
				write!(w, "\t\t\t{}::{}(", native_path, var.ident).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if is_unit_field(field) {
						write!(w, "_, ").unwrap();
					} else {
						write!(w, "orig_{}, ", ('a' as u8 + idx as u8) as char).unwrap();
					}
				}
				if kept.is_empty() {
					writeln!(w, "..) => {}::{},", e.ident, exported(var)).unwrap();
					continue;
				}
				write!(w, "..) => {}::{}(", e.ident, exported(var)).unwrap();
				for (pos, (idx, field)) in kept.iter().enumerate() {
					if pos != 0 { write!(w, ", ").unwrap(); }
					write!(w, "{}", field_conv(field).conv_expr(&format!("orig_{}", ('a' as u8 + *idx as u8) as char))).unwrap();
				}
				writeln!(w, "),").unwrap();
			},
		}
	}
	writeln!(w, "\t\t\t#[allow(unreachable_patterns)]").unwrap();
	writeln!(w, "\t\t\t_ => unreachable!(\"all variants of {} are mapped\"),", e.ident).unwrap();
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();

	// Enums whose native form holds references (eg UnsignedGossipMessage<'a>) cannot be built
	// directly from the mirror: into_native_owned builds an owned holder of the referents
	// instead, from which as_native borrows the native enum.
	let borrowing = uniffi.borrowing_enums.contains(&native_path);
	let (into_native_name, into_native_ty) = if borrowing {
		("into_native_owned", format!("{}Owned", e.ident))
	} else {
		("into_native", native_ty.clone())
	};
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn {}(self) -> {} {{", into_native_name, into_native_ty).unwrap();
	writeln!(w, "\t\tmatch self {{").unwrap();
	let (ok_pfx, ok_sfx) = ("", "");
	let target_path = if borrowing { format!("{}Owned", e.ident) } else { native_path.clone() };
	for var in e.variants.iter() {
		match &var.fields {
			syn::Fields::Unit => {
				writeln!(w, "\t\t\t{}::{} => {}{}::{}{},", e.ident, exported(var), ok_pfx, target_path, var.ident, ok_sfx).unwrap();
			},
			syn::Fields::Named(fields) => {
				let kept = kept_named(fields);
				if kept.is_empty() {
					write!(w, "\t\t\t{}::{} => {}{}::{} {{ ", e.ident, exported(var), ok_pfx, target_path, var.ident).unwrap();
				} else {
					write!(w, "\t\t\t{}::{} {{ ", e.ident, exported(var)).unwrap();
					for field in kept.iter() {
						write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
					}
					writeln!(w, "}} => {}{}::{} {{", ok_pfx, target_path, var.ident).unwrap();
				}
				for field in fields.named.iter() {
					let ident = field.ident.as_ref().unwrap();
					let conv = if is_unit_field(field) { "()".to_owned() } else { field_conv(field).from_conv_expr(&format!("{}", ident)) };
					writeln!(w, "\t\t\t\t{}: {},", ident, conv).unwrap();
				}
				writeln!(w, "\t\t\t}}{},", ok_sfx).unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				let kept = kept_unnamed(fields);
				write!(w, "\t\t\t{}::{}", e.ident, exported(var)).unwrap();
				if !kept.is_empty() {
					write!(w, "(").unwrap();
					for (pos, (idx, _)) in kept.iter().enumerate() {
						if pos != 0 { write!(w, ", ").unwrap(); }
						write!(w, "orig_{}", ('a' as u8 + *idx as u8) as char).unwrap();
					}
					write!(w, ")").unwrap();
				}
				write!(w, " => {}{}::{}(", ok_pfx, target_path, var.ident).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					if is_unit_field(field) {
						write!(w, "()").unwrap();
					} else {
						write!(w, "{}", field_conv(field).from_conv_expr(&format!("orig_{}", ('a' as u8 + idx as u8) as char))).unwrap();
					}
				}
				writeln!(w, "){},", ok_sfx).unwrap();
			},
		}
	}
	writeln!(w, "\t\t}}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();

	if borrowing {
		// (The native type of a reference field's holder is the referent's)
		let owned_ty = |field: &syn::Field| match field_conv(field) {
			FieldConv::ByRef(inner) => inner.native_ty(),
			conv => conv.native_ty(),
		};
		let as_native_expr = |field: &syn::Field, ident: &str| match field_conv(field) {
			FieldConv::ByRef(_) => ident.to_owned(),
			_ => format!("Clone::clone({})", ident),
		};
		writeln!(w, "/// The owned form of {}, from which the native enum (which holds references) is borrowed", e.ident).unwrap();
		writeln!(w, "pub(crate) enum {}Owned {{", e.ident).unwrap();
		for var in e.variants.iter() {
			match &var.fields {
				syn::Fields::Unit => writeln!(w, "\t{},", var.ident).unwrap(),
				syn::Fields::Named(fields) => {
					writeln!(w, "\t{} {{", var.ident).unwrap();
					for field in fields.named.iter() {
						writeln!(w, "\t\t{}: {},", field.ident.as_ref().unwrap(), owned_ty(field)).unwrap();
					}
					writeln!(w, "\t}},").unwrap();
				},
				syn::Fields::Unnamed(fields) => {
					write!(w, "\t{}(", var.ident).unwrap();
					for (idx, field) in fields.unnamed.iter().enumerate() {
						if idx != 0 { write!(w, ", ").unwrap(); }
						write!(w, "{}", owned_ty(field)).unwrap();
					}
					writeln!(w, "),").unwrap();
				},
			}
		}
		writeln!(w, "}}").unwrap();
		writeln!(w, "impl {}Owned {{", e.ident).unwrap();
		writeln!(w, "\t#[allow(unused)]").unwrap();
		writeln!(w, "\tpub(crate) fn as_native(&self) -> {}<'_> {{", native_ty).unwrap();
		writeln!(w, "\t\tmatch self {{").unwrap();
		for var in e.variants.iter() {
			match &var.fields {
				syn::Fields::Unit => {
					writeln!(w, "\t\t\t{}Owned::{} => {}::{},", e.ident, var.ident, native_path, var.ident).unwrap();
				},
				syn::Fields::Named(fields) => {
					write!(w, "\t\t\t{}Owned::{} {{ ", e.ident, var.ident).unwrap();
					for field in fields.named.iter() {
						write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
					}
					writeln!(w, "}} => {}::{} {{", native_path, var.ident).unwrap();
					for field in fields.named.iter() {
						let ident = format!("{}", field.ident.as_ref().unwrap());
						writeln!(w, "\t\t\t\t{}: {},", ident, as_native_expr(field, &ident)).unwrap();
					}
					writeln!(w, "\t\t\t}},").unwrap();
				},
				syn::Fields::Unnamed(fields) => {
					write!(w, "\t\t\t{}Owned::{}(", e.ident, var.ident).unwrap();
					for (idx, _) in fields.unnamed.iter().enumerate() {
						if idx != 0 { write!(w, ", ").unwrap(); }
						write!(w, "orig_{}", ('a' as u8 + idx as u8) as char).unwrap();
					}
					write!(w, ") => {}::{}(", native_path, var.ident).unwrap();
					for (idx, field) in fields.unnamed.iter().enumerate() {
						if idx != 0 { write!(w, ", ").unwrap(); }
						write!(w, "{}", as_native_expr(field, &format!("orig_{}", ('a' as u8 + idx as u8) as char))).unwrap();
					}
					writeln!(w, "),").unwrap();
				},
			}
		}
		writeln!(w, "\t\t}}").unwrap();
		writeln!(w, "\t}}").unwrap();
		writeln!(w, "}}").unwrap();
	}

	if is_error {
		let fmt_names: Vec<(String, String)> = native_names.iter().map(|(native_name, _)| (native_name.clone(), var_names[native_name].clone())).collect();
		write_error_fmt_impls(w, &format!("{}", e.ident), &native_path, Some(&fmt_names), &["Display", "Debug"], uniffi);
	}
	write_enum_free_fns(w, e, &native_path, impl_methods, claimed_fn_names, resolver, crate_types, uniffi);
	uniffi.current_param_substs.borrow_mut().clear();
}

/// Writes out a single-variant uniffi Error enum mirroring the struct at module::(s.ident) (see
/// UniffiTypes::mirror_structs), with conversion functions to and from the native type.
fn writeln_uniffi_mirror_struct<W: Write>(w: &mut W, s: &syn::ItemStruct, module: &str, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	let native_path = format!("{}::{}", module, s.ident);
	let suffix = *uniffi.mirror_structs.get(&native_path).expect("only mirrored structs are written here");
	let field_conv = |field: &syn::Field| {
		map_field_ty(&field.ty, resolver, crate_types, uniffi, true)
			.expect("mirror struct fields were checked to be mappable")
	};
	let named_fields: Vec<&syn::Field> = match &s.fields {
		syn::Fields::Named(f) => f.named.iter().collect(),
		_ => Vec::new(),
	};
	// The variant is ours to name: MIRROR_STRUCT_VARIANT, unless that would hide a type the
	// fields use (see exported_variant_names)
	let field_tys: Vec<String> = named_fields.iter().map(|field| field_conv(field).uniffi_ty()).collect();
	let variant = exported_variant_names(&format!("{}", s.ident), &[(MIRROR_STRUCT_VARIANT.to_owned(), field_tys)], true).pop().unwrap();
	writeln!(w, "").unwrap();
	writeln_docs_capped(w, &s.attrs, "", 3000);
	writeln!(w, "///").unwrap();
	writeln!(w, "/// (Natively a struct, mapped as a single-variant error enum - named after the struct, its").unwrap();
	writeln!(w, "/// fields those of the variant `{}` - so that trait implementations can raise it.)", variant).unwrap();
	writeln!(w, "#[derive(Clone, uniffi::Error)]").unwrap();
	writeln!(w, "pub enum {} {{", s.ident).unwrap();
	writeln!(w, "\t/// The {} (which is a struct natively: this variant has no native name)", s.ident).unwrap();
	if named_fields.is_empty() {
		writeln!(w, "\t{},", variant).unwrap();
	} else {
		writeln!(w, "\t{} {{", variant).unwrap();
		for field in named_fields.iter() {
			writeln_docs_capped(w, &field.attrs, "\t\t", 400);
			writeln!(w, "\t\t{}: {},", field.ident.as_ref().unwrap(), field_conv(field).uniffi_ty()).unwrap();
		}
		writeln!(w, "\t}},").unwrap();
	}
	writeln!(w, "}}").unwrap();
	writeln!(w, "impl {} {{", s.ident).unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn from_native(native: &{}) -> Self {{", native_path).unwrap();
	if named_fields.is_empty() {
		writeln!(w, "\t\tlet _ = native;").unwrap();
		writeln!(w, "\t\t{}::{}", s.ident, variant).unwrap();
	} else {
		writeln!(w, "\t\t{}::{} {{", s.ident, variant).unwrap();
		for field in named_fields.iter() {
			let ident = field.ident.as_ref().unwrap();
			writeln!(w, "\t\t\t{}: {},", ident, field_conv(field).conv_expr(&format!("(&native.{})", ident))).unwrap();
		}
		writeln!(w, "\t\t}}").unwrap();
	}
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "\t#[allow(unused)]").unwrap();
	writeln!(w, "\tpub(crate) fn into_native(self) -> {} {{", native_path).unwrap();
	if named_fields.is_empty() {
		writeln!(w, "\t\t{}{}", native_path, suffix.unwrap_or("")).unwrap();
	} else {
		write!(w, "\t\tlet {}::{} {{ ", s.ident, variant).unwrap();
		for field in named_fields.iter() {
			write!(w, "{}, ", field.ident.as_ref().unwrap()).unwrap();
		}
		writeln!(w, "}} = self;").unwrap();
		writeln!(w, "\t\t{} {{", native_path).unwrap();
		for field in named_fields.iter() {
			let ident = field.ident.as_ref().unwrap();
			writeln!(w, "\t\t\t{}: {},", ident, field_conv(field).from_conv_expr(&format!("{}", ident))).unwrap();
		}
		writeln!(w, "\t\t}}").unwrap();
	}
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "}}").unwrap();
	write_error_fmt_impls(w, &format!("{}", s.ident), &native_path, None, &["Display", "Debug"], uniffi);
}

/// Writes out the `{snake_case_enum}_`-prefixed free functions exposing a mirrored (plain
/// uniffi) enum's native serialization, string conversions, and inherent methods - uniffi
/// Enums cannot carry methods themselves.
fn write_enum_free_fns<W: Write>(w: &mut W, e: &syn::ItemEnum, native_path: &str, impl_methods: &[(&syn::ImplItemMethod, HashMap<String, ParamSubst>)], claimed_fn_names: &mut HashSet<String>, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	// Mirrored enums are plain uniffi Enums, which cannot have methods, so their native
	// serialization support and inherent methods are exposed as {snake_case_enum}_-prefixed
	// free functions instead.
	let name_snake = snake_case(&format!("{}", e.ident));
	// Reference-holding enums are converted via an owned holder bound in a prelude statement
	// (see UniffiTypes::borrowing_enums)
	let borrowing = uniffi.borrowing_enums.contains(native_path);
	let native_prelude = |var: &str| if borrowing {
		format!("\tlet owned_{} = {}.into_native_owned();\n", var, var)
	} else { String::new() };
	let native_expr = |var: &str| if borrowing {
		format!("owned_{}.as_native()", var)
	} else {
		format!("{}.into_native()", var)
	};
	let impl_list = crate_types.trait_impls.get(native_path);
	let impls_writeable = impl_list.map(|traits|
		traits.iter().any(|t| t == SER_WRITEABLE)).unwrap_or(false);
	let impls_readable = impl_list.map(|traits|
		traits.iter().any(|t| t == SER_READABLE || t == SER_LENGTH_READABLE)).unwrap_or(false);
	if impls_writeable {
		let fn_name = format!("{}_write", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Serialize the {} into a byte array which can be read by {}_read", e.ident, name_snake).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(obj: crate::{}) -> Vec<u8> {{", fn_name, native_path).unwrap();
			writeln!(w, "{}\tlightning::util::ser::Writeable::encode(&{})", native_prelude("obj"), native_expr("obj")).unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	if impls_readable {
		let fn_name = format!("{}_read", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			let decode_err = decode_err_ret(crate_types, uniffi);
			writeln!(w, "/// Read a {} from a byte array, created by {}_write", e.ident, name_snake).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(ser: Vec<u8>) -> Result<crate::{}, {}> {{", fn_name, native_path, decode_err.uniffi_ty()).unwrap();
			writeln!(w, "\tmatch <{} as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {{", native_path).unwrap();
			writeln!(w, "\t\tOk(res) => Ok(crate::{}::from_native(&res)),", native_path).unwrap();
			writeln!(w, "\t\t{}", decode_err.arm()).unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	} else if impl_list.map(|traits| traits.iter().any(|t| t == SER_MAYBE_READABLE)).unwrap_or(false) {
		// MaybeReadable types (eg Event) may decode to nothing (an unknown, odd-typed variant)
		let fn_name = format!("{}_read", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Read a {} from a byte array, created by {}_write. Returns None if the bytes", e.ident, name_snake).unwrap();
			writeln!(w, "/// decode to a value which this version does not understand (but may skip).").unwrap();
			let decode_err = decode_err_ret(crate_types, uniffi);
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(ser: Vec<u8>) -> Result<Option<crate::{}>, {}> {{", fn_name, native_path, decode_err.uniffi_ty()).unwrap();
			writeln!(w, "\tmatch <{} as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {{", native_path).unwrap();
			writeln!(w, "\t\tOk(res) => Ok(res.map(|res| crate::{}::from_native(&res))),", native_path).unwrap();
			writeln!(w, "\t\t{}", decode_err.arm()).unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	let parse_err = if uniffi.fromstr_impls.contains_key(native_path) { fromstr_err_ret(native_path, resolver, crate_types, uniffi) } else { None };
	if uniffi.fromstr_impls.contains_key(native_path) && parse_err.is_none() {
		let (module, type_ident) = split_type_path(native_path);
		note_unmapped(module, format!("{} as FromStr", type_ident), "its error type has no mapping".to_owned());
	}
	if let Some(parse_err) = parse_err {
		let fn_name = format!("{}_from_str", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Parse a {} from its string representation", e.ident).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(s: String) -> Result<crate::{}, {}> {{", fn_name, native_path, parse_err.uniffi_ty()).unwrap();
			writeln!(w, "\tmatch <{} as core::str::FromStr>::from_str(&s) {{", native_path).unwrap();
			writeln!(w, "\t\tOk(res) => Ok(crate::{}::from_native(&res)),", native_path).unwrap();
			writeln!(w, "\t\t{}", parse_err.arm()).unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	if let Some(from_impls) = uniffi.from_impls.get(native_path) {
		for (_, src_ty) in from_impls.iter() {
			let conv = match map_arg_ty(src_ty, resolver, crate_types, uniffi, &HashMap::new()) {
				Some(conv) => conv,
				None => continue,
			};
			let token = match &conv {
				ArgConv::Owned(field_conv) => field_conv.name_token(),
				_ => continue,
			};
			let fn_name = keyword_safe(format!("{}_from_{}", name_snake, snake_case(&token)));
			if !claimed_fn_names.insert(fn_name.clone()) { continue; }
			writeln!(w, "").unwrap();
			writeln!(w, "/// Constructs a {} from a {}", e.ident, token).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(value: {}) -> crate::{} {{", fn_name, conv.uniffi_ty(), native_path).unwrap();
			writeln!(w, "\tcrate::{}::from_native(&{}::from({}))", native_path, native_path, conv.conv_expr("value")).unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	write_try_from_fns(w, &e.ident, native_path, &name_snake, claimed_fn_names, resolver, crate_types, uniffi);
	if uniffi.std_impls.get(native_path).map(|traits| traits.contains("Display")).unwrap_or(false) {
		let fn_name = format!("{}_to_str", name_snake);
		if claimed_fn_names.insert(fn_name.clone()) {
			writeln!(w, "").unwrap();
			writeln!(w, "/// Get the string representation of a {}", e.ident).unwrap();
			writeln!(w, "#[uniffi::export]").unwrap();
			writeln!(w, "pub fn {}(obj: crate::{}) -> String {{", fn_name, native_path).unwrap();
			writeln!(w, "{}\tformat!(\"{{}}\", {})", native_prelude("obj"), native_expr("obj")).unwrap();
			writeln!(w, "}}").unwrap();
		}
	}
	for (m, _substs) in impl_methods.iter() {
		if let syn::Visibility::Public(_) = m.vis {} else { continue; }
		if export_status(&m.attrs) != ExportStatus::Export { continue; }
		let (enum_module, enum_ident) = split_type_path(native_path);
		let method_item = format!("{}::{}", enum_ident, m.sig.ident);
		if m.sig.asyncness.is_some() || m.sig.unsafety.is_some() || m.sig.abi.is_some() ||
				m.sig.variadic.is_some() {
			note_unmapped(enum_module, method_item, not_callable_reason(&m.sig));
			continue;
		}
		let generics_str = match secp_only_generics(&m.sig.generics, resolver) {
			Some(generics_str) if where_clause_trivial(&m.sig.generics) => generics_str,
			_ => {
				note_unmapped(enum_module, method_item, unresolved_generics_reason(&m.sig.generics));
				continue;
			},
		};
		// Only &self and consuming-self methods map (an owned native value is recovered from
		// the mirrored enum, so &mut self mutations would be discarded)
		let mut recv_ref = None;
		let mut recv_mut = false;
		let mut args = Vec::new();
		let mut unmappable = None;
		for inp in m.sig.inputs.iter() {
			match inp {
				_ if receiver_of(inp).is_some() => {
					let (by_ref, mutable) = receiver_of(inp).unwrap();
					recv_mut = mutable;
					recv_ref = Some(by_ref);
				},
				syn::FnArg::Receiver(_) => unreachable!(),
				syn::FnArg::Typed(arg) => {
					let arg_name = if let syn::Pat::Ident(id) = &*arg.pat {
						format!("{}", id.ident)
					} else { unmappable = Some("an argument is a pattern".to_owned()); break; };
					match map_arg_ty(&arg.ty, resolver, crate_types, uniffi, &HashMap::new()) {
						Some(conv) => args.push((arg_name, conv)),
						None => {
							unmappable = Some(format!("argument `{}: {}` has no mapping", arg_name, src_str(&arg.ty)));
							break;
						},
					}
				},
			}
		}
		if let Some(reason) = unmappable {
			note_unmapped(enum_module, method_item, reason);
			continue;
		}
		// Associated functions (no receiver, eg Level::max or Retry-style constructors) map as
		// free functions too, with any `Self` in the signature resolved to the native enum.
		let ret_output = match &m.sig.output {
			syn::ReturnType::Type(arrow, ty) => syn::ReturnType::Type(*arrow, Box::new(subst_self(ty, native_path))),
			syn::ReturnType::Default => syn::ReturnType::Default,
		};
		let ret = match map_ret_ty(&ret_output, resolver, crate_types, uniffi) {
			Some(ret) => ret,
			None => {
				let ret_str = if let syn::ReturnType::Type(_, ty) = &m.sig.output { src_str(&**ty) } else { String::new() };
				note_unmapped(enum_module, method_item, format!("return type `{}` has no mapping", ret_str));
				continue;
			},
		};
		// As the enum is passed by value, a `&mut self` method's mutation would be lost. Thus,
		// such methods (which return nothing else) instead return the updated value.
		let ret = if recv_mut {
			let self_ty: syn::Type = syn::parse_str("Self").unwrap();
			match (&ret, map_ret_ty_intern(&subst_self(&self_ty, native_path), resolver, crate_types, uniffi, true)) {
				(RetKind::Unit, Some(self_ret)) => self_ret,
				_ => {
					note_unmapped(enum_module, method_item, "takes `&mut self` and returns a value, but the enum is mapped by value".to_owned());
					continue;
				},
			}
		} else { ret };
		let fn_name = format!("{}_{}", name_snake, m.sig.ident);
		if !claimed_fn_names.insert(fn_name.clone()) {
			eprintln!("Skipping uniffi mapping of {}::{} as another function with the same name exists", native_path, m.sig.ident);
			note_unmapped(enum_module, method_item, format!("another function named `{}` is already exported", fn_name));
			continue;
		}
		let err_ty = ret.err_ty();

		writeln!(w, "").unwrap();
		writeln_docs_capped(w, &m.attrs, "", 1500);
		writeln!(w, "#[uniffi::export]").unwrap();
		write!(w, "pub fn {}(", fn_name).unwrap();
		let mut first_arg = true;
		if recv_ref.is_some() {
			write!(w, "this: crate::{}", native_path).unwrap();
			first_arg = false;
		}
		for (arg_name, conv) in args.iter() {
			if let ArgConv::SkipSecp(_) = conv { continue; }
			if !first_arg { write!(w, ", ").unwrap(); }
			first_arg = false;
			write!(w, "{}: {}", arg_name, conv.uniffi_ty()).unwrap();
		}
		write!(w, ")").unwrap();
		if let Some(err_ty) = &err_ty {
			write!(w, " -> Result<{}, {}>", ret.uniffi_ok_ty().unwrap_or_else(|| "()".to_owned()), err_ty).unwrap();
		} else if let Some(ty) = ret.uniffi_ok_ty() {
			write!(w, " -> {}", ty).unwrap();
		}
		writeln!(w, " {{").unwrap();
		// (Any secp context generics are inferred from the global context argument)
		let _ = generics_str;
		let mut first_arg = true;
		if let Some(recv_ref) = recv_ref {
			writeln!(w, "{}\tlet {}this_native = {};", native_prelude("this"), if recv_mut { "mut " } else { "" }, native_expr("this")).unwrap();
			for (prelude_arg, prelude_conv) in args.iter() {
				if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(w, "\t{}", stmt).unwrap(); }
			}
			write!(w, "\t{}{}::{}({}this_native", if recv_mut { "" } else { "let mut ret = " }, native_path, m.sig.ident,
				if recv_mut { "&mut " } else if recv_ref { "&" } else { "" }).unwrap();
			first_arg = false;
		} else {
			for (prelude_arg, prelude_conv) in args.iter() {
				if let Some(stmt) = prelude_conv.prelude_stmt(prelude_arg) { writeln!(w, "\t{}", stmt).unwrap(); }
			}
			write!(w, "\tlet mut ret = {}::{}(", native_path, m.sig.ident).unwrap();
		}
		for (arg_name, conv) in args.iter() {
			if !first_arg { write!(w, ", ").unwrap(); }
			first_arg = false;
			write!(w, "{}", conv.conv_expr(arg_name)).unwrap();
		}
		writeln!(w, ");").unwrap();
		if recv_mut {
			if m.sig.output != syn::ReturnType::Default { writeln!(w, "\t// (the native method returns `()`)").unwrap(); }
			writeln!(w, "\tlet mut ret = this_native;").unwrap();
		}
		ret.write_ret_conv(w, "\t", None);
		writeln!(w, "}}").unwrap();
	}
}

/// Writes out the (static) custom_types module, which registers uniffi "custom type" mappings
/// for well-known types, passing each over the FFI as its canonical byte encoding (see
/// well_known_custom_type for the mapping of source types to these).
fn write_custom_types_mod(uniffi: &UniffiTypes, out_dir: &str) {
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

/// A secp256k1 keypair, passed across the FFI as its 32-byte secret key (from which the public
/// key is re-derived).
pub use bitcoin::secp256k1::Keypair;
uniffi::custom_type!(Keypair, Vec<u8>, {{
	remote,
	lower: |keypair| keypair.secret_key().secret_bytes().to_vec(),
	try_lift: |v| Ok(bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::global::SECP256K1,
		&bitcoin::secp256k1::SecretKey::from_slice(&v[..])?)),
}});

/// A (taproot) tweaked x-only public key, passed across the FFI as 32 bytes.
pub use bitcoin::key::TweakedPublicKey;
uniffi::custom_type!(TweakedPublicKey, Vec<u8>, {{
	remote,
	lower: |key| key.serialize().to_vec(),
	try_lift: |v| Ok(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
		bitcoin::secp256k1::XOnlyPublicKey::from_slice(&v[..])?)),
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

/// The bytes of a single script push (eg the data of an OP_RETURN output), passed across the
/// FFI as the bytes themselves. More bytes than a script can push at once (4GB) are rejected.
pub use bitcoin::script::PushBytesBuf;
uniffi::custom_type!(PushBytesBuf, Vec<u8>, {{
	remote,
	lower: |bytes| bytes.as_bytes().to_vec(),
	try_lift: |v| bitcoin::script::PushBytesBuf::try_from(v)
		.map_err(|_| uniffi::deps::anyhow::anyhow!("Too many bytes for a single script push")),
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

/// A bitcoin block, passed across the FFI in its consensus encoding.
pub use bitcoin::block::Block;
uniffi::custom_type!(Block, Vec<u8>, {{
	remote,
	lower: |block| bitcoin::consensus::encode::serialize(&block),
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

/// A signed bitcoin amount, passed across the FFI as a (signed) count of satoshis.
pub use bitcoin::amount::SignedAmount;
uniffi::custom_type!(SignedAmount, i64, {{
	remote,
	lower: |amount| amount.to_sat(),
	try_lift: |v| Ok(bitcoin::amount::SignedAmount::from_sat(v)),
}});

/// An integer which is never zero, passed across the FFI as a plain integer (zero is rejected).
pub use core::num::NonZeroU64;
uniffi::custom_type!(NonZeroU64, u64, {{
	remote,
	lower: |v| v.get(),
	try_lift: |v| core::num::NonZeroU64::new(v).ok_or_else(|| uniffi::deps::anyhow::anyhow!("Value must be non-zero")),
}});

/// A DNS name (as used in DNSSEC proofs), passed across the FFI as its string form: labels of
/// ASCII letters, digits, `-`, `_` and `*`, each followed by a dot (eg
/// `matt.user._bitcoin-payment.mattcorallo.com.`), at most 63 bytes per label and 255 in
/// all. Anything else is rejected; names are lower-cased.
pub use dnssec_prover::rr::Name as DnsName;
uniffi::custom_type!(DnsName, String, {{
	remote,
	lower: |name| name.as_str().to_owned(),
	try_lift: |v| DnsName::try_from(v).map_err(|()| uniffi::deps::anyhow::anyhow!("Not a valid DNS name")),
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

/// A bitcoin address, passed across the FFI as its string encoding. Note that the address's
/// network is not checked when passed in.
pub use bitcoin::Address;
uniffi::custom_type!(Address, String, {{
	remote,
	lower: |addr| addr.to_string(),
	try_lift: |v| {{
		use core::str::FromStr;
		Ok(bitcoin::Address::from_str(&v)?.assume_checked())
	}},
}});

/// A transaction input witness, passed across the FFI in its consensus encoding.
pub use bitcoin::Witness;
uniffi::custom_type!(Witness, Vec<u8>, {{
	remote,
	lower: |witness| bitcoin::consensus::serialize(&witness),
	try_lift: |v| Ok(bitcoin::consensus::deserialize(&v)?),
}});

/// A transaction input nSequence, passed across the FFI as its u32 value.
pub use bitcoin::Sequence;
uniffi::custom_type!(Sequence, u32, {{
	remote,
	lower: |sequence| sequence.0,
	try_lift: |v| Ok(bitcoin::Sequence(v)),
}});

/// A 32-byte digest to be signed, passed across the FFI as its bytes.
pub use bitcoin::secp256k1::Message;
uniffi::custom_type!(Message, Vec<u8>, {{
	remote,
	lower: |msg| <bitcoin::secp256k1::Message as AsRef<[u8; 32]>>::as_ref(&msg).to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::secp256k1::Message::from_digest(arr))
	}},
}});

/// A (20-byte) hash of a public key, passed across the FFI as its bytes.
pub use bitcoin::PubkeyHash;
uniffi::custom_type!(PubkeyHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::PubkeyHash::from_byte_array(arr))
	}},
}});

/// A (20-byte) segwit v0 hash of a public key, passed across the FFI as its bytes.
pub use bitcoin::WPubkeyHash;
uniffi::custom_type!(WPubkeyHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::WPubkeyHash::from_byte_array(arr))
	}},
}});

/// A (20-byte) hash of a script, passed across the FFI as its bytes.
pub use bitcoin::ScriptHash;
uniffi::custom_type!(ScriptHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 20] = v[..].try_into()?;
		Ok(bitcoin::ScriptHash::from_byte_array(arr))
	}},
}});

/// A (32-byte) segwit v0 hash of a script, passed across the FFI as its bytes.
pub use bitcoin::WScriptHash;
uniffi::custom_type!(WScriptHash, Vec<u8>, {{
	remote,
	lower: |hash| hash.to_byte_array().to_vec(),
	try_lift: |v| {{
		let arr: [u8; 32] = v[..].try_into()?;
		Ok(bitcoin::WScriptHash::from_byte_array(arr))
	}},
}});

/// A segwit witness version, passed across the FFI as its number (0-16).
pub use bitcoin::WitnessVersion;
uniffi::custom_type!(WitnessVersion, u8, {{
	remote,
	lower: |version| version.to_num(),
	try_lift: |v| Ok(bitcoin::WitnessVersion::try_from(v)?),
}});

/// A segwit witness program, passed across the FFI as its version number (one byte) followed
/// by the program bytes.
pub use bitcoin::WitnessProgram;
uniffi::custom_type!(WitnessProgram, Vec<u8>, {{
	remote,
	lower: |program| {{
		let mut v = vec![program.version().to_num()];
		v.extend_from_slice(program.program().as_bytes());
		v
	}},
	try_lift: |v| {{
		// (An empty encoding fails the version parse below)
		let version = bitcoin::WitnessVersion::try_from(*v.get(0).unwrap_or(&255))?;
		Ok(bitcoin::WitnessProgram::new(version, &v[1..])?)
	}},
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
	// Fixed-size byte arrays ([u8; N]) are passed as byte Vecs whose length is checked when
	// lifted, so that wrong-length values fail at the FFI boundary (like any other custom
	// type) rather than inside mapped code (see FieldConv::ByteArr)
	for len in uniffi.byte_arrays.borrow().iter() {
		writeln!(out, "").unwrap();
		writeln!(out, "/// A fixed-length byte array of {} bytes, passed across the FFI as a byte array whose length", len).unwrap();
		writeln!(out, "/// is checked (values of any other length are rejected at the FFI boundary).").unwrap();
		writeln!(out, "#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]").unwrap();
		writeln!(out, "pub struct Bytes{}(pub [u8; {}]);", len, len).unwrap();
		writeln!(out, "uniffi::custom_type!(Bytes{}, Vec<u8>, {{", len).unwrap();
		writeln!(out, "\tlower: |arr| arr.0.to_vec(),").unwrap();
		writeln!(out, "\ttry_lift: |v| {{").unwrap();
		writeln!(out, "\t\tif v.len() != {} {{", len).unwrap();
		writeln!(out, "\t\t\treturn Err(uniffi::deps::anyhow::anyhow!(\"expected {} bytes, got {{}}\", v.len()));", len).unwrap();
		writeln!(out, "\t\t}}").unwrap();
		writeln!(out, "\t\tlet arr: [u8; {}] = v[..].try_into()?;", len).unwrap();
		writeln!(out, "\t\tOk(Bytes{}(arr))", len).unwrap();
		writeln!(out, "\t}},").unwrap();
		writeln!(out, "}});").unwrap();
	}
	// Likewise for fixed-size arrays of other primitives (see FieldConv::PrimArr)
	for (prim, len) in uniffi.prim_arrays.borrow().iter() {
		let name = prim_array_name(prim, len);
		writeln!(out, "").unwrap();
		writeln!(out, "/// A fixed-length array of {} {} values, passed across the FFI as a list whose length is", len, prim).unwrap();
		writeln!(out, "/// checked (values of any other length are rejected at the FFI boundary).").unwrap();
		writeln!(out, "#[derive(Clone, Copy, PartialEq, Debug)]").unwrap();
		writeln!(out, "pub struct {}(pub [{}; {}]);", name, prim, len).unwrap();
		writeln!(out, "uniffi::custom_type!({}, Vec<{}>, {{", name, prim).unwrap();
		writeln!(out, "\tlower: |arr| arr.0.to_vec(),").unwrap();
		writeln!(out, "\ttry_lift: |v| {{").unwrap();
		writeln!(out, "\t\tif v.len() != {} {{", len).unwrap();
		writeln!(out, "\t\t\treturn Err(uniffi::deps::anyhow::anyhow!(\"expected {} elements, got {{}}\", v.len()));", len).unwrap();
		writeln!(out, "\t\t}}").unwrap();
		writeln!(out, "\t\tlet arr: [{}; {}] = v[..].try_into().map_err(|_| uniffi::deps::anyhow::anyhow!(\"expected {} elements\"))?;", prim, len, len).unwrap();
		writeln!(out, "\t\tOk({}(arr))", name).unwrap();
		writeln!(out, "\t}},").unwrap();
		writeln!(out, "}});").unwrap();
	}
	out.flush().unwrap();
}

/// A public constant (or static) which is exported as a function returning its value (uniffi has
/// no constants), collected while its module is written and written out by write_const_fns once
/// the names of all other exported functions are known.
struct ConstFn {
	/// The module declaring it
	module: String,
	/// The generated file which that module is written to
	file: String,
	/// The exported name of the type it is an associated constant of, if it is one
	owner: Option<String>,
	/// Its name
	ident: String,
	/// Its documentation
	docs: Vec<u8>,
	/// The function it is exported as, from its argument list on
	body: Vec<u8>,
}

impl ConstFn {
	/// What the constant goes by in notes and errors
	fn item(&self) -> String {
		match &self.owner {
			Some(owner) => format!("{}::{}", owner, self.ident),
			None => self.ident.clone(),
		}
	}
}

/// The names of the functions which the given constants - each the module declaring it, the
/// exported name of the type it is an associated constant of (if it is one) and its name - are
/// exported as, given the names of all other exported functions (uniffi functions share one flat
/// namespace). This is the whole naming rule for constants:
///
///  * A module-level constant is named like itself, in snake case: `MIN_CLTV_EXPIRY_DELTA` is
///    `min_cltv_expiry_delta()`. An associated constant is prefixed with its type's name, like
///    the associated functions of enums are: `Nonce::LENGTH` is `nonce_length()`.
///  * Where that name is not unique - several constants would get it, or another exported
///    function has it - every constant which would get it is prefixed with the last segment of
///    the path of its module: the `SIGNATURE_TAG`s of `offers::invoice`, `offers::invoice_request`
///    and `offers::static_invoice` are `invoice_signature_tag()`,
///    `invoice_request_signature_tag()` and `static_invoice_signature_tag()`. A name is never
///    decided by which constant comes first.
///  * Names which are still not unique are prefixed with one more segment at a time. A constant
///    left without a unique name once its whole path is spelled out is an error.
///
/// Names which are keywords are escaped as for any other function.
fn const_fn_names(consts: &[(&str, Option<&str>, &str)], claimed: &HashSet<String>) -> Vec<Result<String, String>> {
	let name_at = |(module, owner, ident): &(&str, Option<&str>, &str), level: usize| -> String {
		let segments: Vec<&str> = module.split("::").collect();
		let mut parts: Vec<String> = segments[segments.len() - level..].iter().map(|segment| (*segment).to_owned()).collect();
		if let Some(owner) = owner { parts.push(snake_case(owner)); }
		// (Constants are conventionally named in capitals, which snake_case would take for an
		// acronym to keep together either way)
		parts.push(if ident.chars().any(|c| c.is_lowercase()) { snake_case(ident) } else { ident.to_lowercase() });
		keyword_safe(parts.join("_"))
	};
	let mut levels = vec![0usize; consts.len()];
	loop {
		let names: Vec<String> = consts.iter().zip(levels.iter()).map(|(c, level)| name_at(c, *level)).collect();
		let mut uses: HashMap<&str, usize> = HashMap::new();
		for name in names.iter() { *uses.entry(&name[..]).or_insert(0) += 1; }
		let clashing: Vec<bool> = names.iter().map(|name| uses[&name[..]] > 1 || claimed.contains(name)).collect();
		let mut extended = false;
		for (idx, clashes) in clashing.iter().enumerate() {
			if *clashes && levels[idx] < consts[idx].0.split("::").count() {
				levels[idx] += 1;
				extended = true;
			}
		}
		if !extended {
			return names.into_iter().zip(clashing.into_iter()).map(|(name, clashes)| if clashes {
				Err(format!("no unique name can be made for the function it would be exported as: `{}` is taken, as are the shorter names", name))
			} else { Ok(name) }).collect();
		}
	}
}

/// Maps a constant (or, with `by_ref`, a static of a type which is not a reference) of the given
/// type as a function returning its value, like the return value of a function is mapped. A
/// constant whose type has no such mapping is noted as not mapped.
fn map_const_fn(module: &str, file: &str, owner: Option<&str>, ident: &syn::Ident, attrs: &[syn::Attribute], ty: &syn::Type, native_expr: String, by_ref: bool, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Option<ConstFn> {
	let mut res = ConstFn { module: module.to_owned(), file: file.to_owned(), owner: owner.map(|owner| owner.to_owned()), ident: format!("{}", ident), docs: Vec::new(), body: Vec::new() };
	let (ret_ty, expr): (syn::Type, String) = if by_ref { (syn::parse_quote!(&#ty), format!("&{}", native_expr)) } else { (ty.clone(), native_expr) };
	let ret = match map_ret_ty_intern(&ret_ty, resolver, crate_types, uniffi, false) {
		Some(RetKind::Unit)|None => {
			note_unmapped(module, res.item(), format!("its type `{}` has no mapping as the return value of the function a constant is exported as", src_str(ty)));
			return None;
		},
		Some(ret) => ret,
	};
	let note = format!("/// (The native constant `{}::{}`, exported as a function returning its\n/// value.)\n", module, res.item());
	writeln_docs_with_note(&mut res.docs, attrs, "", 1500, note.as_bytes());
	writeln!(res.body, "() -> {} {{", ret.uniffi_ok_ty().expect("constants of the unit type are not mapped")).unwrap();
	writeln!(res.body, "\tlet mut ret = {};", expr).unwrap();
	ret.write_ret_conv(&mut res.body, "\t", None);
	writeln!(res.body, "}}").unwrap();
	Some(res)
}

/// The exported objects which the associated constants of the given inherent impl block (of the
/// type at the given path) belong to, each with the native type to read them from: the type
/// itself, the instantiation a generic type is mapped at, each instantiation of a generic type
/// mapped per instantiation which the block applies to, or each exported alias of a generic type
/// whose arguments meet the block's bounds. Err(None) if the type is not exported at all, and
/// Err with the reason if the block applies to nothing which is.
fn const_owners(i: &syn::ItemImpl, resolved: &str, module: &str, items: &[syn::Item], libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes) -> Result<Vec<(String, String)>, Option<String>> {
	// (A type which bindings have a form of their own for - the byte newtypes which are custom
	// types, say - is still not exported where it is marked as such)
	let (type_module, type_ident) = split_type_path(resolved);
	let type_marked = libast.modules.get(type_module).map(|astmod| astmod.items.iter().any(|item| match item {
		syn::Item::Struct(s) => s.ident == type_ident && export_status(&s.attrs) != ExportStatus::Export,
		syn::Item::Enum(e) => e.ident == type_ident && export_status(&e.attrs) != ExportStatus::Export,
		_ => false,
	})).unwrap_or(false);
	let other_instantiation = || Some(format!("is implemented for `{}`, which is not the instantiation of any exported object", src_str(&*i.self_ty)));
	// (A struct standing for one instantiation of a generic struct, see FullLibraryAST::monomorphs,
	// is that instantiation natively; its lifetimes are left to be inferred)
	let native_ty = || match libast.monomorphs.get(resolved) {
		Some((struct_path, args)) => format!("{}<{}>", struct_path, args.join(", ")),
		None => resolved.to_owned(),
	};
	let type_params = i.generics.params.iter().any(|param| !matches!(param, syn::GenericParam::Lifetime(_)));
	if let Some(instantiations) = uniffi.instantiations.get(resolved) {
		let mut owners = Vec::new();
		for (args, obj_path) in instantiations.iter() {
			if !instantiation_impls(items, resolved, args, resolver, crate_types).iter().any(|(applying, _)| core::ptr::eq(*applying, i)) { continue; }
			if let (Some((_, ident)), Some(native_ty)) = (uniffi.objects.get(obj_path), value_inst_ty(obj_path)) {
				owners.push((format!("{}", ident), native_ty));
			}
		}
		return if owners.is_empty() { Err(other_instantiation()) } else { Ok(owners) };
	}
	if type_params && crate_types.reverse_alias_map.contains_key(resolved) {
		let owners: Vec<(String, String)> = aliases_meeting_impl_bounds(i, resolved, module, resolver, resolver, crate_types, uniffi).into_iter()
			.map(|alias| (path_ident(&alias).to_owned(), alias)).collect();
		return if owners.is_empty() { Err(other_instantiation()) } else { Ok(owners) };
	}
	if let Some((instantiation, ident)) = uniffi.objects.get(resolved) {
		if let Some(instantiation) = instantiation {
			if let Some(specialization) = impl_specialization_mismatch(i, instantiation, resolver) {
				return Err(Some(format!("is only implemented for `{}`, which is not the instantiation the object is mapped at", specialization)));
			}
		}
		return Ok(vec![(format!("{}", ident), instantiation.clone().unwrap_or_else(native_ty))]);
	}
	if !type_is_mapped(resolved, uniffi) || type_marked { return Err(None); }
	if type_params { return Err(Some("its type is generic, and is not exported as an object of one instantiation which the constant could be read from".to_owned())); }
	Ok(vec![(path_ident(resolved).to_owned(), native_ty())])
}

/// Collects the public constants and statics of a module, and the public associated constants
/// of the inherent impl blocks in it, each mapped as a function returning its value (see
/// ConstFn). What is marked as not exported to bindings is left out like anything else, as are
/// the constants of types which are not exported. A constant which the module publicly
/// re-exports from a private module of its own is the module's constant, too (where the private
/// module's items were not moved into the module to begin with, see hoist_private_reexports).
fn collect_const_fns(module: &str, file: &str, items: &[syn::Item], libast: &FullLibraryAST, resolver: &ImportResolver, crate_types: &CrateTypes, uniffi: &UniffiTypes, const_fns: &mut Vec<ConstFn>) {
	let exported = |vis: &syn::Visibility, attrs: &[syn::Attribute]| matches!(vis, syn::Visibility::Public(_)) && export_status(attrs) == ExportStatus::Export;
	for item in items.iter() {
		match item {
			syn::Item::Const(c) if exported(&c.vis, &c.attrs) => {
				const_fns.extend(map_const_fn(module, file, None, &c.ident, &c.attrs, &c.ty, format!("{}::{}", module, c.ident), false, resolver, crate_types, uniffi));
			},
			syn::Item::Static(s) if exported(&s.vis, &s.attrs) => {
				if s.mutability.is_some() {
					note_unmapped(module, format!("{}", s.ident), "is a mutable static, which has no value which could be returned without `unsafe`".to_owned());
					continue;
				}
				let by_ref = !matches!(&*s.ty, syn::Type::Reference(_));
				const_fns.extend(map_const_fn(module, file, None, &s.ident, &s.attrs, &s.ty, format!("{}::{}", module, s.ident), by_ref, resolver, crate_types, uniffi));
			},
			syn::Item::Impl(i) if i.trait_.is_none() && export_status(&i.attrs) == ExportStatus::Export => {
				let consts: Vec<&syn::ImplItemConst> = i.items.iter().filter_map(|impl_item| match impl_item {
					syn::ImplItem::Const(c) if exported(&c.vis, &c.attrs) => Some(c),
					_ => None,
				}).collect();
				if consts.is_empty() { continue; }
				let resolved = match &*i.self_ty {
					syn::Type::Path(p) if p.qself.is_none() => match resolver.maybe_resolve_path(&p.path) {
						Some(resolved) => resolved,
						None => continue,
					},
					_ => continue,
				};
				match const_owners(i, &resolved, module, items, libast, resolver, crate_types, uniffi) {
					Ok(owners) => for (owner, native_ty) in owners.iter() {
						for c in consts.iter() {
							// (An impl block of a struct mapped per instantiation may be seen
							// once on the generic struct and once per instantiation)
							if const_fns.iter().any(|seen| seen.module == module && seen.owner.as_deref() == Some(&owner[..]) && c.ident == seen.ident[..]) { continue; }
							let ty = subst_self(&c.ty, native_ty);
							const_fns.extend(map_const_fn(module, file, Some(owner), &c.ident, &c.attrs, &ty, format!("<{}>::{}", native_ty, c.ident), false, resolver, crate_types, uniffi));
						}
					},
					Err(Some(reason)) => for c in consts.iter() {
						note_unmapped(module, format!("{}::{}", path_ident(&resolved), c.ident), reason.clone());
					},
					Err(None) => {},
				}
			},
			syn::Item::Trait(t) if exported(&t.vis, &t.attrs) && uniffi.traits.contains_key(&format!("{}::{}", module, t.ident)) => {
				for trait_item in t.items.iter() {
					if let syn::TraitItem::Const(c) = trait_item {
						if export_status(&c.attrs) != ExportStatus::Export { continue; }
						note_unmapped(module, format!("{}::{}", t.ident, c.ident),
							"is an associated constant of a trait: it has no value but in each implementation, and a foreign implementation cannot define one".to_owned());
					}
				}
			},
			_ => {},
		}
	}
	for item in items.iter() {
		let m = if let syn::Item::Mod(m) = item { m } else { continue; };
		if matches!(m.vis, syn::Visibility::Public(_)) || export_status(&m.attrs) != ExportStatus::Export { continue; }
		let priv_items = match &m.content { Some((_, priv_items)) => priv_items, None => continue };
		let mut names = Vec::new();
		for use_item in items.iter() {
			if let syn::Item::Use(u) = use_item {
				if !exported(&u.vis, &u.attrs) || u.leading_colon.is_some() { continue; }
				let mut these = Vec::new();
				if reexported_names(&u.tree, &m.ident, &mut these) { names.extend(these); }
			}
		}
		if names.is_empty() { continue; }
		let use_items: Vec<&syn::Item> = priv_items.iter().filter(|item| matches!(item, syn::Item::Use(_))).collect();
		let priv_path = format!("{}::{}", module, m.ident);
		let priv_resolver = ImportResolver::from_borrowed_items(module.splitn(2, "::").next().unwrap(), libast, &priv_path, &use_items);
		for priv_item in priv_items.iter() {
			match priv_item {
				syn::Item::Const(c) if exported(&c.vis, &c.attrs) && names.iter().any(|name| c.ident == name) => {
					const_fns.extend(map_const_fn(module, file, None, &c.ident, &c.attrs, &c.ty, format!("{}::{}", module, c.ident), false, &priv_resolver, crate_types, uniffi));
				},
				syn::Item::Static(s) if exported(&s.vis, &s.attrs) && s.mutability.is_none() && names.iter().any(|name| s.ident == name) => {
					let by_ref = !matches!(&*s.ty, syn::Type::Reference(_));
					const_fns.extend(map_const_fn(module, file, None, &s.ident, &s.attrs, &s.ty, format!("{}::{}", module, s.ident), by_ref, &priv_resolver, crate_types, uniffi));
				},
				_ => {},
			}
		}
	}
}

/// Writes out the functions which constants are exported as, each into the file of the module
/// declaring the constant. This happens after everything else is written, as a constant's name
/// depends on the names of all other exported functions (see const_fn_names).
fn write_const_fns(const_fns: &[ConstFn], claimed_fn_names: &mut HashSet<String>) {
	let keys: Vec<(&str, Option<&str>, &str)> = const_fns.iter().map(|c| (&c.module[..], c.owner.as_deref(), &c.ident[..])).collect();
	let names = const_fn_names(&keys, claimed_fn_names);
	for (c, name) in const_fns.iter().zip(names.into_iter()) {
		let name = match name {
			Ok(name) => name,
			Err(reason) => {
				note_unmapped(&c.module, c.item(), reason);
				continue;
			},
		};
		claimed_fn_names.insert(name.clone());
		eprintln!("Exporting the constant {}::{} as the function {}", c.module, c.item(), name);
		let mut out = std::fs::OpenOptions::new().append(true).open(&c.file).expect("Unable to reopen src file");
		writeln!(out, "").unwrap();
		out.write_all(&c.docs).unwrap();
		writeln!(out, "#[uniffi::export]").unwrap();
		write!(out, "pub fn {}", name).unwrap();
		out.write_all(&c.body).unwrap();
		out.flush().unwrap();
	}
}

#[cfg(test)]
mod const_name_tests {
	use super::*;

	fn names(consts: &[(&str, Option<&str>, &str)], claimed: &[&str]) -> Vec<Result<String, String>> {
		const_fn_names(consts, &claimed.iter().map(|name| (*name).to_owned()).collect())
	}
	fn ok(names: &[&str]) -> Vec<Result<String, String>> {
		names.iter().map(|name| Ok((*name).to_owned())).collect()
	}

	#[test]
	fn constants_are_named_after_themselves() {
		assert_eq!(names(&[("lightning::ln::channelmanager", None, "MIN_FINAL_CLTV_EXPIRY_DELTA"), ("lightning::offers::nonce", Some("Nonce"), "LENGTH"),
			("lightning::ln", Some("HTLCDescriptor"), "MaxWeight"), ("lightning::ln", None, "TYPE")], &[]),
			ok(&["min_final_cltv_expiry_delta", "nonce_length", "htlc_descriptor_max_weight", "type_"]));
	}

	#[test]
	fn clashing_constants_are_all_prefixed_with_their_module() {
		let consts = [("lightning::offers::invoice", None, "SIGNATURE_TAG"), ("lightning::offers::invoice_request", None, "SIGNATURE_TAG"),
			("lightning::offers::static_invoice", None, "SIGNATURE_TAG"), ("lightning::offers::offer", None, "OTHER")];
		let expected = ok(&["invoice_signature_tag", "invoice_request_signature_tag", "static_invoice_signature_tag", "other"]);
		assert_eq!(names(&consts, &[]), expected);
		// (whichever comes first)
		let reversed: Vec<_> = consts.iter().rev().cloned().collect();
		assert_eq!(names(&reversed, &[]), expected.into_iter().rev().collect::<Vec<_>>());
		// An associated constant keeps its type's name behind the module's
		assert_eq!(names(&[("a::x", Some("Id"), "LENGTH"), ("a::y", Some("Id"), "LENGTH")], &[]), ok(&["x_id_length", "y_id_length"]));
	}

	#[test]
	fn a_constant_makes_way_for_another_function() {
		assert_eq!(names(&[("lightning::util::wakers", None, "SLEEP"), ("lightning::util::ser", None, "MAX_BUF_SIZE")], &["sleep"]),
			ok(&["wakers_sleep", "max_buf_size"]));
		// (also where it was prefixed for another constant's sake)
		assert_eq!(names(&[("a::x", None, "TAG"), ("a::y", None, "TAG")], &["x_tag"]), ok(&["a_x_tag", "y_tag"]));
	}

	#[test]
	fn further_segments_are_added_while_names_clash() {
		assert_eq!(names(&[("a::one::tags", None, "TAG"), ("a::two::tags", None, "TAG"), ("b::tags", None, "TAG")], &[]),
			ok(&["one_tags_tag", "two_tags_tag", "b_tags_tag"]));
		// A constant whose prefixed name is that of another constant takes that one along
		assert_eq!(names(&[("a::x", None, "TAG"), ("a::y", None, "TAG"), ("a::z", None, "X_TAG")], &[]), ok(&["a_x_tag", "y_tag", "z_x_tag"]));
	}

	#[test]
	fn a_constant_without_a_unique_name_is_an_error() {
		let res = names(&[("a", None, "TAG"), ("b", None, "OTHER")], &["tag", "a_tag"]);
		assert!(res[0].as_ref().unwrap_err().contains("`a_tag` is taken"), "{:?}", res);
		assert_eq!(res[1], Ok("other".to_owned()));
	}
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
	// (Constants are written once every other function has its name, see write_const_fns)
	let mut const_fns: Vec<ConstFn> = Vec::new();
	decide_object_holding_mirrors(libast, uniffi);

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
			.open(&new_file_path).expect("Unable to open new src file");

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
			writeln_crate_lifetime_docs(&mut out);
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
			write_lib_common(&mut out);
			writeln!(out, "pub mod version;").unwrap();
			writeln!(out, "pub mod custom_types;").unwrap();
			writeln!(out, "pub mod tuples;").unwrap();
		}

		for m in submods {
			writeln!(out, "pub mod {};", m).unwrap();
		}

		if module != "" {
			let orig_crate = module.splitn(2, "::").next().unwrap();
			let resolver = ImportResolver::new(orig_crate, libast, module, items);
			collect_const_fns(module, &new_file_path, items, libast, &resolver, crate_types, uniffi, &mut const_fns);

			// First collect the inherent methods of all mapped types in this module, so they can
			// be written into the type's export block when we get to it. For impl blocks on
			// generic types, the impl's generic parameters must resolve to the same
			// substitutions as the type itself did.
			let mut impl_methods: HashMap<String, Vec<(&syn::ImplItemMethod, HashMap<String, ParamSubst>)>> = HashMap::new();
			// (with the impl's type parameters which what is read cannot hold a value of, see
			// unretainable_params)
			let mut readable_args_impls: HashMap<String, (&syn::Type, HashMap<String, ParamSubst>, HashSet<String>)> = HashMap::new();
			let mut manual_default_impls: HashSet<String> = HashSet::new();
			// ReadableArgs impls on tuples (eg (BlockHash, ChannelMonitor)), mapped as free
			// functions after the module's items
			let mut tuple_read_impls: Vec<(&syn::Type, &syn::Type, &syn::Generics)> = Vec::new();
			for item in items.iter() {
				if let syn::Item::Impl(i) = item {
					if let syn::Type::Tuple(_) = &*i.self_ty {
						if let Some((_, trait_path, _)) = &i.trait_ {
							if resolver.maybe_resolve_path(trait_path).as_deref() == Some(SER_READABLE_ARGS) {
								if let syn::PathArguments::AngleBracketed(args) = &trait_path.segments.last().unwrap().arguments {
									if let Some(args_ty) = args.args.iter().find_map(|arg|
											if let syn::GenericArgument::Type(t) = arg { Some(t) } else { None }) {
										tuple_read_impls.push((&*i.self_ty, args_ty, &i.generics));
									}
								}
							}
						}
						continue;
					}
					if let syn::Type::Path(p) = &*i.self_ty {
						let resolved = match resolver.maybe_resolve_path(&p.path) {
							Some(resolved) if uniffi.objects.contains_key(&resolved) ||
							uniffi.views.contains_key(&resolved) ||
							uniffi.mirror_enums.contains(&resolved) ||
							uniffi.unit_enums.contains_key(&resolved) ||
							// Generic structs with exported aliases (Features), see below
							crate_types.reverse_alias_map.contains_key(&resolved) => resolved,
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
							if resolver.maybe_resolve_path(trait_path).as_deref() != Some(SER_READABLE_ARGS) {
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
								match resolve_generic_params(&i.generics, &resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
									Some(substs) => substs.into_iter().collect(),
									None => continue,
								}
							};
							readable_args_impls.insert(resolved, (args_ty, param_substs, unretainable_params(&i.generics, Some(&*i.self_ty))));
							continue;
						}
						if resolved != format!("{}::{}", module, p.path.segments.last().unwrap().ident) {
							eprintln!("Skipping uniffi mapping of methods on {} implemented outside its module", resolved);
							continue;
						}
						// Generic impl blocks on a generic struct with exported type aliases (eg
						// `impl<T: sealed::DataLossProtect> Features<T>`) apply to each alias
						if !i.generics.params.is_empty() && crate_types.reverse_alias_map.contains_key(&resolved) {
							collect_alias_impl_methods(i, &resolved, module, &resolver, &resolver, crate_types, uniffi, &mut impl_methods);
							continue;
						}
						// The type parameters of impl blocks on views of generic structs are
						// what the view's producers instantiate them with
						if let Some(info) = uniffi.views.get(&resolved).filter(|info| !info.type_args.is_empty()) {
							match view_impl_substs(i, info, &resolver) {
								Ok(param_substs) => {
									for impl_item in i.items.iter() {
										if let syn::ImplItem::Method(m) = impl_item {
											impl_methods.entry(resolved.clone()).or_insert_with(Vec::new).push((m, param_substs.clone()));
										}
									}
								},
								Err(Some(specialization)) => {
									for impl_item in i.items.iter() {
										if let syn::ImplItem::Method(m) = impl_item {
											if let syn::Visibility::Public(_) = m.vis {} else { continue; }
											if export_status(&m.attrs) != ExportStatus::Export { continue; }
											note_unmapped(module, format!("{}::{}", p.path.segments.last().unwrap().ident, m.sig.ident),
												format!("is only implemented for `{}`, which is not the instantiation (`{}`) its view is exported at", specialization, info.guard_ty(path_ident(&resolved), "'_")));
										}
									}
								},
								Err(None) => eprintln!("Skipping uniffi mapping of methods in a specialized impl block for {}", resolved),
							}
							continue;
						}
						// Impl blocks written against a specialization of a generic struct
						// only apply to the object if it is mapped at that specialization
						if let Some((Some(instantiation), _)) = uniffi.objects.get(&resolved) {
							if let Some(specialization) = impl_specialization_mismatch(i, instantiation, &resolver) {
								for impl_item in i.items.iter() {
									if let syn::ImplItem::Method(m) = impl_item {
										if let syn::Visibility::Public(_) = m.vis {} else { continue; }
										if export_status(&m.attrs) != ExportStatus::Export { continue; }
										note_unmapped(module, format!("{}::{}", p.path.segments.last().unwrap().ident, m.sig.ident),
											format!("is only implemented for `{}`, which is not the instantiation the object is mapped at", specialization));
									}
								}
								continue;
							}
						}
						// (Lifetime parameters, eg of the impl blocks of guards exported as views,
						// need no substitution)
						let param_substs = if i.generics.params.iter().all(|param| matches!(param, syn::GenericParam::Lifetime(_))) {
							HashMap::new()
						} else {
							// (Impl blocks may leave parameters unbounded which other impl
							// blocks bound, eg `impl<W> SyncFundingBuilder<W>`)
							let generics = with_inferred_bounds(&i.generics, uniffi.inferred_param_bounds.get(&resolved));
							match resolve_generic_params(&generics, &resolver, crate_types, uniffi, &HashSet::new(), &HashSet::new(), true) {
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

			// Impls in private submodules (eg Features' per-feature impl blocks, which the
			// define_feature! macro expands inside `mod sealed`) on aliased generic structs
			for item in items.iter() {
				let m = if let syn::Item::Mod(m) = item { m } else { continue; };
				let priv_items = match &m.content { Some((_, priv_items)) => priv_items, None => continue };
				let use_items: Vec<&syn::Item> = priv_items.iter()
					.filter(|item| if let syn::Item::Use(_) = item { true } else { false }).collect();
				let priv_path = format!("{}::{}", module, m.ident);
				let priv_resolver = ImportResolver::from_borrowed_items(orig_crate, libast, &priv_path, &use_items);
				for priv_item in priv_items.iter() {
					let i = if let syn::Item::Impl(i) = priv_item { i } else { continue; };
					if i.trait_.is_some() || i.generics.params.is_empty() { continue; }
					if let syn::Type::Path(p) = &*i.self_ty {
						if let Some(resolved) = priv_resolver.maybe_resolve_path(&p.path) {
							if crate_types.reverse_alias_map.contains_key(&resolved) {
								collect_alias_impl_methods(i, &resolved, module, &priv_resolver, &resolver, crate_types, uniffi, &mut impl_methods);
							}
						}
					}
				}
			}

			for item in items.iter() {
				match item {
					syn::Item::Struct(s) => {
						let path = format!("{}::{}", module, s.ident);
						if uniffi.mirror_structs.contains_key(&path) {
							writeln_uniffi_mirror_struct(&mut out, &s, module, &resolver, crate_types, uniffi);
						} else if uniffi.views.contains_key(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_view(&mut out, &s, methods, module, libast, &resolver, crate_types, uniffi);
						} else if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							if uniffi.consumable.contains(&path) {
								writeln_uniffi_consumable(&mut out, &s, shared_instantiation.as_deref().unwrap(), module, &resolver, crate_types, uniffi);
							} else {
								let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
								let std_impls = uniffi.std_impls.get(&path).cloned().unwrap_or_default();
								writeln_uniffi_object(&mut out, &s.ident, &s.attrs, Some(&s.fields), None, methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), &std_impls, shared_instantiation.as_deref(), module, libast, &resolver, crate_types, uniffi, claimed_fn_names);
								write_object_maybe_read_fn(&mut out, &s.ident, &path, crate_types, uniffi, claimed_fn_names);
								// (A lock wrapper's object is followed by the dispatch enum it wraps)
								if uniffi.lock_wrappers.get(&path).map(|lw| lw.active).unwrap_or(false) {
									writeln_dispatch_enum(&mut out, &path, libast, crate_types, uniffi);
								}
							}
						} else if let Some(instantiations) = uniffi.instantiations.get(&path) {
							for (args, obj_path) in instantiations.iter() {
								writeln_uniffi_instantiation(&mut out, &s, args, obj_path, items, module, libast, &resolver, crate_types, uniffi, claimed_fn_names);
							}
						} else if uniffi.snapshots.borrow().contains(&path) {
							writeln_uniffi_snapshot(&mut out, &s.ident, &s.attrs, module, crate_types, uniffi);
						}
					},
					syn::Item::Enum(e) => {
						let path = format!("{}::{}", module, e.ident);
						if uniffi.unit_enums.contains_key(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_unit_enum(&mut out, &e, module, methods, claimed_fn_names, &resolver, crate_types, uniffi);
							if let Some((args_ty, param_substs, _)) = readable_args_impls.get(&path) {
								write_enum_readable_args_fn(&mut out, &e.ident, &path, args_ty, param_substs, &resolver, crate_types, uniffi, claimed_fn_names);
							}
							write_object_trait_views(&mut out, &e.ident, &path, module, &HashSet::new(), libast, crate_types, uniffi, Some(&mut *claimed_fn_names));
						} else if uniffi.mirror_enums.contains(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							writeln_uniffi_mirror_enum(&mut out, &e, module, methods, claimed_fn_names, &resolver, crate_types, uniffi);
							if let Some((args_ty, param_substs, _)) = readable_args_impls.get(&path) {
								write_enum_readable_args_fn(&mut out, &e.ident, &path, args_ty, param_substs, &resolver, crate_types, uniffi, claimed_fn_names);
							}
							write_object_trait_views(&mut out, &e.ident, &path, module, &HashSet::new(), libast, crate_types, uniffi, Some(&mut *claimed_fn_names));
						} else if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							let std_impls = uniffi.std_impls.get(&path).cloned().unwrap_or_default();
							writeln_uniffi_object(&mut out, &e.ident, &e.attrs, None, Some(&e.variants), methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), &std_impls, shared_instantiation.as_deref(), module, libast, &resolver, crate_types, uniffi, claimed_fn_names);
							write_object_maybe_read_fn(&mut out, &e.ident, &path, crate_types, uniffi, claimed_fn_names);
						} else if uniffi.snapshots.borrow().contains(&path) {
							writeln_uniffi_snapshot(&mut out, &e.ident, &e.attrs, module, crate_types, uniffi);
						}
					},
					syn::Item::Type(t) => {
						let path = format!("{}::{}", module, t.ident);
						if let Some((shared_instantiation, _)) = uniffi.objects.get(&path) {
							let methods = impl_methods.get(&path).map(|v| &v[..]).unwrap_or(&[]);
							// The aliased generic struct's fields are exposed with the alias'
							// arguments substituted for its parameters (and its std impls apply)
							let mut alias_fields = None;
							let mut std_impls = uniffi.std_impls.get(&path).cloned().unwrap_or_default();
							if let syn::Type::Path(p) = &*t.ty {
								if let Some(real) = resolver.maybe_resolve_path(&p.path) {
									if let Some(real_impls) = uniffi.std_impls.get(&real) {
										std_impls.extend(real_impls.iter().cloned());
									}
									let mut it = real.rsplitn(2, "::");
									let real_ident = it.next().unwrap().to_owned();
									let real_module = it.next().unwrap_or("");
									let real_struct = libast.modules.get(real_module).and_then(|m| m.items.iter().find_map(|it|
										if let syn::Item::Struct(rs) = it { if format!("{}", rs.ident) == real_ident { Some(rs) } else { None } } else { None }));
									if let Some(rs) = real_struct {
										let args: Vec<syn::Type> = match &p.path.segments.last().unwrap().arguments {
											syn::PathArguments::AngleBracketed(args) => args.args.iter().filter_map(|arg|
												if let syn::GenericArgument::Type(ty) = arg { Some(ty.clone()) } else { None }).collect(),
											_ => Vec::new(),
										};
										let params: Vec<String> = rs.generics.params.iter().filter_map(|param|
											if let syn::GenericParam::Type(tp) = param { Some(format!("{}", tp.ident)) } else { None }).collect();
										if params.len() == args.len() {
											*uniffi.current_type_substs.borrow_mut() = params.into_iter().zip(args.into_iter()).collect();
											alias_fields = Some(&rs.fields);
										}
									}
								}
							}
							writeln_uniffi_object(&mut out, &t.ident, &t.attrs, alias_fields, None, methods, readable_args_impls.get(&path), manual_default_impls.contains(&path), &std_impls, shared_instantiation.as_deref(), module, libast, &resolver, crate_types, uniffi, claimed_fn_names);
							uniffi.current_type_substs.borrow_mut().clear();
						}
					},
					syn::Item::Trait(t) => {
						let path = format!("{}::{}", module, t.ident);
						if uniffi.traits.contains_key(&path) {
							writeln_uniffi_trait(&mut out, &t, module, libast, crate_types, uniffi, claimed_fn_names);
						}
					},
					syn::Item::Fn(f) => {
						write_free_fn(&mut out, &f, module, &resolver, crate_types, uniffi, claimed_fn_names);
					},
					_ => {},
				}
			}
			for (self_ty, args_ty, generics) in tuple_read_impls.iter() {
				write_tuple_read_fn(&mut out, self_ty, args_ty, generics, items, &resolver, crate_types, uniffi, claimed_fn_names);
			}
		}

		out.flush().unwrap();
	}

	write_const_fns(&const_fns, claimed_fn_names);

	// (The custom types and tuples modules are written last, as their registries fill lazily
	// while the other modules are mapped)
	write_custom_types_mod(uniffi, out_dir);
	write_tuples_mod(uniffi, out_dir);
	note_unmapped_types(libast, crate_types, uniffi);
}

/// Whether the struct, enum or trait at the given path is mapped, in whichever form.
fn type_is_mapped(path: &str, uniffi: &UniffiTypes) -> bool {
	uniffi.objects.contains_key(path) || uniffi.unit_enums.contains_key(path) ||
		uniffi.mirror_enums.contains(path) || uniffi.traits.contains_key(path) ||
		uniffi.unit_structs.contains_key(path) || uniffi.mirror_structs.contains_key(path) ||
		uniffi.value_fields.contains_key(path) || uniffi.generic_enums.contains_key(path) ||
		uniffi.guard_derefs.contains_key(path) || uniffi.views.contains_key(path) ||
		uniffi.instantiations.contains_key(path) ||
		// (Lifetime-bound structs with a Display impl are returned as their string form)
		(uniffi.lifetime_structs.contains(path) && uniffi.std_impls.get(path).map(|traits| traits.contains("Display")).unwrap_or(false)) ||
		well_known_custom_type(path).is_some() || well_known_tabulated_enum(path).is_some() ||
		uniffi.snapshots.borrow().contains(path)
}

/// Records the public, exported types which were not mapped at all (see note_unmapped), and the
/// trait impls no accessor or conversion could be written for.
fn note_unmapped_types(libast: &FullLibraryAST, crate_types: &CrateTypes, uniffi: &UniffiTypes) {
	// Methods and functions were recorded as their mappings were attempted, so only whole types
	// which never got that far remain to be collected.
	for (module, astmod) in libast.modules.iter() {
		for item in astmod.items.iter() {
			let (ident, attrs, vis, generics, is_trait) = match item {
				syn::Item::Struct(s) => (&s.ident, &s.attrs, &s.vis, &s.generics, false),
				syn::Item::Enum(e) => (&e.ident, &e.attrs, &e.vis, &e.generics, false),
				syn::Item::Trait(t) => (&t.ident, &t.attrs, &t.vis, &t.generics, true),
				_ => continue,
			};
			if let syn::Visibility::Public(_) = vis {} else { continue; }
			if export_status(attrs) != ExportStatus::Export { continue; }
			if let syn::Item::Enum(e) = item { if e.variants.is_empty() { continue; } }
			let path = format!("{}::{}", module, ident);
			if type_is_mapped(&path, uniffi) { continue; }
			// A generic struct which is exported through type aliases of it (each an object of its
			// own) is exported: the generic definition is no further item, by rule (as it was for
			// the C bindings generator)
			if crate_types.reverse_alias_map.get(&path).map(|aliases| aliases.iter().any(|(alias, _)| uniffi.objects.contains_key(alias))).unwrap_or(false) { continue; }
			// The traits a mapped lock wrapper lends its value out through and the guards it does
			// so with (see LockWrapper) are covered by the wrapper's object: it fills the
			// parameters bounded by those traits, and the generated code takes and releases
			// the guards within each call.
			if uniffi.lock_wrappers.values().any(|lw| lw.active && (lw.guards.contains(&path) || lw.slot_traits.contains(&path))) { continue; }
			let has_lifetimes = generics.params.iter().any(|param| matches!(param, syn::GenericParam::Lifetime(_)));
			let view_skip = VIEW_SKIPS.with(|skips| skips.borrow().get(&path).cloned());
			let reason = if is_trait {
				TRAIT_SKIPS.with(|skips| skips.borrow().get(&path).cloned())
					.unwrap_or_else(|| "it is generic, or another type of the same name is already mapped".to_owned())
			} else if let Some(view_skip) = view_skip {
				view_skip
			} else if has_lifetimes && matches!(item, syn::Item::Enum(_)) {
				"it borrows from other objects (it has lifetime parameters), and its variants' fields cannot all be mirrored".to_owned()
			} else if has_lifetimes {
				"it borrows from another object and is generic over constants as well, which neither views nor clones of a guard's target cover".to_owned()
			} else if !generics.params.is_empty() {
				"its generic parameters cannot all be resolved to mapped types".to_owned()
			} else {
				"another type of the same name is already mapped".to_owned()
			};
			note_unmapped(module, format!("{}", ident), reason);
		}
	}

	// `AsRef` impls map as accessors on objects (see write_as_ref_accessors, which reports those
	// which could not be); enums mirrored as plain uniffi enums have no object to carry one, and
	// views carry their guard's own methods only.
	for (path, as_ref_impls) in uniffi.as_ref_impls.iter() {
		let reason = if uniffi.mirror_enums.contains(path) || uniffi.unit_enums.contains_key(path) {
			"the type is mirrored as a plain enum, which has no object to carry the accessor"
		} else if uniffi.views.contains_key(path) {
			"the type is exported as a view object, which carries the guard's `&self` methods and what it `Deref`s to only"
		} else { continue; };
		let (module, ident) = split_type_path(path);
		for (target, _) in as_ref_impls.iter() {
			note_unmapped(module, format!("{} as AsRef<{}>", ident, src_str(target)), reason.to_owned());
		}
	}
	// (Likewise for the `Deref` impls of mirrored enums, see DerefImpl, and of generic structs
	// mapped as one object per instantiation, whose objects carry inherent methods only)
	DEREF_IMPLS.with(|deref_impls| for (path, deref_impls) in deref_impls.borrow().iter() {
		let reason = if uniffi.mirror_enums.contains(path) || uniffi.unit_enums.contains_key(path) {
			"the type is mirrored as a plain enum, which has no object to carry the accessor"
		} else if uniffi.instantiations.contains_key(path) {
			"the type is a generic struct mapped as one object per instantiation, which carry the methods of its inherent impl blocks only"
		} else { continue; };
		let (module, ident) = split_type_path(path);
		for d in deref_impls.iter() {
			note_unmapped(module, format!("{} as Deref<Target = {}>", ident, src_str(&d.target)), reason.to_owned());
		}
	});

	note_unplaced_try_from_impls(uniffi);
}

/// Writes the hand-specified items of the generated lib.rs: the mirrors of the unit and string
/// errors (which have no native type to mirror), the tabulated external error mirrors (see
/// well_known_tabulated_enum), and the static-str interner.
fn write_lib_common<W: Write>(out: &mut W) {
	writeln!(out, "// None of the error types foreign trait implementations raise converts uniffi's").unwrap();
	writeln!(out, "// UnexpectedUniFFICallbackError: an unexpected exception thrown by a foreign implementation").unwrap();
	writeln!(out, "// (anything but the method's declared error type, including a return value of the wrong type)").unwrap();
	writeln!(out, "// is a bug in that implementation, which uniffi turns into a panic inside the native call").unwrap();
	writeln!(out, "// rather than being passed off as some error the native code would then handle.").unwrap();
	writeln!(out, "").unwrap();
	writeln!(out, "/// The error of native APIs which fail with the unit type `()`, carrying no information beyond").unwrap();
	writeln!(out, "/// the failure itself (eg `Features::set_required_feature_bit`, or `NodeSigner::sign_invoice` when").unwrap();
	writeln!(out, "/// a signer is unavailable). It is raised, rather than the result being made Option-al, so that").unwrap();
	writeln!(out, "/// failure can no more be ignored than a native `Result` can; foreign implementations of such").unwrap();
	writeln!(out, "/// trait methods raise it to fail.").unwrap();
	writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]").unwrap();
	writeln!(out, "pub enum UnitError {{").unwrap();
	writeln!(out, "\t/// The failure, mirroring the native `Err(())`").unwrap();
	writeln!(out, "\tUnit,").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl core::fmt::Display for UnitError {{").unwrap();
	writeln!(out, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{ f.write_str(\"()\") }}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl std::error::Error for UnitError {{}}").unwrap();
	writeln!(out, "").unwrap();

	writeln!(out, "/// The error of native APIs which fail with a bare message (a `&'static str` or `String`)").unwrap();
	writeln!(out, "/// rather than a structured error type, eg `Router::find_route` and `build_route_from_hops`.").unwrap();
	writeln!(out, "/// Foreign implementations of such trait methods raise it (the message is then interned,").unwrap();
	writeln!(out, "/// see `intern_static_str`, where the native signature requires a static str).").unwrap();
	writeln!(out, "#[derive(Clone, Debug, uniffi::Error)]").unwrap();
	writeln!(out, "pub enum StrError {{").unwrap();
	writeln!(out, "\t/// The error, carrying its message").unwrap();
	writeln!(out, "\tStr {{").unwrap();
	writeln!(out, "\t\t/// The error message").unwrap();
	writeln!(out, "\t\tmsg: String,").unwrap();
	writeln!(out, "\t}},").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl core::fmt::Display for StrError {{").unwrap();
	writeln!(out, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
	writeln!(out, "\t\tmatch self {{ StrError::Str {{ msg }} => f.write_str(msg) }}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl std::error::Error for StrError {{}}").unwrap();
	writeln!(out, "").unwrap();

	writeln!(out, "/// A secp256k1 error, mirroring `bitcoin::secp256k1::Error` (as raised by eg `NodeId::as_pubkey`").unwrap();
	writeln!(out, "/// and `recover_pk`, and carried by eg `Bolt11ParseError::MalformedSignature`).").unwrap();
	writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]").unwrap();
	writeln!(out, "pub enum Secp256k1Error {{").unwrap();
	for (variant, payload_ctor) in SECP256K1_ERRORS.iter() {
		writeln!(out, "\t/// The native `{}` error{}", variant,
			if payload_ctor.is_some() { " (whose invalid value, which is not readable, is not carried)" } else { "" }).unwrap();
		writeln!(out, "\t{},", variant).unwrap();
	}
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl Secp256k1Error {{").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn from_native(native: &bitcoin::secp256k1::Error) -> Self {{").unwrap();
	writeln!(out, "\t\tmatch native {{").unwrap();
	for (variant, payload_ctor) in SECP256K1_ERRORS.iter() {
		writeln!(out, "\t\t\tbitcoin::secp256k1::Error::{}{} => Secp256k1Error::{},", variant, if payload_ctor.is_some() { "(..)" } else { "" }, variant).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn into_native(self) -> bitcoin::secp256k1::Error {{").unwrap();
	writeln!(out, "\t\tmatch self {{").unwrap();
	for (variant, payload_ctor) in SECP256K1_ERRORS.iter() {
		writeln!(out, "\t\t\tSecp256k1Error::{} => bitcoin::secp256k1::Error::{}{},", variant, variant, payload_ctor.unwrap_or("")).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl core::fmt::Display for Secp256k1Error {{").unwrap();
	writeln!(out, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
	writeln!(out, "\t\tcore::fmt::Debug::fmt(self, f)").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl std::error::Error for Secp256k1Error {{}}").unwrap();
	writeln!(out, "").unwrap();

	writeln!(out, "/// The kind of an I/O error, mirroring `std::io::ErrorKind` (as re-exported by `lightning::io`)").unwrap();
	writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]").unwrap();
	writeln!(out, "pub enum IoErrorKind {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t{},", kind).unwrap();
	}
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl IoErrorKind {{").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn from_native(native: &::lightning::io::ErrorKind) -> Self {{").unwrap();
	writeln!(out, "\t\tmatch *native {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\t::lightning::io::ErrorKind::{} => IoErrorKind::{},", kind, kind).unwrap();
	}
	writeln!(out, "\t\t\t#[allow(unreachable_patterns)]").unwrap();
	writeln!(out, "\t\t\t_ => IoErrorKind::Other,").unwrap();
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn from_std(native: std::io::ErrorKind) -> Self {{").unwrap();
	writeln!(out, "\t\tmatch native {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\tstd::io::ErrorKind::{} => IoErrorKind::{},", kind, kind).unwrap();
	}
	writeln!(out, "\t\t\t_ => IoErrorKind::Other,").unwrap();
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn into_native(self) -> ::lightning::io::ErrorKind {{").unwrap();
	writeln!(out, "\t\tmatch self {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\tIoErrorKind::{} => ::lightning::io::ErrorKind::{},", kind, kind).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "").unwrap();

	writeln!(out, "/// An I/O error, as raised by (and expected from, eg in `KVStoreSync` implementations - which").unwrap();
	writeln!(out, "/// must raise `NotFound` for missing keys) I/O-performing APIs. One variant per error kind").unwrap();
	writeln!(out, "/// (see [`IoErrorKind`]), each carrying the error's message.").unwrap();
	writeln!(out, "#[derive(Clone, Debug, uniffi::Error)]").unwrap();
	writeln!(out, "pub enum IoError {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t/// An error of kind `{}`", kind).unwrap();
		writeln!(out, "\t{} {{", kind).unwrap();
		writeln!(out, "\t\t/// The error's message").unwrap();
		writeln!(out, "\t\tmsg: String,").unwrap();
		writeln!(out, "\t}},").unwrap();
	}
	writeln!(out, "}}").unwrap();
	writeln!(out, "/// The native I/O error types mirrored by [`IoError`]").unwrap();
	writeln!(out, "pub(crate) trait IoErrorLike {{").unwrap();
	writeln!(out, "\tfn io_kind(&self) -> IoErrorKind;").unwrap();
	writeln!(out, "\tfn io_msg(&self) -> String;").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl IoErrorLike for ::lightning::io::Error {{").unwrap();
	writeln!(out, "\tfn io_kind(&self) -> IoErrorKind {{ IoErrorKind::from_native(&self.kind()) }}").unwrap();
	writeln!(out, "\tfn io_msg(&self) -> String {{ format!(\"{{}}\", self) }}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl IoErrorLike for std::io::Error {{").unwrap();
	writeln!(out, "\tfn io_kind(&self) -> IoErrorKind {{ IoErrorKind::from_std(self.kind()) }}").unwrap();
	writeln!(out, "\tfn io_msg(&self) -> String {{ format!(\"{{}}\", self) }}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl IoError {{").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn from_native<E: IoErrorLike>(native: &E) -> Self {{").unwrap();
	writeln!(out, "\t\tlet msg = native.io_msg();").unwrap();
	writeln!(out, "\t\tmatch native.io_kind() {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\tIoErrorKind::{} => IoError::{} {{ msg }},", kind, kind).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t/// The error's kind").unwrap();
	writeln!(out, "\tpub fn kind(&self) -> IoErrorKind {{").unwrap();
	writeln!(out, "\t\tmatch self {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\tIoError::{} {{ .. }} => IoErrorKind::{},", kind, kind).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t/// The error's message").unwrap();
	writeln!(out, "\tpub fn msg(&self) -> &str {{").unwrap();
	writeln!(out, "\t\tmatch self {{").unwrap();
	for kind in IO_ERROR_KINDS.iter() {
		writeln!(out, "\t\t\tIoError::{} {{ msg }} => msg,", kind).unwrap();
	}
	writeln!(out, "\t\t}}").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\t#[allow(unused)]").unwrap();
	writeln!(out, "\tpub(crate) fn into_native(self) -> ::lightning::io::Error {{").unwrap();
	writeln!(out, "\t\t::lightning::io::Error::new(self.kind().into_native(), self.msg().to_owned())").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl core::fmt::Display for IoError {{").unwrap();
	writeln!(out, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {{").unwrap();
	writeln!(out, "\t\twrite!(f, \"{{:?}}: {{}}\", self.kind(), self.msg())").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl std::error::Error for IoError {{}}").unwrap();
	writeln!(out, "").unwrap();

	writeln!(out, "/// Interns the strings foreign code provides where the native API requires a `&'static str`").unwrap();
	writeln!(out, "/// (the error messages returned by foreign implementations of Router::find_route, values of").unwrap();
	writeln!(out, "/// fields like Record::file), so that repeated strings do not leak: each distinct string is").unwrap();
	writeln!(out, "/// leaked once, up to a cap after which a fixed string is returned instead.").unwrap();
	writeln!(out, "pub(crate) fn intern_static_str(msg: String) -> &'static str {{").unwrap();
	writeln!(out, "\tstatic INTERNED: std::sync::Mutex<Option<std::collections::HashSet<&'static str>>> = std::sync::Mutex::new(None);").unwrap();
	writeln!(out, "\tlet mut interned = INTERNED.lock().unwrap();").unwrap();
	writeln!(out, "\tlet interned = interned.get_or_insert_with(std::collections::HashSet::new);").unwrap();
	writeln!(out, "\tif let Some(existing) = interned.get(&msg[..]) {{ return existing; }}").unwrap();
	writeln!(out, "\tif interned.len() >= 1024 {{ return \"(too many distinct static strings to retain)\"; }}").unwrap();
	writeln!(out, "\tlet leaked: &'static str = Box::leak(msg.into_boxed_str());").unwrap();
	writeln!(out, "\tinterned.insert(leaked);").unwrap();
	writeln!(out, "\tleaked").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "").unwrap();

	// The one piece of lifetime erasure behind the view objects holding a native guard (see
	// ViewKind::Borrow and writeln_uniffi_view)
	out.write_all(OWNED_GUARD_SRC.as_bytes()).unwrap();
	writeln!(out, "").unwrap();

	// What an object views borrow from does in place of `Arc::make_mut` if its native type is
	// not Clone (see value_mut_expr)
	writeln!(out, "/// Like `Arc::make_mut`, for a value which is not `Clone` but which `copy` can make a copy of:").unwrap();
	writeln!(out, "/// if anything else (a view, see [`OwnedGuard`]) shares the value, the `Arc` is pointed at a copy,").unwrap();
	writeln!(out, "/// which is then the caller's alone to change.").unwrap();
	writeln!(out, "pub(crate) fn make_mut_with<T>(arc: &mut std::sync::Arc<T>, copy: impl FnOnce(&T) -> T) -> &mut T {{").unwrap();
	writeln!(out, "\tif std::sync::Arc::get_mut(arc).is_none() {{").unwrap();
	writeln!(out, "\t\tlet copied = copy(&**arc);").unwrap();
	writeln!(out, "\t\t*arc = std::sync::Arc::new(copied);").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\tstd::sync::Arc::get_mut(arc).expect(\"nothing else can share an Arc which was just created or found to be unshared\")").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "").unwrap();
	// ... and what one does whose value cannot be copied at all (see Unshare::Refuse)
	writeln!(out, "/// Takes the write lock of an object which views borrow from but whose value cannot be copied,").unwrap();
	writeln!(out, "/// for changing that value in place - which takes the value being the object's alone. If a view").unwrap();
	writeln!(out, "/// (or builder) borrowing from it is still alive this panics, having released the lock again so").unwrap();
	writeln!(out, "/// that it is not poisoned and the object stays usable. While the returned guard is held nothing").unwrap();
	writeln!(out, "/// can start sharing the value: that takes the lock.").unwrap();
	writeln!(out, "pub(crate) fn write_unshared<'a, T>(lock: &'a std::sync::RwLock<std::sync::Arc<T>>, what: &str) -> UnsharedWrite<'a, T> {{").unwrap();
	writeln!(out, "\tlet mut guard = lock.write().unwrap();").unwrap();
	writeln!(out, "\tif std::sync::Arc::get_mut(&mut *guard).is_none() {{").unwrap();
	writeln!(out, "\t\tdrop(guard);").unwrap();
	writeln!(out, "\t\tpanic!(\"{{}} cannot be changed while an object borrowing from it (a view or builder which one of its methods returned) is alive: free that first\", what);").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "\tUnsharedWrite(guard)").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "/// The write guard [`write_unshared`] returns, dereferencing to the value itself").unwrap();
	writeln!(out, "pub(crate) struct UnsharedWrite<'a, T>(std::sync::RwLockWriteGuard<'a, std::sync::Arc<T>>);").unwrap();
	writeln!(out, "impl<'a, T> core::ops::Deref for UnsharedWrite<'a, T> {{").unwrap();
	writeln!(out, "\ttype Target = T;").unwrap();
	writeln!(out, "\tfn deref(&self) -> &T {{ &**self.0 }}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "impl<'a, T> core::ops::DerefMut for UnsharedWrite<'a, T> {{").unwrap();
	writeln!(out, "\tfn deref_mut(&mut self) -> &mut T {{").unwrap();
	writeln!(out, "\t\tstd::sync::Arc::get_mut(&mut *self.0).expect(\"the value was found unshared under the write lock this holds\")").unwrap();
	writeln!(out, "\t}}").unwrap();
	writeln!(out, "}}").unwrap();
	writeln!(out, "").unwrap();
}

/// The helper types (of the generated lib.rs) through which a view object holds a native
/// lifetime-bound guard next to the value it borrows from, see ViewKind::Borrow.
const OWNED_GUARD_SRC: &str = r#"/// Names a native lifetime-bound guard type (eg `TrustedCommitmentTransaction<'a>`) at any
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
		//    order above; `consume`, which takes `Self` apart, keeps it until the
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
		//     - by `with_mut`, `consume` and `derive`, mutably, by value or to be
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

	/// Makes a second, independent holder out of this one, for copying a view (`clone`): `make`
	/// is lent the guard and returns a new one of the same lifetime, whatever that is (see
	/// `with_mut`). The new guard thus borrows from the same owner as this one (or from
	/// `'static` data), and is stored next to a share of its own of that owner. (The second,
	/// empty argument of `make` only serves to name the lifetime: a closure's return type may
	/// only mention a lifetime which one of its argument types pins down, which a projection
	/// like `G::Guard<'a>` does not count as doing.)
	pub(crate) fn derive(
		&self, make: impl for<'a> FnOnce(&G::Guard<'a>, core::marker::PhantomData<&'a ()>) -> G::Guard<'a>,
	) -> Self {
		let guard = make(&self.guard, core::marker::PhantomData);
		Self { guard, owner: self.owner.clone() }
	}
}
"#;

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
	for (name, (ok_ty, err_ty)) in uniffi.results.borrow().iter() {
		writeln!(out, "").unwrap();
		writeln!(out, "/// A mapping of a native Result type (see the variants' field types)").unwrap();
		writeln!(out, "#[derive(Clone, uniffi::Enum)]").unwrap();
		writeln!(out, "pub enum {} {{", name).unwrap();
		writeln!(out, "	/// The successful result").unwrap();
		writeln!(out, "	Ok {{ value: {} }},", ok_ty).unwrap();
		writeln!(out, "	/// The error").unwrap();
		writeln!(out, "	Err {{ error: {} }},", err_ty).unwrap();
		writeln!(out, "}}").unwrap();
	}
	out.flush().unwrap();
}

#[cfg(test)]
mod handle_tests {
	use super::*;

	#[test]
	fn handle_names_follow_one_scheme() {
		assert_eq!(handle_ident("NodeSigner"), "AnyNodeSigner");
		assert_eq!(dispatch_ident("NodeSigner"), "NodeSignerImpl");
		assert_eq!(view_fn_name("NodeSigner"), "as_node_signer");
		assert_eq!(view_fn_name("KVStoreSync"), "as_kv_store_sync");
		assert_eq!(handle_path("lightning::sign::NodeSigner"), "lightning::sign::AnyNodeSigner");
		assert_eq!(dispatch_path("lightning::sign::NodeSigner"), "lightning::sign::NodeSignerImpl");
	}

	#[test]
	fn variants_hiding_handles_are_renamed() {
		// A handle is a generated type like any other: a variant named like the handle of a
		// trait which a field of its enum holds would hide the handle in Kotlin, and is renamed
		// by the rule for all generated types. The interface's own name is not used by fields.
		let field = FieldConv::TraitObj("lightning::util::logger::Logger".to_owned()).uniffi_ty();
		assert_eq!(field, "std::sync::Arc<crate::lightning::util::logger::AnyLogger>");
		let names = exported_variant_names("Holder", &[
			("AnyLogger".to_owned(), vec![field.clone()]), ("Logger".to_owned(), vec![field]),
		], true);
		assert_eq!(names, vec!["AnyLoggerVariant".to_owned(), "Logger".to_owned()]);
	}
}

#[cfg(test)]
mod lifetime_tests {
	use super::*;

	fn only_used(sig: &str) -> Vec<String> {
		let sig: syn::Signature = syn::parse_str(sig).unwrap();
		let ret = match &sig.output { syn::ReturnType::Type(_, ty) => Some(&**ty), _ => None };
		let mut names: Vec<String> = unretainable_params(&sig.generics, ret).into_iter().collect();
		names.sort();
		names
	}

	#[test]
	fn retention_follows_the_shape_of_the_signature() {
		// A parameter of the function alone, which the returned type does not hold, is only used
		assert_eq!(only_used("fn from_entropy_source<ES: Deref>(entropy_source: ES) -> Self"), vec!["ES"]);
		assert_eq!(only_used("fn new<ES: Deref, T: secp256k1::Signing>(path: &[Node], entropy_source: ES, ctx: &Secp256k1<T>) -> Result<Self, ()>"), vec!["ES", "T"]);
		// ... unless it is bounded by a lifetime (it can then be stored as a trait object)
		assert_eq!(only_used("fn start<K: 'static + Deref, EH: 'static + EventHandler + Send, L: Deref>(kv_store: K, event_handler: EH, logger: L) -> Self"), vec!["L"]);
		assert_eq!(only_used("fn register<F>(&self, callback: F) where F: FutureCallback + 'static"), Vec::<String>::new());
		// ... or the returned type holds a value of it - as a type by itself, not as what an
		// associated type is projected from
		assert_eq!(only_used("fn with_wallet<W: CoinSelectionSourceSync>(self, wallet: W) -> SyncFundingBuilder<W>"), Vec::<String>::new());
		assert_eq!(only_used("fn read<G: Deref<Target = NetworkGraph<L>>, L: Deref>(r: &mut R, args: (Params, G, L)) -> Result<ProbabilisticScorer<G, L>, DecodeError>"), Vec::<String>::new());
		assert_eq!(only_used("fn read<ES: EntropySource, SP: SignerProvider>(entropy_source: &ES, signer_provider: &SP) -> (BlockHash, ChannelMonitor<SP::EcdsaSigner>)"), vec!["ES", "SP"]);
		assert_eq!(only_used("fn read<SP: Deref>(signer_provider: SP) -> Vec<ChannelMonitor<<SP::Target as SignerProvider>::EcdsaSigner>>"), vec!["SP"]);
		// (A method's own parameters are all there is to ask about: those of its type are held by
		// the object)
		assert_eq!(only_used("fn new_outbound_connection(&self, their_node_id: PublicKey, descriptor: Descriptor) -> Result<Vec<u8>, PeerHandleError>"), Vec::<String>::new());

		let names: HashSet<String> = std::iter::once("ES".to_owned()).collect();
		let names_it = |ty: &str| ty_names_param(&syn::parse_str::<syn::Type>(ty).unwrap(), &names);
		assert!(names_it("ES") && names_it("&ES") && names_it("Option<ES>") && names_it("ES::Target") && names_it("<ES::Target as EntropySource>::Seed") && names_it("(u8, &[ES])"));
		assert!(!names_it("L") && !names_it("crate::ES") && !names_it("Foo<L>") && !names_it("ESX"));
	}

	#[test]
	fn lifetime_texts_are_short_and_in_one_vocabulary() {
		let text = |write: &dyn Fn(&mut Vec<u8>)| { let mut out = Vec::new(); write(&mut out); String::from_utf8(out).unwrap() };
		let kept = text(&|out| writeln_kept_alive_docs(out, "\t", "The returned ChainMonitor", &["persister".to_owned()], true));
		assert_eq!(kept, "\t/// The returned ChainMonitor keeps the implementation passed as `persister` alive for as long as it\n\t/// holds it.\n");
		let kept = text(&|out| writeln_kept_alive_docs(out, "", "This X", &["a".to_owned(), "b".to_owned(), "c".to_owned()], false));
		assert_eq!(kept, "/// This X keeps the implementations passed as `a`, `b` and `c` alive for as long as it holds them.\n");
		assert_eq!(text(&|out| writeln_kept_alive_docs(out, "", "This X", &[], true)), "");

		let paragraphs = [
			text(&|out| writeln_impl_lifetime_docs(out, "Persist")),
			text(&|out| writeln_handle_lifetime_docs(out, "AnyPersist", true, false)),
			text(&|out| writeln_handle_lifetime_docs(out, "AnyEventsProvider", false, false)),
			text(&|out| writeln_handle_ctor_lifetime_docs(out, "AnyPersist", "implementation", false)),
			text(&|out| writeln_holder_lifetime_docs(out, "OnionMessenger")),
			text(&|out| writeln_handle_lifetime_docs(out, "AnyScore", true, true)),
		];
		for (idx, paragraph) in paragraphs.iter().enumerate() {
			// Wrapped like the docs around them, a few sentences each
			assert!(paragraph.lines().all(|line| line.len() <= 104 && line.trim_start().starts_with("/// ")), "{}", paragraph);
			let flat = paragraph.lines().map(|line| line.trim_start()[4..].to_owned()).collect::<Vec<_>>().join(" ");
			assert!(flat.matches(". ").count() <= 4, "{}", flat);
			assert!(!flat.contains("Note that") && !flat.contains("destroyed"), "{}", flat);
			// Each but the constructor's (which sits under its type's) points to the section; the
			// ones stating the cycle rule give the weak reference first, releasing second
			assert_eq!(flat.ends_with(&lifetimes_pointer()), idx != 3, "{}", flat);
			let weak = flat.find("holds a weak reference (of its language) to the very object the application keeps");
			assert_eq!(weak.is_some(), [0, 1, 4, 5].contains(&idx), "{}", flat);
			if let Some(weak) = weak { assert!(flat[weak..].contains("or releases its reference at shutdown"), "{}", flat); }
		}
		assert!(paragraphs[1].starts_with("/// An `AnyPersist` keeps") && paragraphs[4].starts_with("/// An OnionMessenger keeps"));
		// A handle is made where it is passed - but a lock wrapper's, whose lock its users share, is kept
		let flat = |paragraph: &String| paragraph.lines().map(|line| line.trim_start()[4..].to_owned()).collect::<Vec<_>>().join(" ");
		assert!(flat(&paragraphs[1]).contains("Make the `AnyPersist` where it is passed instead.") && !flat(&paragraphs[5]).contains("where it is passed instead"));
		assert!(flat(&paragraphs[5]).contains("The application keeps the `AnyScore` instead, and passes that one object wherever it is needed (which then shares its lock)."));
		assert!(flat(&text(&|out| writeln_handle_ctor_lifetime_docs(out, "AnyScore", "score", true))).ends_with("never be freed: the application keeps it."));
		assert!(text(&|out| writeln_holder_lifetime_docs(out, "ChainMonitor")).starts_with("/// A ChainMonitor keeps"));

		let crate_docs = text(&|out| writeln_crate_lifetime_docs(out));
		assert!(crate_docs.starts_with("//!\n//! # Object lifetimes and reference cycles\n//!\n//! Every object"));
		assert!(crate_docs.lines().all(|line| line == "//!" || (line.starts_with("//! ") && line.len() <= 120)), "{}", crate_docs);
		assert!(crate_docs.contains("//! ```kotlin\n//! class NodePersister : Persist {\n//!     // (`var chainMonitor"));
		assert!(lifetimes_pointer().contains(&format!("\"{}\"", LIFETIMES_SECTION)));
	}
}

#[cfg(test)]
mod readme_tests {
	use super::*;

	#[test]
	fn readme_has_the_crate_level_lifetime_section() {
		// What the generated items' docs point to by its title is in the README under that title,
		// paragraph for paragraph as the generated crate's own docs have it
		let readme = include_str!("../../lightning-uniffi/README.md");
		let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
		let section = readme.split(&format!("\n## {}\n", LIFETIMES_SECTION)).nth(1).expect("the README has no such section");
		let section = flat(section.split("\n## ").next().unwrap());
		for paragraph in LIFETIMES_DOC.iter() {
			assert!(section.contains(&flat(paragraph)), "the README's section lacks: {}", paragraph);
		}
	}
}
