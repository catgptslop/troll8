//! Turning a loaded browser module into the addresses [`V8Engine`] calls.
//!
//! The resolve half (`troll8-resolve`) knows *how* to locate an address; this
//! module knows *which* addresses V8 needs. [`bind_to_image`] is the testable
//! core (pure: image bytes + table + key list in, addresses out).
//! [`bind_to_module`] is the thin loader wrapper used inside the injected
//! process. Nothing here transmutes an address into a function pointer yet:
//! that happens per-operation once each signature is confirmed against the
//! PDB, and each call site keeps its own `unsafe` block with the provenience.

use std::collections::BTreeMap;
use troll8_core::{EngineError, Result};
use troll8_resolve::{Chain, ModuleIdentity, Resolved, ResolverCtx, SymbolTable};

/// `v8::Isolate::GetCurrent`. Entry point for everything: without the isolate
/// no scope can be entered.
pub const KEY_ISOLATE_GET_CURRENT: &str = "v8::Isolate::GetCurrent";
/// `v8::Object::SetPrivate`. Backs `Engine::set_hidden`.
pub const KEY_SET_PRIVATE: &str = "v8::Object::SetPrivate";
/// `v8::Object::GetPrivate`. Backs `Engine::get_hidden`.
pub const KEY_GET_PRIVATE: &str = "v8::Object::GetPrivate";
/// `v8::Private::New`. Creates the private symbol for a hidden-property name.
pub const KEY_PRIVATE_NEW: &str = "v8::Private::New";

/// Minimum key set for the hidden-properties path (`getHiddenProperty` /
/// `setHiddenProperty`). These are the demangled names `xtask-pdb` must emit
/// into the table; everything else degrades to `Unsupported` without them.
pub const HIDDEN_PROPERTY_KEYS: &[&str] =
	&[KEY_ISOLATE_GET_CURRENT, KEY_SET_PRIVATE, KEY_GET_PRIVATE, KEY_PRIVATE_NEW];

/// `v8::Undefined(isolate)`. Backs `Engine::make_undefined`.
pub const KEY_UNDEFINED: &str = "v8::Undefined";
/// `v8::String::NewFromUtf8`. Backs `Engine::make_string`.
pub const KEY_STRING_NEW_FROM_UTF8: &str = "v8::String::NewFromUtf8";
/// `v8::Value::ToString`. Backs `Engine::coerce_string` (plus
/// [`KEY_STRING_WRITE_UTF8`] to read the bytes out).
pub const KEY_VALUE_TO_STRING: &str = "v8::Value::ToString";
/// `v8::String::WriteUtf8`. Reads coerced text into a Rust buffer.
/// (`v8::String::Utf8Value` is a stack helper, inline-only — unreachable by
/// address, so the out-of-line `WriteUtf8` overload is the one to resolve.)
pub const KEY_STRING_WRITE_UTF8: &str = "v8::String::WriteUtf8";
/// `v8::Object::New`. Backs `Engine::make_object` (and the `Troll8` object).
pub const KEY_OBJECT_NEW: &str = "v8::Object::New";
/// `v8::Object::Set`. Backs `Engine::set_prop` (`unsafeWindow`, API install).
pub const KEY_OBJECT_SET: &str = "v8::Object::Set";
/// `v8::Object::Get`. Backs `Engine::get_prop` (idempotent installs).
pub const KEY_OBJECT_GET: &str = "v8::Object::Get";
/// `v8::Context::New`. Backs `Engine::create_world` (the isolated global).
pub const KEY_CONTEXT_NEW: &str = "v8::Context::New";
/// `v8::Context::Enter` / `v8::Context::Exit`. Backs `Engine::eval_in` —
/// both are real out-of-line API functions.
pub const KEY_CONTEXT_ENTER: &str = "v8::Context::Enter";
pub const KEY_CONTEXT_EXIT: &str = "v8::Context::Exit";
/// `v8::Script::Compile` + `v8::Script::Run`. Backs `Engine::eval_in`.
pub const KEY_SCRIPT_COMPILE: &str = "v8::Script::Compile";
pub const KEY_SCRIPT_RUN: &str = "v8::Script::Run";
/// `v8::FunctionTemplate::New` + `GetFunction`. Backs
/// `Engine::create_function`; the callback itself is our own code (no
/// resolution needed for the trampoline, only for the template machinery).
pub const KEY_FUNCTION_TEMPLATE_NEW: &str = "v8::FunctionTemplate::New";
pub const KEY_TEMPLATE_GET_FUNCTION: &str = "v8::FunctionTemplate::GetFunction";

/// Every function the script world needs bound: hidden properties plus
/// values, objects, contexts, and compilation. Pass to
/// [`bind_to_module`] at init; anything still missing degrades the matching
/// `Engine` op to `Unsupported` instead of crashing.
pub const SCRIPT_WORLD_KEYS: &[&str] = &[
	KEY_ISOLATE_GET_CURRENT,
	KEY_SET_PRIVATE,
	KEY_GET_PRIVATE,
	KEY_PRIVATE_NEW,
	KEY_UNDEFINED,
	KEY_STRING_NEW_FROM_UTF8,
	KEY_VALUE_TO_STRING,
	KEY_STRING_WRITE_UTF8,
	KEY_OBJECT_NEW,
	KEY_OBJECT_SET,
	KEY_OBJECT_GET,
	KEY_CONTEXT_NEW,
	KEY_CONTEXT_ENTER,
	KEY_CONTEXT_EXIT,
	KEY_SCRIPT_COMPILE,
	KEY_SCRIPT_RUN,
	KEY_FUNCTION_TEMPLATE_NEW,
	KEY_TEMPLATE_GET_FUNCTION,
];

/// Resolved addresses for one loaded module, plus what is still missing.
///
/// Partial success is normal: one unavailable capability must not cost the
/// other twenty, so [`bind_to_image`] keeps both sides and the caller decides
/// which missing keys are fatal (see [`BoundAddresses::is_complete`]).
#[derive(Debug, Clone, Default)]
pub struct BoundAddresses {
	/// Bare module name as loaded, e.g. `chrome.dll`.
	pub module_name: String,
	/// Load address of the module in this process.
	pub base: usize,
	/// Keys that resolved, with the winning address.
	pub bindings: BTreeMap<String, Resolved>,
	/// Which resolver answered each key (`export`, `pdb-rva`, `signature`).
	pub via: BTreeMap<String, &'static str>,
	/// Keys that did not resolve, with the reason.
	pub missing: BTreeMap<String, String>,
}

impl BoundAddresses {
	pub fn address_of(&self, key: &str) -> Option<usize> {
		self.bindings.get(key).map(|r| r.address)
	}

	pub fn is_complete(&self) -> bool {
		self.missing.is_empty()
	}

	pub fn missing_keys(&self) -> Vec<&str> {
		self.missing.keys().map(String::as_str).collect()
	}
}

/// Resolve `keys` against an already-parsed image and table.
///
/// `actual` is the identity of the module *as it is now* (from
/// [`ModuleIdentity::from_image`]); the table carries the identity it was
/// generated from, and PDB-backed entries refuse a mismatched build.
pub fn bind_to_image(
	module_name: &str,
	base: usize,
	image: &troll8_resolve::pe::Image<'_>,
	table: &SymbolTable,
	actual: &ModuleIdentity,
	keys: &[&str],
) -> BoundAddresses {
	let ctx = ResolverCtx { image, table, base, actual };
	let chain = Chain::new();
	let (ok, errs) = chain.bind_all(keys, &ctx);
	let mut out = BoundAddresses { module_name: module_name.to_string(), base, ..BoundAddresses::default() };
	for (key, bound) in ok {
		out.via.insert(key.clone(), bound.via);
		out.bindings.insert(key, bound.resolved);
	}
	for (key, err) in errs {
		out.missing.insert(key, err.to_string());
	}
	out
}

/// Parse a [`SymbolTable`] from JSON, mapping failures to [`EngineError`].
pub fn table_from_json(text: &str) -> Result<SymbolTable> {
	SymbolTable::from_json(text)
		.map_err(|e| EngineError::Resolve { key: "table".to_string(), message: e.to_string() })
}

/// Resolve `keys` against a module that is already loaded in this process.
///
/// The table JSON comes from `xtask-pdb` (embedded at build time or shipped
/// alongside the DLL). Returns partial success; check
/// [`BoundAddresses::missing`] for what did not resolve.
#[cfg(windows)]
pub fn bind_to_module(module_name: &'static str, table_json: &str, keys: &[&str]) -> Result<BoundAddresses> {
	let table = table_from_json(table_json)?;
	let module = troll8_resolve::Module::load(module_name)
		.map_err(|e| EngineError::Resolve { key: format!("module {module_name}"), message: e.to_string() })?;
	let image = module
		.image()
		.map_err(|e| EngineError::Resolve { key: module_name.to_string(), message: e.to_string() })?;
	let actual = ModuleIdentity::from_image(module_name, &image);
	Ok(bind_to_image(module_name, module.base, &image, &table, &actual, keys))
}

/// Non-Windows builds cannot load PE modules; binding is unsupported there.
#[cfg(not(windows))]
pub fn bind_to_module(_module_name: &'static str, _table_json: &str, _keys: &[&str]) -> Result<BoundAddresses> {
	Err(EngineError::Unsupported { what: "bind_to_module", reason: "Windows only".to_string() })
}

#[cfg(test)]
mod tests {
	use super::*;

	fn resolved_at(address: usize) -> Resolved {
		Resolved {
			address,
			rva: 0x2000,
			kind: troll8_resolve::AddressKind::FunctionEntry,
			provenance: troll8_resolve::Provenance::Pdb,
		}
	}

	#[test]
	fn address_lookup_and_completeness() {
		let mut bound = BoundAddresses::default();
		assert!(bound.is_complete());
		assert_eq!(bound.address_of(KEY_SET_PRIVATE), None);
		bound.bindings.insert(KEY_SET_PRIVATE.to_string(), resolved_at(0x140002000));
		bound.via.insert(KEY_SET_PRIVATE.to_string(), "pdb-rva");
		assert_eq!(bound.address_of(KEY_SET_PRIVATE), Some(0x140002000));
		assert!(bound.is_complete());
		bound.missing.insert(KEY_GET_PRIVATE.to_string(), "symbol `v8::Object::GetPrivate` not found".to_string());
		assert!(!bound.is_complete());
		assert_eq!(bound.missing_keys(), vec![KEY_GET_PRIVATE]);
	}

	#[test]
	fn malformed_table_json_is_a_resolve_error() {
		let err = table_from_json("{ not json").unwrap_err();
		assert!(matches!(err, EngineError::Resolve { .. }), "{err:?}");
	}
}
