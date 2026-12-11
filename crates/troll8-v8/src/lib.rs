//! V8 backend for [`troll8_core::Engine`].
//!
//! # Status: scaffold
//!
//! This crate exists so the workspace has somewhere to put the one
//! implementation the whole project depends on. Operations that need a live
//! isolate still report [`EngineError::NotEntered`] or
//! [`EngineError::Unsupported`] instead of fabricating a handle — but pure
//! heap reads ([`heap`], e.g. bound-function `this`) already work with only
//! a bound table, no calls into the browser required.
//!
//! The honesty is the point. `troll8-core`'s contract says a backend that
//! cannot walk the heap must say so rather than scan memory and hope; this
//! implementation says so for everything until the resolved function pointers
//! (see `troll8-resolve`) are wired up.
//!
//! # Wiring plan (what "real" looks like)
//!
//! 1. Resolve the few dozen V8 entry points at startup through
//!    `troll8_resolve::Chain` (exports, then PDB RVAs, then signatures).
//! 2. Store the resulting `fn` pointers in [`V8Engine`].
//! 3. Replace each `Unsupported` below with the corresponding indirect call,
//!    keeping the per-isolate private-symbol registry for
//!    [`Engine::hidden_properties`] (V8 can read/write private symbols but
//!    cannot enumerate them, so the registry is the enumeration).

use std::collections::BTreeMap;
use std::sync::Mutex;
use troll8_core::{CallArgs, Capabilities, Engine, EngineError, Handle, Result, Scope, World};

pub mod bind;
pub mod heap;

pub use bind::{
	BoundAddresses, HIDDEN_PROPERTY_KEYS, KEY_CONTEXT_ENTER, KEY_CONTEXT_EXIT, KEY_CONTEXT_NEW, KEY_FUNCTION_TEMPLATE_NEW,
	KEY_GET_PRIVATE, KEY_ISOLATE_GET_CURRENT, KEY_OBJECT_GET, KEY_OBJECT_NEW, KEY_OBJECT_SET, KEY_PRIVATE_NEW,
	KEY_SCRIPT_COMPILE, KEY_SCRIPT_RUN, KEY_SET_PRIVATE, KEY_STRING_NEW_FROM_UTF8, KEY_STRING_WRITE_UTF8,
	KEY_TEMPLATE_GET_FUNCTION, KEY_UNDEFINED, KEY_VALUE_TO_STRING, SCRIPT_WORLD_KEYS, bind_to_image, bind_to_module,
	table_from_json,
};
pub use heap::{
	BoundFunctionLayout, KEY_BOUND_FUNCTION_TYPE, KEY_BOUND_THIS_FIELD, KEY_MAP_INSTANCE_TYPE, MapCheck, TaggedValue,
	bound_function_layout, cage_base_for, decompress, read_bound_this,
};

/// V8 backend. Create with [`V8Engine::new`] once per process; the resolved
/// addresses are shared, the [`Scope`]s are per-thread.
pub struct V8Engine {
	/// Private symbols handed out via `set_hidden`, keyed by the JS-facing
	/// name. V8 offers no API to enumerate private symbols on an object, so
	/// this registry *is* the implementation of
	/// [`Engine::hidden_properties`]: only keys that went through our own API
	/// are listed. See `troll8_core::api::GET_HIDDEN_PROPERTIES`.
	registry: Mutex<BTreeMap<String, ()>>,
	/// Addresses resolved at startup via [`bind::bind_to_module`]. `None`
	/// until the injected DLL calls [`V8Engine::set_bound`]; every operation
	/// that needs a real address reports "not wired up" until then.
	bound: Mutex<Option<BoundAddresses>>,
}

impl V8Engine {
	pub fn new() -> Self {
		V8Engine { registry: Mutex::new(BTreeMap::new()), bound: Mutex::new(None) }
	}

	/// Install the addresses resolved by [`bind::bind_to_module`]. Called once
	/// after the DLL loads; replaces any previous table.
	pub fn set_bound(&self, bound: BoundAddresses) {
		*self.bound.lock().expect("V8Engine::bound mutex") = Some(bound);
	}

	/// Raw address for a bound key, if binding happened and the key resolved.
	pub fn address_of(&self, key: &str) -> Option<usize> {
		self.bound.lock().expect("V8Engine::bound mutex").as_ref()?.address_of(key)
	}

	/// Whether every key in the last binding resolved.
	pub fn is_fully_bound(&self) -> bool {
		self.bound.lock().expect("V8Engine::bound mutex").as_ref().is_some_and(|b| b.is_complete())
	}

	/// Read the bound-`this` of a bound function, without entering the isolate.
	///
	/// `function` is the `*mut ()` a live `v8::Local` for the function lives
	/// at (what [`Handle::as_ptr`](troll8_core::Handle::as_ptr) yields); the
	/// return is raw tagged bits (see [`TaggedValue`]), not a `Handle`, so no
	/// scope is needed — turning a heap reference into a live handle still
	/// requires one (future work). `layout` comes from
	/// [`bound_function_layout`] and carries the table's per-build offsets.
	///
	/// # Safety
	///
	/// See [`read_bound_this`]: `function` must point at a live local's
	/// storage. The tag check rejects Smis and the map check (when the table
	/// provides it) rejects non-bound-functions, but a dangling pointer can
	/// still fault.
	pub unsafe fn bound_this_of(&self, function: *mut (), layout: &BoundFunctionLayout) -> Result<TaggedValue> {
		// SAFETY: forwarded contract; this method performs no reads itself.
		unsafe { read_bound_this(function, layout) }
	}

	fn unsupported(what: &'static str, reason: impl Into<String>) -> EngineError {
		EngineError::Unsupported { what, reason: reason.into() }
	}

	fn not_wired(what: &'static str) -> EngineError {
		Self::unsupported(what, "troll8-v8 function pointers are not wired up yet")
	}
}

impl Default for V8Engine {
	fn default() -> Self {
		Self::new()
	}
}

impl Engine for V8Engine {
	fn name(&self) -> &'static str {
		"v8"
	}

	fn version(&self) -> String {
		"unwired".to_string()
	}

	fn capabilities(&self) -> Capabilities {
		Capabilities {
			// `getHiddenProperty` / `setHiddenProperty`: public V8 API.
			hidden_properties: true,
			// Enumeration via our own registry (see field docs).
			hidden_property_enumeration: true,
			// `getCaller` on strict functions: needs `v8::internal`, which is
			// `V8_EXPORT_PRIVATE` or inline-only and not reachable by address.
			caller: false,
			// Heap iteration: no embedder API; must not be faked.
			heap_iteration: false,
			// `eval`: public API once entered; still unwired here.
			eval: true,
			// Wrapping a Rust closure as a JS function: public API.
			function_creation: true,
			// Internal fields / `[[Class]]`: no stable cross-build mechanism.
			internals_access: false,
		}
	}

	fn enter(&self) -> Result<Scope<'_>> {
		// Real implementation: `Isolate::GetCurrent()` plus `HandleScope`,
		// on a thread the host engine already entered. Until the pointers
		// are resolved there is no isolate to enter.
		Err(EngineError::NotEntered)
	}

	fn get_hidden(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<Option<Handle>> {
		Err(Self::not_wired("get_hidden"))
	}

	fn set_hidden(
		&self,
		_scope: &Scope<'_>,
		_object: Handle,
		key: &str,
		_value: Handle,
	) -> Result<Option<Handle>> {
		self.registry.lock().map_err(|e| EngineError::Internal(e.to_string()))?.insert(key.to_string(), ());
		Err(Self::not_wired("set_hidden"))
	}

	fn delete_hidden(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<bool> {
		Err(Self::not_wired("delete_hidden"))
	}

	fn hidden_properties(&self, _scope: &Scope<'_>, _object: Handle) -> Result<BTreeMap<String, Handle>> {
		Err(Self::not_wired("hidden_properties"))
	}

	fn own_keys(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<String>> {
		Err(Self::not_wired("own_keys"))
	}

	fn own_keys_all(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<String>> {
		Err(Self::not_wired("own_keys_all"))
	}

	fn prototype_chain(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<Handle>> {
		Err(Self::not_wired("prototype_chain"))
	}

	fn get_own(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<Option<Handle>> {
		Err(Self::not_wired("get_own"))
	}

	fn class_name(&self, _scope: &Scope<'_>, _object: Handle) -> Result<String> {
		Err(Self::not_wired("class_name"))
	}

	fn call(&self, _scope: &Scope<'_>, _this: Handle, _function: Handle, _args: &[Handle]) -> Result<Handle> {
		Err(Self::not_wired("call"))
	}

	fn construct(&self, _scope: &Scope<'_>, _function: Handle, _args: &[Handle]) -> Result<Handle> {
		Err(Self::not_wired("construct"))
	}

	fn caller_of(&self, _scope: &Scope<'_>, _function: Handle) -> Result<Handle> {
		Err(Self::unsupported("caller_of", troll8_core::api::GET_CALLER.describe("getCaller")))
	}

	fn create_function(
		&self,
		_scope: &Scope<'_>,
		_callback: Box<dyn Fn(&Scope<'_>, &CallArgs) -> Result<Handle> + Send + Sync>,
	) -> Result<Handle> {
		Err(Self::not_wired("create_function"))
	}

	fn eval(&self, _scope: &Scope<'_>, _source: &str) -> Result<Handle> {
		Err(Self::not_wired("eval"))
	}

	fn visit_heap(&self, _scope: &Scope<'_>, _visit: &mut dyn FnMut(Handle)) -> Result<usize> {
		Err(Self::unsupported("visit_heap", troll8_core::api::ITERATE_HEAP.describe("heap iteration")))
	}

	fn collect_garbage(&self, _scope: &Scope<'_>) -> Result<()> {
		Err(Self::unsupported("collect_garbage", "V8_EXPORT_PRIVATE"))
	}

	fn make_undefined(&self, _scope: &Scope<'_>) -> Result<Handle> {
		// `v8::Undefined(isolate)`: real function, needs only the isolate.
		Err(Self::not_wired("make_undefined"))
	}

	fn make_string(&self, _scope: &Scope<'_>, _value: &str) -> Result<Handle> {
		// `v8::String::NewFromUtf8`: real function. Note the NUL/length
		// handling — sources and keys go through here, so this must copy.
		Err(Self::not_wired("make_string"))
	}

	fn coerce_string(&self, _scope: &Scope<'_>, _value: Handle) -> Result<String> {
		// `v8::Value::ToString` (may run user code) plus
		// `v8::String::WriteUtf8` into a scratch buffer. Two resolved calls
		// and one allocation; no scope replication beyond `enter`.
		Err(Self::not_wired("coerce_string"))
	}

	fn make_object(&self, _scope: &Scope<'_>) -> Result<Handle> {
		// `v8::Object::New(isolate)`: real function.
		Err(Self::not_wired("make_object"))
	}

	fn set_prop(&self, _scope: &Scope<'_>, _object: Handle, _key: &str, _value: Handle) -> Result<()> {
		// `v8::Object::Set` with a `NewFromUtf8` key. Accepts the
		// interceptors running (page objects may have setters): a throw
		// becomes `Thrown`, which install treats as fatal — correct, since a
		// world that cannot carry `unsafeWindow` is useless.
		Err(Self::not_wired("set_prop"))
	}

	fn get_prop(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<Option<Handle>> {
		// `v8::Object::Get`: the `MaybeLocal` empty case maps to `None`
		// (absent), exactly like `Handle::from_nullable`.
		Err(Self::not_wired("get_prop"))
	}

	fn create_world(&self, _scope: &Scope<'_>) -> Result<World> {
		// `v8::Context::New(isolate)`: real function. No template, no
		// extensions — the world starts empty and the manager installs
		// exactly `Troll8` + `unsafeWindow`, nothing the page can fingerprint.
		Err(Self::not_wired("create_world"))
	}

	fn eval_in(&self, _scope: &Scope<'_>, _world: &World, _source: &str) -> Result<Handle> {
		// `Context::Enter`, `Script::Compile`, `Script::Run`, `Context::Exit`
		// (exit in a finally-equivalent: a throw must still exit). The
		// completion value is returned in the *calling* scope; the world
		// itself stays valid for the rest of the scope.
		Err(Self::not_wired("eval_in"))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn capabilities_match_api_support_table() {
		let caps = V8Engine::new().capabilities();
		assert!(caps.hidden_properties);
		assert!(caps.hidden_property_enumeration);
		assert!(!caps.caller);
		assert!(!caps.heap_iteration);
		assert_eq!(troll8_core::api::GET_CALLER, troll8_core::api::Support::NeedsInternal);
		assert_eq!(troll8_core::api::ITERATE_HEAP, troll8_core::api::Support::NeedsInternal);
	}

	#[test]
	fn unwired_engine_is_honest() {
		let engine = V8Engine::new();
		assert!(matches!(engine.enter(), Err(EngineError::NotEntered)));
		let scope_result = engine.enter();
		assert!(scope_result.is_err());
	}

	#[test]
	fn bound_addresses_are_visible_through_the_engine() {
		let engine = V8Engine::new();
		assert_eq!(engine.address_of(KEY_SET_PRIVATE), None);
		assert!(!engine.is_fully_bound());
		let mut bound = BoundAddresses::default();
		bound.bindings.insert(
			KEY_SET_PRIVATE.to_string(),
			troll8_resolve::Resolved {
				address: 0x140002000,
				rva: 0x2000,
				kind: troll8_resolve::AddressKind::FunctionEntry,
				provenance: troll8_resolve::Provenance::Pdb,
			},
		);
		engine.set_bound(bound);
		assert_eq!(engine.address_of(KEY_SET_PRIVATE), Some(0x140002000));
		assert!(engine.is_fully_bound());
	}
}
