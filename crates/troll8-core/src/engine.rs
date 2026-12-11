//! The engine-agnostic API.
//!
//! This trait is the whole point of the project: everything a caller needs is
//! expressed in terms of *what it wants to do to a JS value*, never in terms of
//! V8. Adding JavaScriptCore or SpiderMonkey later means writing one
//! implementation of this trait, not touching anything above it.
//!
//! # Design rules this trait follows
//!
//! 1. **No engine types in signatures.** Only [`Handle`], `&str`, and plain
//!    data. A `Local<Value>` appearing in a signature would leak the abstraction
//!    and make the second backend impossible.
//! 2. **Scopes are borrowed, not owned.** Every operation takes `&Scope`; you
//!    cannot obtain a handle without one, so the compiler enforces the handle
//!    scope discipline that V8 would otherwise only document.
//! 3. **Capability is data, not a panic.** [`Capabilities`] lets a backend say
//!    "no heap iteration here" so the JS layer can degrade with a message
//!    instead of aborting a game.
//! 4. **Threading is explicit.** Isolate-scoped engines (all three of ours) get
//!    a scope from one thread and must not use it from another; `Scope` is not
//!    `Send`, which is how that rule is carried.
//! 5. **Worlds are scope-bound in v1.** A [`World`] (fresh context for script
//!    execution) is only valid inside the scope that created it. Everything a
//!    script install needs — create world, expose `unsafeWindow`, install the
//!    API object, run sources — happens inside one scope, so nothing has to
//!    outlive it. Persistent worlds across triggers await hook-based entry.

use crate::handle::{Handle, Scope};
use std::collections::BTreeMap;

/// What a backend can and cannot do.
///
/// A `u32` rather than a bitflags dependency: these are read from JS to decide
/// which parts of the API to expose at all, so the set is deliberately small
/// and stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
	/// Store values on objects without JS being able to see them.
	pub hidden_properties: bool,
	/// Enumerate an object's hidden properties. Note this is *not* implied by
	/// `hidden_properties`: V8's private symbols can be written and read but
	/// there is no API to enumerate which symbols exist, so an implementation
	/// has to keep its own registry (see `troll8-v8`).
	pub hidden_property_enumeration: bool,
	/// Retrieve the caller of a function regardless of strict mode.
	pub caller: bool,
	/// Walk every live object in the engine heap.
	pub heap_iteration: bool,
	/// Compile and run a string of source.
	pub eval: bool,
	/// Hand a native function to JS.
	pub function_creation: bool,
	/// Access properties the engine would normally hide (internal fields,
	/// `[[Class]]`, and so on).
	pub internals_access: bool,
}

impl Capabilities {
	/// Names of the capabilities that are off, for logging and for the
	/// `Troll8.capabilities` diagnostic.
	pub fn missing(&self) -> Vec<&'static str> {
		let mut out = Vec::new();
		let mut push = |on: bool, name: &'static str| {
			if !on {
				out.push(name);
			}
		};
		push(self.hidden_properties, "hidden_properties");
		push(self.hidden_property_enumeration, "hidden_property_enumeration");
		push(self.caller, "caller");
		push(self.heap_iteration, "heap_iteration");
		push(self.eval, "eval");
		push(self.function_creation, "function_creation");
		push(self.internals_access, "internals_access");
		out
	}
}

/// What went wrong, in terms the JS layer can turn into an exception message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
	/// The engine is not entered on this thread, or there is no current isolate.
	NotEntered,
	/// A required capability is unavailable on this engine/build.
	Unsupported { what: &'static str, reason: String },
	/// The handle was not of the type the operation requires.
	TypeMismatch { expected: &'static str },
	/// The engine threw. The message is already formatted.
	Thrown { message: String },
	/// A resolved address was missing or untrustworthy.
	Resolve { key: String, message: String },
	/// Anything the backend could not classify.
	Internal(String),
}

impl std::fmt::Display for EngineError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			EngineError::NotEntered => f.write_str("engine is not entered on this thread"),
			EngineError::Unsupported { what, reason } => write!(f, "{what} unsupported: {reason}"),
			EngineError::TypeMismatch { expected } => write!(f, "expected {expected}"),
			EngineError::Thrown { message } => f.write_str(message),
			EngineError::Resolve { key, message } => write!(f, "could not resolve {key}: {message}"),
			EngineError::Internal(m) => f.write_str(m),
		}
	}
}

impl std::error::Error for EngineError {}

pub type Result<T> = std::result::Result<T, EngineError>;

/// An engine-agnostic binding layer.
///
/// Implemented by `troll8_v8::V8Engine`. Every method takes `&Scope`; see
/// [`crate::handle`] for why that matters.
pub trait Engine: Send + Sync {
	/// Short name for diagnostics: `"v8"`, `"jsc"`, `"sm"`.
	fn name(&self) -> &'static str;

	/// Engine build string, e.g. V8's `version`.
	fn version(&self) -> String;

	fn capabilities(&self) -> Capabilities;

	/// Enter the engine and open a handle scope.
	///
	/// On V8 this is `Isolate::GetCurrent()` plus `HandleScope`. It is not a
	/// no-op: the thread must already be running inside the host engine, because
	/// there is no isolate for us to enter *into* - the browser owns it.
	fn enter(&self) -> Result<Scope<'_>>;

	// --- hidden storage -------------------------------------------------

	/// Read a hidden value.
	fn get_hidden(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<Option<Handle>>;

	/// Write a hidden value, returning the previous one if any.
	fn set_hidden(&self, scope: &Scope<'_>, object: Handle, key: &str, value: Handle) -> Result<Option<Handle>>;

	/// Remove a hidden value.
	fn delete_hidden(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<bool>;

	/// All hidden values on an object, in insertion order.
	fn hidden_properties(&self, scope: &Scope<'_>, object: Handle) -> Result<BTreeMap<String, Handle>>;

	// --- reflection ------------------------------------------------------

	/// Own enumerable string keys, i.e. what `Object.keys` would return.
	fn own_keys(&self, scope: &Scope<'_>, object: Handle) -> Result<Vec<String>>;

	/// All own keys including non-enumerable ones, with symbols rendered as
	/// descriptions. This is the "find the hidden stuff" primitive, and it is
	/// also how `getgc`-style tooling enumerates objects.
	fn own_keys_all(&self, scope: &Scope<'_>, object: Handle) -> Result<Vec<String>>;

	/// Prototype chain, innermost first.
	fn prototype_chain(&self, scope: &Scope<'_>, object: Handle) -> Result<Vec<Handle>>;

	/// Read an own property without consulting the prototype chain.
	fn get_own(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<Option<Handle>>;

	/// Class name as V8 reports it (`Array`, `Object`, ...), or the engine's
	/// equivalent.
	fn class_name(&self, scope: &Scope<'_>, object: Handle) -> Result<String>;

	// --- functions --------------------------------------------------------

	/// Call a function value.
	fn call(
		&self,
		scope: &Scope<'_>,
		this: Handle,
		function: Handle,
		args: &[Handle],
	) -> Result<Handle>;

	/// Construct with `new`.
	fn construct(&self, scope: &Scope<'_>, function: Handle, args: &[Handle]) -> Result<Handle>;

	/// The caller of `function`, ignoring strict-mode restrictions.
	///
	/// Engines differ sharply here and most refuse outright, which is why this
	/// reports [`EngineError::Unsupported`] rather than pretending.
	fn caller_of(&self, scope: &Scope<'_>, function: Handle) -> Result<Handle>;

	/// Wrap a Rust closure as a JS-callable function and return the value that
	/// can be handed to JS.
	///
	/// The closure runs with whatever scope the engine is currently in; it
	/// must use [`CallArgs::scope`] for any further engine calls. Returning
	/// `Err` surfaces to script as a thrown `TypeError` carrying the
	/// [`EngineError`] display text.
	fn create_function(
		&self,
		scope: &Scope<'_>,
		callback: Box<dyn Fn(&Scope<'_>, &CallArgs) -> Result<Handle> + Send + Sync>,
	) -> Result<Handle>;

	// --- execution --------------------------------------------------------

	/// Compile and run source, returning the completion value.
	///
	/// This is how the native layer installs its own API object on the page's
	/// context, so it is part of the trait rather than a bolt-on.
	fn eval(&self, scope: &Scope<'_>, source: &str) -> Result<Handle>;

	// --- heap -------------------------------------------------------------

	/// Invoke `visit` for every live heap object.
	///
	/// The only way this can be honest is if the engine offers a way to walk its
	/// heap. V8 does not, for embedders; see `docs/design.md`. A backend that
	/// cannot do it must report `Unsupported` and must *not* walk memory and
	/// hope.
	fn visit_heap(&self, scope: &Scope<'_>, visit: &mut dyn FnMut(Handle)) -> Result<usize>;

	/// Force a collection, so that a subsequent `visit_heap` sees live objects.
	fn collect_garbage(&self, scope: &Scope<'_>) -> Result<()>;

	// --- values ---------------------------------------------------------

	/// The engine's `undefined` value.
	fn make_undefined(&self, scope: &Scope<'_>) -> Result<Handle>;

	/// A string value. Used for sources, property keys, and API results.
	fn make_string(&self, scope: &Scope<'_>, value: &str) -> Result<Handle>;

	/// `String(value)` semantics: coerce to text, running user code
	/// (`toString`) if needed. A throw becomes [`EngineError::Thrown`].
	fn coerce_string(&self, scope: &Scope<'_>, value: Handle) -> Result<String>;

	/// A fresh ordinary object (`{}`).
	fn make_object(&self, scope: &Scope<'_>) -> Result<Handle>;

	/// `object[key] = value` with a string key. Needed to install API objects
	/// (`Troll8`, `unsafeWindow`) on a world's global.
	fn set_prop(&self, scope: &Scope<'_>, object: Handle, key: &str, value: Handle) -> Result<()>;

	/// `object[key]` with a string key, or `None` when absent. Besides reading
	/// script results this is how an install stays idempotent (skip objects
	/// that are already present).
	fn get_prop(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<Option<Handle>>;

	// --- worlds ----------------------------------------------------------

	/// Create an isolated script world: a fresh context whose global the page
	/// can never reach. Scripts run here; the page's `window` is exposed
	/// inside it under a caller-chosen name (`unsafeWindow` by convention)
	/// via [`Engine::set_prop`].
	///
	/// The returned [`World`] is valid only inside `scope` (see design rule
	/// 5): create, expose, install, and run in one scope.
	fn create_world(&self, scope: &Scope<'_>) -> Result<World>;

	/// Compile and run `source` with the world's global as the global scope,
	/// returning the completion value. A throw becomes
	/// [`EngineError::Thrown`] with the engine-formatted message.
	fn eval_in(&self, scope: &Scope<'_>, world: &World, source: &str) -> Result<Handle>;
}

/// Arguments handed to a native callback.
///
/// Deliberately not an iterator of handles with a length field: the count comes
/// from the engine, and trusting it is how you read past the end of an
/// argument array.
pub struct CallArgs<'a> {
	scope: &'a Scope<'a>,
	/// Raw argument array as the engine passed it. Null-terminated by engine
	/// convention for several engines (V8's `argv[i] == nullptr` ends the list).
	argv: *const *mut (),
	len: usize,
	/// Receives the engine handle, so a callback can return `this`.
	this: Handle,
}

impl<'a> CallArgs<'a> {
	/// # Safety
	///
	/// `argv` must be valid for `len` reads, or be null-terminated before
	/// `len` entries.
	pub unsafe fn new(scope: &'a Scope<'a>, argv: *const *mut (), len: usize, this: Handle) -> Self {
		CallArgs { scope, argv, len, this }
	}

	pub fn this(&self) -> Handle {
		self.this
	}

	pub fn len(&self) -> usize {
		self.len
	}

	pub fn is_empty(&self) -> bool {
		self.len == 0
	}

	pub fn get(&self, index: usize) -> Option<Handle> {
		if index >= self.len {
			return None;
		}
		// SAFETY: constructor contract.
		let ptr = unsafe { *self.argv.add(index) };
		Handle::from_nullable(ptr)
	}

	/// The scope the callback runs in. Needed to create handles, and to call back
	/// into the engine from inside a native function.
	pub fn scope(&self) -> &Scope<'a> {
		self.scope
	}
}

/// An isolated script world: the global of a fresh context the page cannot
/// reach.
///
/// Obtained from [`Engine::create_world`]. Scope-bound like [`Handle`]: in v1
/// the world is only valid inside the scope that created it, so a whole
/// install (create world, expose `unsafeWindow`, install the API object, run
/// scripts) happens in one scope and nothing has to outlive it.
#[derive(Clone, Copy, Debug)]
pub struct World {
	global: Handle,
}

impl World {
	/// The world's global object. Expose values on it with
	/// [`Engine::set_prop`] (`unsafeWindow`, `Troll8`, ...).
	pub fn global(&self) -> Handle {
		self.global
	}

	/// Wrap an engine-produced world global. Backends call this from
	/// `create_world`; anything else must not construct worlds.
	pub fn from_global(global: Handle) -> Self {
		World { global }
	}
}
