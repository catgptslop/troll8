//! The engine-agnostic layer.
//!
//! Nothing in this crate mentions V8, SpiderMonkey or JavaScriptCore. It is the
//! vocabulary the rest of the project speaks, and the boundary a second engine
//! implementation has to satisfy.

pub mod engine;
pub mod handle;

pub use engine::{CallArgs, Capabilities, Engine, EngineError, Result, World};
pub use handle::{Handle, Scope};

/// What a caller has to be able to do, in one place.
///
/// The point of writing this down separately from [`Engine`] is that the set of
/// operations we *actually need* is much smaller than the surface a general
/// binding would offer, and the gap between the two is where the risk lives.
pub mod api {
	/// What `API_scratchdown.d.ts` currently asks for, and how each piece is
	/// expected to be satisfied. `Support` is honest about the V8 situation
	/// rather than aspirational.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub enum Support {
		/// Works today against the public V8 API.
		Direct,
		/// Possible, but only through internals that are `V8_EXPORT_PRIVATE` or
		/// inline-only, i.e. not reachable by address.
		NeedsInternal,
		/// No engine-independent mechanism exists.
		Unavailable,
	}

	impl Support {
		pub fn describe(self, what: &str) -> String {
			match self {
				Support::Direct => format!("{what}: available"),
				Support::NeedsInternal => format!("{what}: needs v8::internal access, not reachable by address"),
				Support::Unavailable => format!("{what}: no mechanism exists"),
			}
		}
	}

	/// `getHiddenProperty(obj, name)`
	pub const GET_HIDDEN_PROPERTY: Support = Support::Direct;
	/// `setHiddenProperty(obj, name, value)`
	pub const SET_HIDDEN_PROPERTY: Support = Support::Direct;
	/// `getHiddenProperties(obj)`
	///
	/// Reading a private symbol is one call; *listing* which symbols exist is
	/// not something V8 offers at all. Implemented by keeping our own per-isolate
	/// registry of the private symbols we have handed out, which is why this is
	/// `Direct` but only for keys that went through our own API.
	pub const GET_HIDDEN_PROPERTIES: Support = Support::Direct;
	/// `getCaller(fn)` for a strict-mode function
	///
	/// `Function.prototype.caller` throws a poison-pill `TypeError` on strict
	/// functions, and the accessor that implements it is internal. Reachable
	/// alternatives all have gaps: V8 removed `SetIsCallerReportingApi`, and
	/// `CallSite` reflection cannot reach the caller of an already-returned
	/// frame.
	pub const GET_CALLER: Support = Support::NeedsInternal;
	/// getgc-style class lookup / finding instances of a class
	pub const FIND_INSTANCES: Support = Support::NeedsInternal;
	/// iterating every heap object
	pub const ITERATE_HEAP: Support = Support::NeedsInternal;
	/// `getBoundThis(fn)` — the `this` a bound function was created with
	///
	/// Unlike the entries above this needs no private/internal function
	/// address at all: a bound function's `this` is an ordinary field at a
	/// table-driven offset, so it is a pure memory read. What it *does* need
	/// is the per-build layout (`JSBoundFunction::bound_this` offset,
	/// pointer-compression mode, and ideally the `Map::instance_type`
	/// check). Without a table carrying those entries the backend must
	/// report `Unsupported` rather than guess offsets.
	pub const GET_BOUND_THIS: Support = Support::Direct;
}
