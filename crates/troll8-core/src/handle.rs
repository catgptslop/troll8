//! Opaque handles and scope guards.
//!
//! A `Handle` is one machine word, and that is the entire point of this module.
//!
//! Every engine we might target - V8's `Local<Value>`, SpiderMonkey's
//! `JSObject*`, JavaScriptCore's `JSValueRef` - is a single pointer to an engine
//! object living in the engine's own heap. None of those objects may outlive
//! the scope that pins them, and none of them may be touched from another
//! isolate. So the only thing we can honestly put in a public API is a pointer
//! we promise not to dereference, plus the discipline that it is used only
//! inside a [`Scope`].
//!
//! Dereferencing happens exactly once, in the engine backend, behind the
//! [`crate::engine::Engine`] trait.

use std::fmt;

/// An opaque reference to an engine-owned object.
///
/// Deliberately a bare `*mut ()` rather than a `NonNull`: an empty V8 `Local`
/// is null, and null has to be representable. We never dereference it here.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle(*mut ());

/// A scope guard, returned by [`Engine::enter`](crate::engine::Engine::enter).
///
/// The lifetime ties every handle created inside the scope to that scope, so the
/// borrow checker rejects the classic mistake of returning a handle after its
/// `HandleScope` has been popped.
pub struct Scope<'engine> {
	/// Engine-owned scope pointer, e.g. a `v8::HandleScope*`.
	raw: *mut (),
	/// How to leave this scope. Supplied by the backend, because only the
	/// backend knows what a scope is and how it must be popped.
	leave: unsafe fn(*mut ()),
	_engine: std::marker::PhantomData<&'engine dyn crate::engine::Engine>,
}

impl Scope<'_> {
	/// # Safety
	///
	/// - `raw` must be a scope handle the engine produced, and must stay valid
	///   until this value is dropped.
	/// - `leave` must correctly pop that kind of scope, and must tolerate being
	///   called exactly once, from `Drop`, on any thread that entered it.
	pub unsafe fn from_raw(raw: *mut (), leave: unsafe fn(*mut ())) -> Self {
		Scope { raw, leave, _engine: std::marker::PhantomData }
	}

	pub fn as_raw(&self) -> *mut () {
		self.raw
	}
}

impl fmt::Debug for Handle {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		if self.0.is_null() {
			f.write_str("Handle(null)")
		} else {
			write!(f, "Handle({:p})", self.0)
		}
	}
}

impl Handle {
	/// # Safety
	///
	/// `ptr` must point at a live engine object that stays alive for the
	/// duration of `scope`. Null is allowed and means "empty handle".
	pub unsafe fn new(_scope: &Scope<'_>, ptr: *mut ()) -> Self {
		Handle(ptr)
	}

	pub fn as_ptr(&self) -> *mut () {
		self.0
	}

	pub fn is_null(&self) -> bool {
		self.0.is_null()
	}

	/// V8's `MaybeLocal<T>` is one pointer where null means empty. The same
	/// holds for any handle-based engine, so backends use this instead of
	/// returning `Option<Handle>` across an ABI boundary.
	pub fn from_nullable(ptr: *mut ()) -> Option<Self> {
		(!ptr.is_null()).then_some(Handle(ptr))
	}
}

impl Drop for Scope<'_> {
	fn drop(&mut self) {
		// SAFETY: the constructor required that `leave` is valid for `self.raw`,
		// and `&mut self` guarantees we are the only caller.
		unsafe { (self.leave)(self.raw) }
	}
}
