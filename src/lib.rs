//! Injected DLL: process-wide [`V8Engine`] plus a minimal C FFI.
//!
//! # Loader-lock discipline
//!
//! `DllMain` does nothing except return `TRUE`. No binding, no allocation,
//! no `LoadLibrary`: running real work under the loader lock is how injected
//! DLLs deadlock the host process. The injector will call a `troll8_init`
//! export after the load completes; that is where [`bind_to_module`] will run.
//!
//! [`V8Engine`]: troll8_v8::V8Engine
//! [`bind_to_module`]: troll8_v8::bind_to_module

use std::sync::OnceLock;
use troll8_core::Engine;

#[cfg(windows)]
pub mod veh;
#[cfg(windows)]
pub use veh::{troll8_add_veh, troll8_arm_watch, troll8_disarm_watch, troll8_isolate, troll8_remove_veh, troll8_watch_isolate};

static ENGINE: OnceLock<troll8_v8::V8Engine> = OnceLock::new();

/// Process-wide engine instance, created on first use.
pub fn engine() -> &'static troll8_v8::V8Engine {
	ENGINE.get_or_init(troll8_v8::V8Engine::new)
}

/// The engine's capabilities as JSON, e.g.
/// `{"hidden_properties":true,"caller":false,...}`.
///
/// Built by hand rather than derived: [`Capabilities`] is a stable handful
/// of bools, and keeping `troll8-core` free of `serde` is worth six lines.
///
/// [`Capabilities`]: troll8_core::Capabilities
pub fn capabilities_json() -> String {
	let c = engine().capabilities();
	format!(
		"{{\"hidden_properties\":{},\"hidden_property_enumeration\":{},\"caller\":{},\"heap_iteration\":{},\"eval\":{},\"function_creation\":{},\"internals_access\":{}}}",
		c.hidden_properties,
		c.hidden_property_enumeration,
		c.caller,
		c.heap_iteration,
		c.eval,
		c.function_creation,
		c.internals_access,
	)
}

/// Liveness probe for manually mapped modules: returns 1, unconditionally.
///
/// A mapped module has no loader entry, so nothing can link against it or
/// enumerate it — this export exists so an injector can prove code inside
/// the module actually executes, by starting a remote thread here and
/// reading the exit code. It needs no isolate, no table, and no arguments,
/// which is exactly why it works before anything else does.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_ping() -> u64 {
	1
}

/// Write [`capabilities_json`] into the caller's buffer.
///
/// Returns the full JSON length in bytes, always. If that exceeds `out_len`
/// the output was truncated; if `out` is null nothing is written and the
/// return value is the size to allocate. No NUL terminator is added.
///
/// # Safety
///
/// - `out` must be valid for `out_len` byte writes, or null (query mode).
/// - The pointed-to memory must not be accessed concurrently while this runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn troll8_capabilities(out: *mut u8, out_len: usize) -> usize {
	let json = capabilities_json();
	let bytes = json.as_bytes();
	if out.is_null() {
		return bytes.len();
	}
	let n = bytes.len().min(out_len);
	// SAFETY: caller guarantees `out` is valid for `out_len` writes and `n <= out_len`.
	unsafe {
		std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
	}
	bytes.len()
}

/// Minimal `DllMain`: acknowledge the attach/detach and do nothing else.
///
/// Returning `FALSE` here would fail the load; doing real work here would
/// risk the loader lock. Binding happens in a future `troll8_init` export,
/// invoked by the injector once loading has completed.
///
/// # Safety
///
/// Called by the Windows loader with a valid module handle; `reason` is a
/// `DLL_*` code. The body performs no reads or writes, so there are no
/// additional caller obligations.
#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
	_module: *mut core::ffi::c_void,
	reason: u32,
	_reserved: *mut core::ffi::c_void,
) -> i32 {
	const DLL_PROCESS_ATTACH: u32 = 1;
	let _ = reason == DLL_PROCESS_ATTACH;
	1 // TRUE: load accepted
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn capabilities_json_reports_v8_support_table() {
		let json = capabilities_json();
		assert!(json.contains("\"hidden_properties\":true"), "{json}");
		assert!(json.contains("\"hidden_property_enumeration\":true"), "{json}");
		assert!(json.contains("\"caller\":false"), "{json}");
		assert!(json.contains("\"heap_iteration\":false"), "{json}");
	}

	#[test]
	fn capabilities_export_round_trips_through_a_buffer() {
		let needed = unsafe { troll8_capabilities(std::ptr::null_mut(), 0) };
		assert!(needed > 0);
		let mut buf = vec![0u8; needed];
		// SAFETY: `buf` is valid for `needed` writes and unshared.
		let reported = unsafe { troll8_capabilities(buf.as_mut_ptr(), buf.len()) };
		assert_eq!(reported, needed);
		assert_eq!(buf, capabilities_json().as_bytes());
	}
}
