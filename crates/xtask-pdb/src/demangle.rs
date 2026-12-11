//! MSVC decorated names to qualified names, via dbghelp.
//!
//! The PDB's publics are decorated (`?GetCurrent@Isolate@v8@@...`). Matching
//! runs on demangled text, so extraction needs the real demangler —
//! `UnDecorateSymbolName` from the inbox dbghelp.dll, hand-declared like the
//! rest of this project's Windows FFI. Non-Windows builds keep decorated
//! names (extraction of Windows browser PDBs happens on Windows anyway).

/// Calling-convention markers separating the return type from the qualified
/// name in `UNDNAME_COMPLETE` output.
const CONV_MARKERS: &[&str] =
	&[" __cdecl ", " __stdcall ", " __fastcall ", " __thiscall ", " __vectorcall "];

/// `v8::Isolate::GetCurrent` out of
/// `public: static class v8::Isolate * __cdecl v8::Isolate::GetCurrent(void)`.
/// Returns `None` for data and anything without a recognisable shape.
pub fn qualified_name(demangled: &str) -> Option<String> {
	let mut text = demangled.trim();
	for prefix in ["public: ", "private: ", "protected: "] {
		if let Some(rest) = text.strip_prefix(prefix) {
			text = rest.trim_start();
			break;
		}
	}
	text = text.strip_prefix("static ").map(str::trim_start).unwrap_or(text);
	for marker in CONV_MARKERS {
		if let Some((_, rest)) = text.split_once(marker) {
			let name = rest.split('(').next()?.trim();
			if name.contains("::") {
				return Some(name.to_string());
			}
			return None;
		}
	}
	None
}

/// Full demangle of one decorated name, or `None` when unavailable.
pub fn undecorate(decorated: &str) -> Option<String> {
	#[cfg(windows)]
	{
		undecorate_dbghelp(decorated)
	}
	#[cfg(not(windows))]
	{
		let _ = decorated;
		None
	}
}

#[cfg(windows)]
fn undecorate_dbghelp(decorated: &str) -> Option<String> {
	use std::ffi::CString;
	use std::sync::OnceLock;

	type UndecorateFn = unsafe extern "system" fn(*const u8, *mut u8, u32, u32) -> u32;

	static CACHED: OnceLock<Option<UndecorateFn>> = OnceLock::new();
	let resolved = CACHED.get_or_init(|| {
		// SAFETY: loads a system DLL and reads one export address; the
		// pointer is only ever called with valid buffers below.
		unsafe {
			let lib = load_library("dbghelp.dll")?;
			let proc = get_proc(lib, "UnDecorateSymbolName")?;
			Some(std::mem::transmute::<*mut core::ffi::c_void, UndecorateFn>(proc))
		}
	});
	let undecorate = (*resolved)?;

	let input = CString::new(decorated).ok()?;
	let mut output = vec![0u8; 8192];
	// SAFETY: `input` is NUL-terminated and outlives the call; `output` is a
	// writable 8 KiB buffer whose length is passed explicitly. UNDNAME_COMPLETE
	// (flags 0) requests the full form the normaliser expects.
	let len = unsafe { undecorate(input.as_ptr() as *const u8, output.as_mut_ptr(), output.len() as u32, 0) };
	if len == 0 {
		return None;
	}
	let end = output.iter().position(|&c| c == 0).unwrap_or(output.len());
	String::from_utf8(output[..end].to_vec()).ok()
}

#[cfg(windows)]
unsafe fn load_library(name: &str) -> Option<*mut core::ffi::c_void> {
	unsafe extern "system" {
		fn LoadLibraryA(name: *const u8) -> *mut core::ffi::c_void;
	}
	let name = std::ffi::CString::new(name).ok()?;
	// SAFETY: system DLL load by ASCII name; no observable side effects.
	let handle = unsafe { LoadLibraryA(name.as_ptr() as *const u8) };
	(!handle.is_null()).then_some(handle)
}

#[cfg(windows)]
unsafe fn get_proc(lib: *mut core::ffi::c_void, name: &str) -> Option<*mut core::ffi::c_void> {
	unsafe extern "system" {
		fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
	}
	let name = std::ffi::CString::new(name).ok()?;
	// SAFETY: reads one export address from a loaded system DLL.
	let proc = unsafe { GetProcAddress(lib, name.as_ptr() as *const u8) };
	(!proc.is_null()).then_some(proc)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn normaliser_extracts_qualified_names() {
		assert_eq!(
			qualified_name("public: static class v8::Isolate * __cdecl v8::Isolate::GetCurrent(void)"),
			Some("v8::Isolate::GetCurrent".to_string())
		);
		assert_eq!(
			qualified_name("public: struct v8::Maybe<bool> __thiscall v8::Object::Set(class v8::Local<class v8::Context>, class v8::Local<class v8::Value>, class v8::Local<class v8::Value>)"),
			Some("v8::Object::Set".to_string())
		);
		assert_eq!(qualified_name("private: static int foo"), None);
		assert_eq!(qualified_name("int * some_global"), None);
		assert_eq!(qualified_name(""), None);
	}

	#[cfg(windows)]
	#[test]
	fn dbghelp_round_trips_a_known_name() {
		let demangled = undecorate("?GetCurrent@Isolate@v8@@SAPEAV12@XZ").expect("dbghelp demangles");
		assert_eq!(qualified_name(&demangled).as_deref(), Some("v8::Isolate::GetCurrent"));
	}
}
