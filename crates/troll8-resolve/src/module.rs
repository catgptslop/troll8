//! Locating a module that is *already loaded in this process*.
//!
//! The interesting property here is that we never need the file. Given only a
//! module name we read the headers out of our own address space, which means
//! this works identically whether the module was loaded by the loader before us
//! or by us, and cannot be defeated by the file on disk having been replaced.

use crate::error::{Error, Result};

/// A loaded module: where it is, and how big its image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Module {
	pub name: &'static str,
	pub base: usize,
	pub size_of_image: u32,
}

#[cfg(windows)]
mod imp {
	use super::{Error, Module, Result};
	use crate::pe::{Image, ImageKind};

	// Declared by hand rather than pulled from a bindings crate: this is a
	// handful of functions and we only ever call them on our own process.
	unsafe extern "system" {
		fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
		fn GetModuleFileNameW(module: *mut core::ffi::c_void, buf: *mut u16, size: u32) -> u32;
		fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut core::ffi::c_void;
		fn Module32FirstW(snapshot: *mut core::ffi::c_void, entry: *mut ModuleEntry32W) -> i32;
		fn Module32NextW(snapshot: *mut core::ffi::c_void, entry: *mut ModuleEntry32W) -> i32;
		fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
	}

	const TH32CS_SNAPMODULE: u32 = 0x0000_0008;

	#[repr(C)]
	struct ModuleEntry32W {
		dw_size: u32,
		th32_module_id: u32,
		th32_process_id: u32,
		glblcnt_usage: u32,
		proccnt_usage: u32,
		mod_base_addr: *mut u8,
		mod_base_size: u32,
		h_module: *mut core::ffi::c_void,
		sz_module: [u16; 256],
		sz_exe_path: [u16; 260],
	}

	fn to_wide(s: &str) -> Vec<u16> {
		s.encode_utf16().chain(std::iter::once(0)).collect()
	}

	/// Size of the mapped image, read from the module's own PE header.
	///
	/// We read the optional header directly rather than calling
	/// `GetModuleInformation`, which lives in `K32EnumProcessModules` and needs
	/// the extra import; the value is right there in the image we already map.
	unsafe fn size_of_image_at(base: *const u8) -> Result<u32> {
		if base.is_null() {
			return Err(Error::malformed("null module base"));
		}
		// SAFETY: caller guarantees at least the headers are readable; each
		// read below is wrapped because Rust 2024 requires `unsafe` blocks
		// even inside `unsafe fn`. All offsets are inside the DOS/NT headers
		// of a live module base.
		// SAFETY: module base is readable; DOS magic is at offset 0.
		if unsafe { base.cast::<u16>().read_unaligned() } != 0x5A4D {
			return Err(Error::malformed("module base is not a DOS header"));
		}
		// SAFETY: e_lfanew lives at 0x3c in the DOS header.
		let nt = unsafe { base.add(0x3c).cast::<u32>().read() } as usize;
		// SAFETY: `nt` points at the PE signature per the DOS header.
		if unsafe { base.add(nt).cast::<u32>().read_unaligned() } != 0x0000_4550 {
			return Err(Error::malformed("module base has no PE signature"));
		}
		// NT + 4 (sig) + 20 (COFF) -> optional header; +56 is SizeOfImage.
		// SAFETY: SizeOfImage is at optional-header offset 56 on PE32+.
		Ok(unsafe { base.add(nt + 4 + 20 + 56).cast::<u32>().read() })
	}

	impl Module {
		/// Find a module by bare name, e.g. `chrome.dll`.
		pub fn load(name: &'static str) -> Result<Self> {
			let wide = to_wide(name);
			// SAFETY: `wide` is NUL-terminated and outlives the call.
			let handle = unsafe { GetModuleHandleW(wide.as_ptr()) };
			if handle.is_null() {
				return Err(Error::NotFound { key: format!("module {name} is not loaded") });
			}
			let base = handle as usize;
			// SAFETY: `handle` is a live module base, so at least one page is readable.
			let size = unsafe { size_of_image_at(base as *const u8) }?;
			Ok(Module { name, base, size_of_image: size })
		}

		/// Every module currently loaded, via the Toolhelp snapshot.
		///
		/// Useful for diagnosing "which module is this even in?" without a
		/// debugger. Toolhelp works on both x64 and ARM64, unlike a raw PEB
		/// walk which bakes in the architecture's TEB layout (`gs:0x60` is
		/// x64-only).
		pub fn loaded() -> Vec<(String, usize)> {
			let mut out = Vec::new();
			// SAFETY: snapshot of our own process; closed before returning.
			unsafe {
				const INVALID_HANDLE: isize = -1;
				let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
				if (snap as isize) == INVALID_HANDLE || snap.is_null() {
					return out;
				}
				let mut entry = std::mem::zeroed::<ModuleEntry32W>();
				entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
				let mut ok = Module32FirstW(snap, &raw mut entry);
				while ok != 0 {
					let end = entry.sz_module.iter().position(|&c| c == 0).unwrap_or(entry.sz_module.len());
					out.push((String::from_utf16_lossy(&entry.sz_module[..end]), entry.mod_base_addr as usize));
					entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
					ok = Module32NextW(snap, &raw mut entry);
				}
				CloseHandle(snap);
			}
			out
		}

		pub fn path(&self) -> Option<String> {
			let mut buf = vec![0u16; 512];
			// SAFETY: buffer is writable and its length passed explicitly.
			let n = unsafe {
				GetModuleFileNameW(self.base as *mut core::ffi::c_void, buf.as_mut_ptr(), buf.len() as u32)
			};
			(n != 0).then(|| String::from_utf16_lossy(&buf[..n as usize]))
		}
	}

	impl Module {
		/// A borrowed view of the mapped image.
		pub fn image(&self) -> Result<Image<'_>> {
			// SAFETY: the loader guarantees `[base, base + size_of_image)` is a
			// readable, mapped region for as long as the module is loaded. We
			// never hold this across a potential unload: callers get a borrow
			// tied to `&self`, and unloading an in-use module is not something
			// the host process survives anyway.
			let bytes = unsafe {
				std::slice::from_raw_parts(self.base as *const u8, self.size_of_image as usize)
			};
			Image::parse(bytes, ImageKind::Mapped)
		}
	}
}

#[cfg(not(windows))]
mod imp {
	use super::{Error, Module, Result};

	impl Module {
		pub fn load(_name: &'static str) -> Result<Self> {
			Err(Error::Unsupported { key: "module".into(), reason: "Windows only".into() })
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn finds_the_test_module_on_this_platform() {
		match Module::load("kernel32.dll") {
			Ok(m) => {
				assert!(m.base != 0);
				assert!(m.size_of_image > 0);
				// Reading our own image must work; this is the same path used for
				// chrome.dll.
				let image = m.image().expect("mapped image parses");
				assert_eq!(image.kind(), crate::pe::ImageKind::Mapped);
				// x64 CI runners report IMAGE_FILE_MACHINE_AMD64; ARM64 Windows
				// (and this repo's aarch64 toolchain) reports ARM64 instead.
				// Either proves we read our own headers correctly.
				assert!(
					image.machine == 0x8664 || image.machine == 0xAA64,
					"unexpected machine {:#X}",
					image.machine
				);
				assert_eq!(image.size_of_image, m.size_of_image);
			}
			Err(Error::NotFound { .. }) => {
				// A cross-compiled or non-Windows test binary: nothing to assert.
			}
			Err(e) => panic!("unexpected error: {e}"),
		}
	}
}
