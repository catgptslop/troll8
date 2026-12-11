//! Listing another process's loaded modules (post-inject verification).
//!
//! `injeqt::inject` reports the `CreateRemoteThread` outcome; even with the
//! remote-exit-code check, an independent "is it actually loaded?" read is
//! what turns "not in the module list" from a mystery into a diagnosis.
//! Windows reads the target via a Toolhelp snapshot, Linux via
//! `/proc/<pid>/maps`; other platforms report unsupported.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteModule {
	/// File name as reported (Windows) or full path (Linux maps).
	pub name: String,
	pub base: usize,
}

/// Modules currently loaded in `pid`, in enumeration order.
pub fn remote_modules(pid: u32) -> Result<Vec<RemoteModule>, String> {
	imp::list(pid)
}

/// File name of a module path (`a\b\c.dll` → `c.dll`).
pub fn module_file_name(path: &str) -> &str {
	path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Whether a module with this file name is loaded (case-insensitive, so
/// `TROLL8.DLL` matches `troll8.dll`).
pub fn module_present(modules: &[RemoteModule], file_name: &str) -> bool {
	modules.iter().any(|m| module_file_name(&m.name).eq_ignore_ascii_case(file_name))
}

/// Whether the word at `base` in `pid` reads `MZ`.
///
/// Manually mapped modules have no loader entry and never appear in module
/// lists — reading the DOS magic at the returned base is how their presence
/// is verified instead.
pub fn remote_pe_magic(pid: u32, base: usize) -> Result<bool, String> {
	imp::pe_magic(pid, base)
}

/// Copy the library into a sandbox-visible staging dir and open up its ACLs.
///
/// Sandboxed targets (Chrome renderers: low integrity plus a restricted
/// token) can fail to even *open* a DLL whose DACL grants nobody they can
/// use — e.g. a project dir granting only SYSTEM/Administrators/the owner.
/// Staging under `%TEMP%\troll8-stage` with an explicit `Everyone` RX grant
/// makes the mapping independent of the original file's ACLs.
///
/// Deliberately *no* Low integrity label: renderers already map
/// medium-labeled images (their own `chrome.dll` is medium), and this
/// machine's renderers do not set `NoLowLabelImages` — while a Low label
/// would additionally make the staged copy writable by any low-IL process
/// sharing TEMP (a squat vector for our own DLL). RX-only plus the default
/// medium label means sandboxed targets can map it but never modify it.
/// Returns the staged path; inject that instead of the original.
///
/// Non-Windows builds return the original path: same-uid `dlopen` needs no
/// staging.
pub fn stage_library_for_sandbox(original: &std::path::Path) -> Result<std::path::PathBuf, String> {
	#[cfg(windows)]
	{
		let file_name = original.file_name().ok_or_else(|| "library path has no file name".to_string())?;
		let dir = std::env::temp_dir().join("troll8-stage");
		std::fs::create_dir_all(&dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
		grant_acl(&dir, &["/grant", "Everyone:(OI)(CI)RX"])?;
		let staged = dir.join(file_name);
		if is_stale(original, &staged) {
			std::fs::copy(original, &staged).map_err(|e| format!("could not stage {}: {e}", staged.display()))?;
		}
		grant_acl(&staged, &["/grant", "Everyone:RX"])?;
		Ok(staged)
	}
	#[cfg(not(windows))]
	{
		Ok(original.to_path_buf())
	}
}

/// The staged copy is missing, a different size, or older/newer than the
/// original — anything where re-copying is the safe move.
fn is_stale(original: &std::path::Path, staged: &std::path::Path) -> bool {
	match (std::fs::metadata(original), std::fs::metadata(staged)) {
		(Ok(a), Ok(b)) => a.len() != b.len() || a.modified().ok() != b.modified().ok(),
		_ => true,
	}
}

#[cfg(windows)]
fn grant_acl(path: &std::path::Path, args: &[&str]) -> Result<(), String> {
	let output = std::process::Command::new("icacls")
		.arg(path)
		.args(args)
		.output()
		.map_err(|e| format!("could not run icacls: {e}"))?;
	if output.status.success() {
		Ok(())
	} else {
		Err(format!("icacls {} failed: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()))
	}
}

#[cfg(windows)]
mod imp {
	use super::RemoteModule;
	use core::ffi::c_void;

	// Hand-declared: four functions, no bindings crate for this.
	unsafe extern "system" {
		fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
		fn Module32FirstW(snapshot: *mut c_void, entry: *mut ModuleEntry32W) -> i32;
		fn Module32NextW(snapshot: *mut c_void, entry: *mut ModuleEntry32W) -> i32;
		fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> *mut c_void;
		fn ReadProcessMemory(
			process: *mut c_void,
			base: *const c_void,
			buffer: *mut c_void,
			size: usize,
			read: *mut usize,
		) -> i32;
		fn CloseHandle(handle: *mut c_void) -> i32;
	}

	const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
	const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

	#[repr(C)]
	struct ModuleEntry32W {
		dw_size: u32,
		th32_module_id: u32,
		th32_process_id: u32,
		glblcnt_usage: u32,
		proccnt_usage: u32,
		mod_base_addr: *mut u8,
		mod_base_size: u32,
		h_module: *mut c_void,
		sz_module: [u16; 256],
		sz_exe_path: [u16; 260],
	}

	pub(super) fn list(pid: u32) -> Result<Vec<RemoteModule>, String> {
		// SAFETY: snapshot of another process; closed before returning. The
		// entry struct is zeroed with dw_size set, per the Toolhelp contract.
		unsafe {
			let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
			if snap.is_null() || snap as isize == -1 {
				return Err(format!("could not snapshot modules of pid {pid}"));
			}
			let mut out = Vec::new();
			let mut entry: ModuleEntry32W = std::mem::zeroed();
			entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
			let mut ok = Module32FirstW(snap, &raw mut entry);
			while ok != 0 {
				let end = entry.sz_module.iter().position(|&c| c == 0).unwrap_or(256);
				out.push(RemoteModule {
					name: String::from_utf16_lossy(&entry.sz_module[..end]),
					base: entry.mod_base_addr as usize,
				});
				entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
				ok = Module32NextW(snap, &raw mut entry);
			}
			CloseHandle(snap);
			Ok(out)
		}
	}

	pub(super) fn pe_magic(pid: u32, base: usize) -> Result<bool, String> {
		const PROCESS_VM_READ: u32 = 0x10;
		// SAFETY: reads two bytes from another process; handle closed before
		// returning. A failed read (unmapped/freedom) is an Err, not a crash.
		unsafe {
			let process = OpenProcess(PROCESS_VM_READ, 0, pid);
			if process.is_null() {
				return Err(format!("could not open pid {pid} for reading"));
			}
			let mut magic = [0u8; 2];
			let mut read = 0usize;
			let ok = ReadProcessMemory(process, base as *const c_void, magic.as_mut_ptr() as *mut c_void, 2, &mut read);
			CloseHandle(process);
			if ok == 0 {
				return Err("could not read target memory (access denied or unmapped)".to_string());
			}
			Ok(read == 2 && magic == [b'M', b'Z'])
		}
	}
}

/// Parse `/proc/<pid>/maps` into distinct mapped files, first-seen order.
/// Kept platform-independent so the parser is unit-tested everywhere; only
/// the file read is Linux-gated.
fn parse_maps(text: &str) -> Vec<RemoteModule> {
	let mut out = Vec::new();
	let mut seen = std::collections::HashSet::new();
	for line in text.lines() {
		let mut cols = line.split_whitespace();
		let range = match cols.next() {
			Some(c) => c,
			None => continue,
		};
		// Anonymous mappings, [vdso]/[heap]/[stack], and ` (deleted)` tails
		// have no plain path as the last field and are skipped.
		let path = match cols.last() {
			Some(p) if p.starts_with('/') => p,
			_ => continue,
		};
		if !seen.insert(path.to_string()) {
			continue;
		}
		let base = range.split('-').next().and_then(|s| usize::from_str_radix(s, 16).ok()).unwrap_or(0);
		out.push(RemoteModule { name: path.to_string(), base });
	}
	out
}

#[cfg(target_os = "linux")]
mod imp {
	use super::{RemoteModule, parse_maps};

	pub(super) fn list(pid: u32) -> Result<Vec<RemoteModule>, String> {
		let text = std::fs::read_to_string(format!("/proc/{pid}/maps"))
			.map_err(|e| format!("could not read /proc/{pid}/maps: {e}"))?;
		Ok(parse_maps(&text))
	}

	pub(super) fn pe_magic(_pid: u32, _base: usize) -> Result<bool, String> {
		Err("remote memory reads are only supported on Windows for now".to_string())
	}
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
	use super::RemoteModule;

	pub(super) fn list(_pid: u32) -> Result<Vec<RemoteModule>, String> {
		Err("listing another process's modules is not supported on this OS".to_string())
	}

	pub(super) fn pe_magic(_pid: u32, _base: usize) -> Result<bool, String> {
		Err("remote memory reads are not supported on this OS".to_string())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn presence_matches_by_base_name_case_insensitively() {
		let modules = vec![
			RemoteModule { name: "chrome.exe".to_string(), base: 0x1000 },
			RemoteModule { name: "C:\\tools\\TROLL8.DLL".to_string(), base: 0x2000 },
			RemoteModule { name: "/usr/lib/libtroll8.so".to_string(), base: 0x3000 },
		];
		assert!(module_present(&modules, "troll8.dll"));
		assert!(module_present(&modules, "libtroll8.so"));
		assert!(module_present(&modules, "CHROME.EXE"));
		assert!(!module_present(&modules, "other.dll"));
		assert!(!module_present(&modules, "b8.dll"));
	}

	#[test]
	fn maps_parser_keeps_distinct_files_once() {
		let text = "\
7f3a2c000000-7f3a2c021000 r--p 00000000 08:01 12345 /usr/lib/libfoo.so\n\
7f3a2c021000-7f3a2c030000 r-xp 00021000 08:01 12345 /usr/lib/libfoo.so\n\
7fff00000000-7fff00200000 rw-p 00000000 00:00 0 [stack]\n\
7f3a2d000000-7f3a2d010000 r--p 00000000 08:01 999 /usr/lib/libtroll8.so\n\
1000-2000 r-xp 00000000 00:00 0 \n";
		let modules = parse_maps(text);
		assert_eq!(modules.len(), 2);
		assert_eq!(modules[0].name, "/usr/lib/libfoo.so");
		assert_eq!(modules[0].base, 0x7f3a2c000000);
		assert_eq!(modules[1].name, "/usr/lib/libtroll8.so");
		assert!(module_present(&modules, "libtroll8.so"));
	}

	#[cfg(windows)]
	#[test]
	fn snapshot_of_our_own_process_lists_system_modules() {
		let own = std::process::id();
		let modules = remote_modules(own).expect("snapshot own process");
		assert!(!modules.is_empty());
		assert!(module_present(&modules, "kernel32.dll"), "kernel32.dll always loaded");
		// The first entry (our own image) must read MZ at its base.
		assert!(remote_pe_magic(own, modules[0].base).expect("read own header"));
	}

	#[cfg(windows)]
	#[test]
	fn staging_copies_once_then_reuses() {
		let dir = std::env::temp_dir().join(format!("troll8-stage-test-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let src = dir.join("probe.dll");
		std::fs::write(&src, b"staged-bytes").unwrap();
		// Stage into the real staging dir (icacls must succeed on our own TEMP).
		let staged = stage_library_for_sandbox(&src).expect("staging works");
		assert_eq!(staged.file_name().unwrap(), "probe.dll");
		assert_eq!(std::fs::read(&staged).unwrap(), b"staged-bytes");
		let again = stage_library_for_sandbox(&src).expect("staging is idempotent");
		assert_eq!(staged, again);
		std::fs::remove_file(&staged).unwrap();
		std::fs::remove_dir_all(&dir).unwrap();
	}
}
