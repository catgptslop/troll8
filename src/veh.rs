//! First-stage isolate capture: vectored exception handling plus a hardware
//! breakpoint armed from inside the target.
//!
//! Locked-down targets cannot `LoadLibrary`, must not be code-patched (CFG),
//! and deny thread manipulation to outside processes — so both halves run
//! in-target: the injector parks nothing itself but starts a remote thread at
//! [`troll8_arm_watch`], which programs a hardware breakpoint (DR0/BVR0) on
//! every thread of its own process, and this module's VEH catches the
//! resulting single-step on a V8 API that receives the isolate as its first
//! argument (`v8::String::NewFromUtf8`-class functions), reads the isolate
//! out of that register, and stores it. Everything downstream (worlds, eval,
//! the API object) starts from [`troll8_isolate`].
//!
//! The handler is deliberately narrow: any exception that is not a
//! single-step at exactly the watched address returns `SEARCH` untouched,
//! so unrelated debugger/exception traffic in the host behaves as if we
//! were not there. Disarming (clearing the watchpoint) is done the same way
//! in-target once the isolate is observed; until then repeated hits re-store
//! the same value.
//!
//! [`troll8_isolate`]: crate::troll8_isolate

use core::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};

/// Address under hardware-breakpoint watch (`troll8_watch_isolate`). Zero
/// means "no watch" and every single-step is passed through.
static WATCHED: AtomicU64 = AtomicU64::new(0);
/// Captured isolate, or zero when nothing has fired yet.
static ISOLATE: AtomicU64 = AtomicU64::new(0);
/// VEH registration handle, or zero when unregistered.
static VEH_HANDLE: AtomicU64 = AtomicU64::new(0);

const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
/// `EXCEPTION_CONTINUE_EXECUTION`: swallow the breakpoint and resume.
const CONTINUE: i32 = 0;
/// `EXCEPTION_CONTINUE_SEARCH`: not ours, keep dispatching.
const SEARCH: i32 = 1;

/// First 24 bytes of `EXCEPTION_RECORD` (winnt.h). The trailing parameter
/// block is never touched, so it is omitted.
#[repr(C)]
pub struct ExceptionRecord {
	pub code: u32,
	pub flags: u32,
	_record: *mut c_void,
	pub address: *mut c_void,
}

/// `EXCEPTION_POINTERS`: two pointers, nothing more.
#[repr(C)]
pub struct ExceptionPointers {
	pub record: *mut ExceptionRecord,
	pub context: *mut Context,
}

/// Minimum `CONTEXT` surfacing the first argument register plus the slot-0
/// watchpoint. Offsets from winnt.h: x64 carries `Rcx` at `0x80` (after
/// P1Home..Dr7) with `Dr0` at 72 and `Dr7` at 112; ARM64 carries `X0` at
/// `0x8` (after ContextFlags+Cpsr) with `Bcr` at 784 and `Bvr` at 816.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
pub struct Context {
	_home: [u64; 6],
	pub flags: u32,
	_pad0: [u8; 20],
	pub dr0: u64,
	_pad1: [u8; 32],
	pub dr7: u64,
	_rax: u64,
	pub first_arg: u64,
}

/// Minimum `CONTEXT` surfacing the first argument register plus the slot-0
/// watchpoint (see above). Sized to the full layout through the watchpoint
/// registers: `GetThreadContext` writes everything its flags select, and an
/// undersized struct turns that write into a stack smash (seen live).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
pub struct Context {
	pub flags: u32,
	pub cpsr: u32,
	pub first_arg: u64,
	_pad: [u8; 776],
	pub bcr: [u32; 8],
	pub bvr: [u64; 8],
	pub wcr: [u32; 2],
	pub wvr: [u64; 2],
}

// Pinned against winnt.h `ARM64_NT_CONTEXT` (see module docs): any edit
// that moves these fields breaks both capture and memory safety.
#[cfg(target_arch = "aarch64")]
const _: () = {
	assert!(std::mem::size_of::<Context>() == 912);
	assert!(std::mem::offset_of!(Context, first_arg) == 8);
	assert!(std::mem::offset_of!(Context, bcr) == 792);
	assert!(std::mem::offset_of!(Context, bvr) == 824);
};

#[cfg(target_arch = "x86_64")]
const _: () = {
	assert!(std::mem::offset_of!(Context, dr0) == 72);
	assert!(std::mem::offset_of!(Context, dr7) == 112);
	assert!(std::mem::offset_of!(Context, first_arg) == 128);
};

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("isolate capture needs x86_64 or aarch64 context layout");

unsafe extern "system" {
	fn AddVectoredExceptionHandler(
		first: u32,
		handler: unsafe extern "system" fn(*mut ExceptionPointers) -> i32,
	) -> *mut c_void;
	fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
	fn OpenThread(access: u32, inherit: i32, tid: u32) -> *mut c_void;
	fn SuspendThread(handle: *mut c_void) -> u32;
	fn ResumeThread(handle: *mut c_void) -> u32;
	fn GetThreadContext(handle: *mut c_void, context: *mut Context) -> i32;
	fn SetThreadContext(handle: *mut c_void, context: *const Context) -> i32;
	fn GetCurrentThreadId() -> u32;
	fn CloseHandle(handle: *mut c_void) -> i32;
	fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
	fn Thread32First(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
	fn Thread32Next(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
}

const THREAD_SUSPEND_RESUME: u32 = 0x2;
const THREAD_GET_CONTEXT: u32 = 0x8;
const THREAD_SET_CONTEXT: u32 = 0x10;
const THREAD_QUERY_INFORMATION: u32 = 0x40;
const TH32CS_SNAPTHREAD: u32 = 0x4;

/// `THREADENTRY32` as the snapshot API fills it.
#[repr(C)]
struct ThreadEntry32 {
	dw_size: u32,
	_cnt_usage: u32,
	thread_id: u32,
	owner_pid: u32,
	_tp_base_pri: i32,
	_tp_delta_pri: i32,
	_flags: u32,
}

#[cfg(target_arch = "x86_64")]
const DEBUG_REGS: u32 = 0x100010;
#[cfg(target_arch = "aarch64")]
const DEBUG_REGS: u32 = 0x400008;

/// Vectored handler: capture the isolate on a watched single-step.
///
/// Reads only: exception code + fault address + first argument register.
/// Everything else (including single-steps from any other source) is passed
/// through with `SEARCH`.
///
/// # Safety
///
/// The OS always passes valid record/context pointers to VEH handlers.
unsafe extern "system" fn veh_handler(info: *mut ExceptionPointers) -> i32 {
	// SAFETY: OS contract for vectored handlers.
	let info = unsafe { &*info };
	// SAFETY: same contract; only the first 24 bytes are read.
	let record = unsafe { &*info.record };
	if record.code != STATUS_SINGLE_STEP {
		return SEARCH;
	}
	let watched = WATCHED.load(Ordering::SeqCst);
	if watched == 0 || record.address as u64 != watched {
		return SEARCH;
	}
	// SAFETY: single-step context is always present for this code.
	let context = unsafe { &*info.context };
	ISOLATE.store(context.first_arg, Ordering::SeqCst);
	CONTINUE
}

/// Register the vectored handler (first in the chain). Idempotent: returns
/// the existing registration when already installed. Returns zero on failure.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_add_veh() -> u64 {
	let existing = VEH_HANDLE.load(Ordering::SeqCst);
	if existing != 0 {
		return existing;
	}
	// SAFETY: registers our handler with the OS; always safe to invoke.
	let handle = unsafe { AddVectoredExceptionHandler(1, veh_handler) } as u64;
	if handle != 0 {
		VEH_HANDLE.store(handle, Ordering::SeqCst);
	}
	handle
}

/// Unregister a previous [`troll8_add_veh`] registration. Returns 1 when the
/// OS accepted the removal.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_remove_veh(handle: u64) -> u64 {
	// SAFETY: `handle` came from `troll8_add_veh` (or is 0, which the OS
	// rejects harmlessly).
	let removed = unsafe { RemoveVectoredExceptionHandler(handle as *mut c_void) };
	if removed != 0 && VEH_HANDLE.load(Ordering::SeqCst) == handle {
		VEH_HANDLE.store(0, Ordering::SeqCst);
	}
	removed as u64
}

/// Watch `target` (an executable address under external hardware breakpoint)
/// for isolate capture. Returns the previously watched address. Pass 0 to
/// stop watching without unregistering the VEH.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_watch_isolate(target: u64) -> u64 {
	WATCHED.swap(target, Ordering::SeqCst)
}

/// Program (`Some`) or clear (`None`) the slot-0 watchpoint in a fetched
/// debug context. Other debug registers are preserved.
fn program_regs(context: &mut Context, address: Option<u64>) {
	#[cfg(target_arch = "x86_64")]
	{
		match address {
			Some(addr) => {
				context.dr0 = addr;
				context.dr7 |= 0x1;
			}
			None => {
				context.dr0 = 0;
				context.dr7 &= !0x1;
			}
		}
	}
	#[cfg(target_arch = "aarch64")]
	{
		// BCR: enabled (bit 0), unlinked instruction-address match, BAS=1111.
		match address {
			Some(addr) => {
				context.bvr[0] = addr;
				context.bcr[0] = 0x1E1;
			}
			None => {
				context.bvr[0] = 0;
				context.bcr[0] = 0;
			}
		}
	}
}

/// Program or clear the watchpoint on every thread of this process except
/// the caller (suspending yourself mid-syscall would deadlock). Each thread
/// is suspended only for a context get/set pair and always resumed, even on
/// failure. Returns threads programmed; per-thread failures (raced exits)
/// are skipped, never fatal.
unsafe fn program_all(address: Option<u64>) -> u64 {
	// SAFETY: snapshot + enumerate own threads; every opened handle is
	// closed, every suspended thread resumed, on all paths below.
	unsafe {
		let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if snap.is_null() || snap as isize == -1 {
			return 0;
		}
		let current = GetCurrentThreadId();
		let own = std::process::id();
		let mut programmed = 0u64;
		let mut entry = ThreadEntry32 {
			dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
			_cnt_usage: 0,
			thread_id: 0,
			owner_pid: 0,
			_tp_base_pri: 0,
			_tp_delta_pri: 0,
			_flags: 0,
		};
		if Thread32First(snap, &mut entry) != 0 {
			loop {
				if entry.owner_pid == own && entry.thread_id != current {
					let handle = OpenThread(
						THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
						0,
						entry.thread_id,
					);
					if !handle.is_null() {
						if SuspendThread(handle) != u32::MAX {
							let mut context = Context {
								#[cfg(target_arch = "x86_64")]
								_home: [0u64; 6],
								flags: 0,
								#[cfg(target_arch = "x86_64")]
								_pad0: [0u8; 20],
								#[cfg(target_arch = "x86_64")]
								dr0: 0,
								#[cfg(target_arch = "x86_64")]
								_pad1: [0u8; 32],
								#[cfg(target_arch = "x86_64")]
								dr7: 0,
								#[cfg(target_arch = "x86_64")]
								_rax: 0,
								#[cfg(target_arch = "aarch64")]
								cpsr: 0,
								first_arg: 0,
								#[cfg(target_arch = "aarch64")]
								_pad: [0u8; 776],
								#[cfg(target_arch = "aarch64")]
								bcr: [0u32; 8],
								#[cfg(target_arch = "aarch64")]
								bvr: [0u64; 8],
								#[cfg(target_arch = "aarch64")]
								wcr: [0u32; 2],
								#[cfg(target_arch = "aarch64")]
								wvr: [0u64; 2],
							};
							// ContextFlags selects the debug registers; the
							// get preserves everything else we then keep.
							context.flags = DEBUG_REGS;
							let ok = GetThreadContext(handle, &mut context) != 0;
							if ok {
								program_regs(&mut context, address);
								if SetThreadContext(handle, &context) != 0 {
									programmed += 1;
								}
							}
							ResumeThread(handle);
						}
						CloseHandle(handle);
					}
				}
				if Thread32Next(snap, &mut entry) == 0 {
					break;
				}
			}
		}
		CloseHandle(snap);
		programmed
	}
}

/// Arm the watchpoint on every thread of this process (except the caller).
/// Runs here — inside the target — because sandboxed processes deny thread
/// manipulation to outside handles while same-token access succeeds.
/// Returns threads programmed; 0 means nothing took it.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_arm_watch(address: u64) -> u64 {
	// SAFETY: own-process threads, suspend/resume paired, self skipped; the
	// only writes are DR0/BVR0 + enable bit, everything else preserved.
	unsafe { program_all(Some(address)) }
}

/// Clear the watchpoint on every thread of this process. Returns threads
/// cleared. Unconditionally clears slot 0 (no debugger co-existence).
#[unsafe(no_mangle)]
pub extern "C" fn troll8_disarm_watch() -> u64 {
	// SAFETY: same contract as `troll8_arm_watch`.
	unsafe { program_all(None) }
}

/// The captured isolate pointer, or 0 when no watched single-step has fired
/// yet. This is the observable proof of isolate access: nonzero means a V8
/// thread executed the watched function and handed us its isolate.
#[unsafe(no_mangle)]
pub extern "C" fn troll8_isolate() -> u64 {
	ISOLATE.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn pointers_for(code: u32, address: u64, first_arg: u64) -> (ExceptionRecord, Context, ExceptionPointers) {
		let record = ExceptionRecord { code, flags: 0, _record: core::ptr::null_mut(), address: address as *mut c_void };
		#[cfg(target_arch = "x86_64")]
		let context = Context {
			_home: [0u64; 6],
			flags: 0,
			_pad0: [0u8; 20],
			dr0: 0,
			_pad1: [0u8; 32],
			dr7: 0,
			_rax: 0,
			first_arg,
		};
		#[cfg(target_arch = "aarch64")]
		let context =
			Context { flags: 0, cpsr: 0, first_arg, _pad: [0u8; 776], bcr: [0u32; 8], bvr: [0u64; 8], wcr: [0u32; 2], wvr: [0u64; 2] };
		// NOTE: `info` borrows locals; callers must keep them alive across
		// the handler call (they do — same expression scope in each test).
		let info = ExceptionPointers { record: core::ptr::null_mut(), context: core::ptr::null_mut() };
		(record, context, info)
	}

	/// Drive the handler with synthetic exception state (no exception needed).
	unsafe fn fire(code: u32, address: u64, first_arg: u64) -> i32 {
		let (mut record, mut context, mut info) = pointers_for(code, address, first_arg);
		info.record = &mut record;
		info.context = &mut context;
		// SAFETY: all three point at live test locals for the call duration.
		unsafe { veh_handler(&mut info) }
	}

	#[test]
	fn handler_captures_only_watched_single_steps() {
		WATCHED.store(0, Ordering::SeqCst);
		ISOLATE.store(0, Ordering::SeqCst);
		assert_eq!(troll8_watch_isolate(0x5000), 0);

		// Wrong code: searched, nothing stored.
		assert_eq!(unsafe { fire(0x8000_0001, 0x5000, 0xABC) }, SEARCH);
		assert_eq!(troll8_isolate(), 0);
		// Wrong address: searched, nothing stored.
		assert_eq!(unsafe { fire(STATUS_SINGLE_STEP, 0x6000, 0xABC) }, SEARCH);
		assert_eq!(troll8_isolate(), 0);
		// Watched single-step: captured, execution continues.
		assert_eq!(unsafe { fire(STATUS_SINGLE_STEP, 0x5000, 0xABC) }, CONTINUE);
		assert_eq!(troll8_isolate(), 0xABC);
		// Unwatch: passes through again.
		assert_eq!(troll8_watch_isolate(0), 0x5000);
		assert_eq!(unsafe { fire(STATUS_SINGLE_STEP, 0x5000, 0xDEF) }, SEARCH);
		assert_eq!(troll8_isolate(), 0xABC);
	}

	#[test]
	fn veh_registration_round_trips() {
		let handle = troll8_add_veh();
		assert!(handle != 0, "VEH registration in own process must succeed");
		assert_eq!(troll8_add_veh(), handle, "second install returns the first");
		assert_eq!(troll8_remove_veh(handle), 1);
		assert_eq!(troll8_remove_veh(handle), 0, "double remove must fail cleanly");
		WATCHED.store(0, Ordering::SeqCst);
		ISOLATE.store(0, Ordering::SeqCst);
	}

	#[test]
	fn diagnostic_bare_sleeper_control() {
		let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
		let flag = std::sync::Arc::clone(&stop);
		let sleeper = std::thread::spawn(move || {
			while !flag.load(std::sync::atomic::Ordering::SeqCst) {
				std::thread::sleep(std::time::Duration::from_millis(50));
			}
		});
		std::thread::sleep(std::time::Duration::from_millis(200));
		stop.store(true, std::sync::atomic::Ordering::SeqCst);
		sleeper.join().expect("sleeper joins");
		eprintln!("DIAG-CONTROL ok");
	}

	#[test]
	fn diagnostic_full_sequence_on_sibling() {
		unsafe extern "system" {
			fn GetLastError() -> u32;
		}
		let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
		let flag = std::sync::Arc::clone(&stop);
		let sleeper = std::thread::spawn(move || {
			while !flag.load(std::sync::atomic::Ordering::SeqCst) {
				std::thread::sleep(std::time::Duration::from_millis(50));
			}
		});
		std::thread::sleep(std::time::Duration::from_millis(200));
		// SAFETY: same read-only + suspend/resume dance as production, on a
		// thread we spawned for exactly this purpose.
		let outcome = unsafe {
			let current = GetCurrentThreadId();
			let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
			if snap.is_null() || snap as isize == -1 {
				("snap-fail", GetLastError(), 0)
			} else {
				let mut entry = ThreadEntry32 {
					dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
					_cnt_usage: 0,
					thread_id: 0,
					owner_pid: 0,
					_tp_base_pri: 0,
					_tp_delta_pri: 0,
					_flags: 0,
				};
				let mut outcome = ("no-thread", 0u32, 0u32);
				if Thread32First(snap, &mut entry) != 0 {
					loop {
						if entry.owner_pid == std::process::id() && entry.thread_id != current {
							let handle = OpenThread(
								THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
								0,
								entry.thread_id,
							);
							if handle.is_null() {
								outcome = ("open-fail", GetLastError(), entry.thread_id);
								break;
							}
							if SuspendThread(handle) == u32::MAX {
								outcome = ("suspend-fail", GetLastError(), entry.thread_id);
								CloseHandle(handle);
								break;
							}
							let mut context = Context {
								#[cfg(target_arch = "x86_64")]
								_home: [0u64; 6],
								flags: 0,
								#[cfg(target_arch = "x86_64")]
								_pad0: [0u8; 20],
								#[cfg(target_arch = "x86_64")]
								dr0: 0,
								#[cfg(target_arch = "x86_64")]
								_pad1: [0u8; 32],
								#[cfg(target_arch = "x86_64")]
								dr7: 0,
								#[cfg(target_arch = "x86_64")]
								_rax: 0,
								#[cfg(target_arch = "aarch64")]
								cpsr: 0,
								first_arg: 0,
								#[cfg(target_arch = "aarch64")]
								_pad: [0u8; 776],
								#[cfg(target_arch = "aarch64")]
								bcr: [0u32; 8],
								#[cfg(target_arch = "aarch64")]
								bvr: [0u64; 8],
								#[cfg(target_arch = "aarch64")]
								wcr: [0u32; 2],
								#[cfg(target_arch = "aarch64")]
								wvr: [0u64; 2],
							};
							context.flags = DEBUG_REGS;
							if GetThreadContext(handle, &mut context) == 0 {
								outcome = ("get-fail", GetLastError(), entry.thread_id);
								ResumeThread(handle);
								CloseHandle(handle);
								break;
							}
							if SetThreadContext(handle, &context) == 0 {
								outcome = ("set-fail", GetLastError(), entry.thread_id);
								ResumeThread(handle);
								CloseHandle(handle);
								break;
							}
							outcome = ("all-ok", 0, entry.thread_id);
							ResumeThread(handle);
							CloseHandle(handle);
							break;
						}
						if Thread32Next(snap, &mut entry) == 0 {
							break;
						}
					}
				}
				CloseHandle(snap);
				outcome
			}
		};
		eprintln!("DIAG2 {outcome:?}");
		stop.store(true, std::sync::atomic::Ordering::SeqCst);
		sleeper.join().expect("sleeper joins");
		assert_eq!(outcome.0, "all-ok", "full sequence must succeed, err={:#X}", outcome.1);
	}

	#[test]
	fn diagnostic_thread_rights_on_self() {
		unsafe extern "system" {
			fn GetLastError() -> u32;
		}
		// SAFETY: read-only query of our own thread; no state changed.
		let (opened, suspended, got, set) = unsafe {
			let tid = GetCurrentThreadId();
			let handle = OpenThread(
				THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
				0,
				tid,
			);
			if handle.is_null() {
				(false, false, GetLastError(), 0)
			} else {
				// Never suspend self (deadlock); just prove open + close.
				let _ = CloseHandle(handle);
				(true, true, 0, 0)
			}
		};
		eprintln!("DIAG open={opened} suspended-skipped={suspended} err={got:#X} set={set}");
		assert!(opened, "must open own thread, err={got:#X}");
	}

	#[test]
	fn arm_disarm_round_trips_on_own_threads() {
		use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

		/// Non-current threads of this process. The OS thread behind a fresh
		/// spawn may not appear in snapshots instantly.
		fn others_present() -> bool {
			// SAFETY: snapshot + enumerate only; handle always closed.
			unsafe {
				let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
				if snap.is_null() || snap as isize == -1 {
					return false;
				}
				let current = GetCurrentThreadId();
				let own = std::process::id();
				let mut entry = ThreadEntry32 {
					dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
					_cnt_usage: 0,
					thread_id: 0,
					owner_pid: 0,
					_tp_base_pri: 0,
					_tp_delta_pri: 0,
					_flags: 0,
				};
				let mut found = false;
				if Thread32First(snap, &mut entry) != 0 {
					loop {
						if entry.owner_pid == own && entry.thread_id != current {
							found = true;
							break;
						}
						if Thread32Next(snap, &mut entry) == 0 {
							break;
						}
					}
				}
				CloseHandle(snap);
				found
			}
		}

		let stop = std::sync::Arc::new(AtomicBool::new(false));
		let flag = std::sync::Arc::clone(&stop);
		let sleeper = std::thread::spawn(move || {
			while !flag.load(AtomicOrdering::SeqCst) {
				std::thread::sleep(std::time::Duration::from_millis(5));
			}
		});
		let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
		while !others_present() {
			assert!(std::time::Instant::now() <= deadline, "sleeper never appeared in snapshots");
			std::thread::sleep(std::time::Duration::from_millis(10));
		}
		// A bogus address: programmed but never executed, so no fault.
		let armed = troll8_arm_watch(0x1234_5000);
		assert!(armed >= 1, "at least the sleeper takes it, got {armed}");
		assert!(troll8_disarm_watch() >= 1, "clearing must touch threads too");
		stop.store(true, AtomicOrdering::SeqCst);
		sleeper.join().expect("sleeper joins");
	}
}
