//! Offline helper: verify a PDB against its module, then extract a symbol
//! table of the V8 entry points the engine layers consume.
//!
//! - `check --dll <chrome.dll> --pdb <chrome.dll.pdb>`: refuse (exit 1) unless
//!   the PDB's GUID+age equal the module's CodeView record. Wrong PDBs
//!   produce wrong addresses and crash browsers; this gate exists so that
//!   never happens quietly.
//! - `extract --dll <chrome.dll> --pdb <chrome.dll.pdb> --out <table.json>`:
//!   scan the PDB's symbol records for [`keys::WANTED_KEYS`], demangle via
//!   dbghelp, resolve overloads by filter, and write the versioned
//!   [`SymbolTable`] JSON. Partial tables are written with warnings; only
//!   hard failures (identity, IO) exit nonzero.
//! - `list --dll <chrome.dll> --pdb <chrome.dll.pdb> --filter <substr>`:
//!   print matching publics (decorated, RVA, demangled) for calibrating
//!   filters. No identity gate (informational only).
//!
//! [`SymbolTable`]: troll8_resolve::SymbolTable

mod demangle;
mod keys;

use demangle::{qualified_name, undecorate};
use keys::{Resolution, WANTED_KEYS, resolve_key};
use std::collections::BTreeMap;
use std::process::ExitCode;
use troll8_resolve::codeview::PdbId;
use troll8_resolve::pdb::{PdbFile, PdbIdentity};

fn usage() -> &'static str {
	"usage:\n  xtask-pdb check --dll <chrome.dll> --pdb <chrome.dll.pdb>\n  xtask-pdb extract --dll <chrome.dll> --pdb <chrome.dll.pdb> --out <table.json> [--keys k1,k2]\n  xtask-pdb list --dll <chrome.dll> --pdb <chrome.dll.pdb> --filter <substr>"
}

/// GUID and age must both match: symbol servers may serve a newer age than
/// the binary references, but exact addresses need the exact build.
fn identities_match(dll: &PdbId, pdb: &PdbIdentity) -> bool {
	dll.guid == pdb.guid && dll.age == pdb.age
}

fn guid_string(guid: &[u8; 16]) -> String {
	guid.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("")
}

struct Paths {
	dll: String,
	pdb: String,
}

fn load_pair(dll_path: &str, pdb_path: &str) -> Result<(troll8_resolve::pe::Image<'static>, PdbId, PdbFile), String> {
	// NOTE: the image borrows `leaked` bytes below so the PDB scan (which
	// only needs section VAs) can outlive this function's frame. The leak is
	// bounded by one module image and lives until process exit — acceptable
	// for a CLI run.
	let dll_bytes = std::fs::read(dll_path).map_err(|e| format!("cannot read {dll_path}: {e}"))?;
	let dll_bytes: &'static [u8] = Box::leak(dll_bytes.into_boxed_slice());
	let image = troll8_resolve::pe::Image::parse(dll_bytes, troll8_resolve::pe::ImageKind::File)
		.map_err(|e| format!("cannot parse {dll_path}: {e}"))?;
	let dll_id = troll8_resolve::codeview::find_pdb_id(&image).map_err(|e| format!("no CodeView record in {dll_path}: {e}"))?;
	let pdb = PdbFile::open(std::path::Path::new(pdb_path)).map_err(|e| format!("cannot open {pdb_path}: {e}"))?;
	Ok((image, dll_id, pdb))
}

fn cmd_check(paths: &Paths) -> ExitCode {
	let (_, dll_id, mut pdb) = match load_pair(&paths.dll, &paths.pdb) {
		Ok(pair) => pair,
		Err(e) => {
			eprintln!("xtask-pdb check: {e}");
			return ExitCode::from(1);
		}
	};
	let pdb_id = match pdb.identity() {
		Ok(id) => id,
		Err(e) => {
			eprintln!("xtask-pdb check: cannot read PDB identity: {e}");
			return ExitCode::from(1);
		}
	};
	if identities_match(&dll_id, &pdb_id) {
		println!("MATCH: guid={} age={}", guid_string(&dll_id.guid), dll_id.age);
		ExitCode::SUCCESS
	} else {
		eprintln!(
			"MISMATCH: dll guid={} age={} vs pdb guid={} age={}",
			guid_string(&dll_id.guid),
			dll_id.age,
			guid_string(&pdb_id.guid),
			pdb_id.age
		);
		ExitCode::from(1)
	}
}

/// Resolve one wanted key against collected candidates and build its entry.
fn resolve_entry(
	key: &keys::WantedKey,
	candidates: &[(String, u32)],
	image: &troll8_resolve::pe::Image<'_>,
) -> Option<troll8_resolve::table::Entry> {
	let texts: Vec<&str> = candidates.iter().map(|(text, _)| text.as_str()).collect();
	let (resolution, kept) = resolve_key(key, &texts);
	match resolution {
		Resolution::Missing => {
			println!("  MISSING {}", key.demangled);
			None
		}
		Resolution::Ambiguous => {
			println!("  AMBIGUOUS {} ({} candidates):", key.demangled, kept.len());
			for text in kept.iter().take(8) {
				println!("    - {text}");
			}
			None
		}
		Resolution::Unique => {
			let wanted = kept[0];
			let rva = candidates.iter().find(|(text, _)| text == wanted).map(|(_, rva)| *rva).unwrap_or(0);
			if !image.is_executable(rva) {
				println!("  WARNING {} @0x{rva:X} is not in an executable section", key.demangled);
			}
			println!("  ok {} @0x{rva:X}", key.demangled);
			Some(troll8_resolve::table::Entry::Rva { rva, size: 0, provenance: troll8_resolve::table::Provenance::Pdb })
		}
	}
}

fn cmd_extract(paths: &Paths, out: &str, only: Option<Vec<String>>) -> ExitCode {
	let (image, dll_id, mut pdb) = match load_pair(&paths.dll, &paths.pdb) {
		Ok(pair) => pair,
		Err(e) => {
			eprintln!("xtask-pdb extract: {e}");
			return ExitCode::from(1);
		}
	};
	let pdb_id = match pdb.identity() {
		Ok(id) => id,
		Err(e) => {
			eprintln!("xtask-pdb extract: cannot read PDB identity: {e}");
			return ExitCode::from(1);
		}
	};
	if !identities_match(&dll_id, &pdb_id) {
		eprintln!("xtask-pdb extract: REFUSING mismatched pair (run `check` for details)");
		return ExitCode::from(1);
	}
	let sym_stream = match pdb.symrecord_stream() {
		Ok(index) => index,
		Err(e) => {
			eprintln!("xtask-pdb extract: no symbol stream: {e}");
			return ExitCode::from(1);
		}
	};
	let sections: Vec<u32> = image.sections().iter().map(|s| s.virtual_address).collect();
	let wanted: Vec<&keys::WantedKey> = WANTED_KEYS
		.iter()
		.filter(|key| only.as_ref().is_none_or(|list| list.iter().any(|name| name == key.demangled)))
		.collect();
	// Bucket demangled candidates per key. Only hint-matching records pay
	// for demangling; everything else streams past untouched.
	let mut candidates: BTreeMap<&str, Vec<(String, u32)>> = BTreeMap::new();
	let mut scanned = 0u64;
	let mut skipped_abs = 0u64;
	let scan = pdb.for_each_pubsym(sym_stream, &mut |sym| {
		scanned += 1;
		for key in &wanted {
			if let Some(hint) = key.decorated_hint {
				if !sym.name.contains(hint) {
					continue;
				}
			}
			let Some(demangled) = undecorate(&sym.name) else { continue };
			let Some(qualified) = qualified_name(&demangled) else { continue };
			if qualified != key.demangled {
				continue;
			}
			if sym.seg == 0 {
				skipped_abs += 1;
				continue;
			}
			let Some(va) = sections.get(sym.seg as usize - 1) else {
				continue;
			};
			candidates.entry(key.demangled).or_default().push((demangled, va + sym.offset));
		}
		Ok(true)
	});
	if let Err(e) = scan {
		eprintln!("xtask-pdb extract: symbol scan failed: {e}");
		return ExitCode::from(1);
	}
	println!("scanned {scanned} publics ({skipped_abs} absolute skipped)");
	let module_name = std::path::Path::new(&paths.dll)
		.file_name()
		.map(|n| n.to_string_lossy().into_owned())
		.unwrap_or_else(|| paths.dll.clone());
	let identity = troll8_resolve::table::ModuleIdentity::from_image(module_name, &image);
	let mut table = troll8_resolve::table::SymbolTable::new(identity);
	let mut missing = 0usize;
	for key in &wanted {
		let empty = Vec::new();
		let found = candidates.get(key.demangled).unwrap_or(&empty);
		match resolve_entry(key, found, &image) {
			Some(entry) => table.set(key.demangled, entry),
			None => missing += 1,
		}
	}
	let json = match table.to_json() {
		Ok(json) => json,
		Err(e) => {
			eprintln!("xtask-pdb extract: cannot serialise table: {e}");
			return ExitCode::from(1);
		}
	};
	if let Err(e) = std::fs::write(out, &json) {
		eprintln!("xtask-pdb extract: cannot write {out}: {e}");
		return ExitCode::from(1);
	}
	println!("wrote {out} ({} entries, {} missing)", table.entries.len(), missing);
	ExitCode::SUCCESS
}

fn cmd_list(paths: &Paths, filter: &str) -> ExitCode {
	let (image, _, mut pdb) = match load_pair(&paths.dll, &paths.pdb) {
		Ok(pair) => pair,
		Err(e) => {
			eprintln!("xtask-pdb list: {e}");
			return ExitCode::from(1);
		}
	};
	let sym_stream = match pdb.symrecord_stream() {
		Ok(index) => index,
		Err(e) => {
			eprintln!("xtask-pdb list: no symbol stream: {e}");
			return ExitCode::from(1);
		}
	};
	let sections: Vec<u32> = image.sections().iter().map(|s| s.virtual_address).collect();
	let mut shown = 0usize;
	let scan = pdb.for_each_pubsym(sym_stream, &mut |sym| {
		if !sym.name.contains(filter) {
			return Ok(true);
		}
		if shown >= 200 {
			return Ok(false);
		}
		let rva = if sym.seg == 0 { None } else { sections.get(sym.seg as usize - 1).map(|va| va + sym.offset) };
		match rva {
			Some(rva) => match undecorate(&sym.name).as_deref().and_then(qualified_name) {
				Some(demangled) => println!("0x{rva:X} {}  [{demangled}]", sym.name),
				None => println!("0x{rva:X} {}", sym.name),
			},
			None => println!("(absolute) {}", sym.name),
		}
		shown += 1;
		Ok(true)
	});
	if let Err(e) = scan {
		eprintln!("xtask-pdb list: scan failed: {e}");
		return ExitCode::from(1);
	}
	println!("{shown} matches (capped at 200)");
	ExitCode::SUCCESS
}

fn take_value(args: &[String], i: &mut usize, flag: &str) -> Option<String> {
	if args.get(*i).map(String::as_str) == Some(flag) {
		let value = args.get(*i + 1).cloned();
		*i += 2;
		value
	} else {
		None
	}
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let Some(command) = args.first().map(String::as_str) else {
		println!("{}", usage());
		return ExitCode::SUCCESS;
	};
	if command == "--help" || command == "-h" {
		println!("{}", usage());
		return ExitCode::SUCCESS;
	}
	let mut dll: Option<String> = None;
	let mut pdb: Option<String> = None;
	let mut out: Option<String> = None;
	let mut keys: Option<String> = None;
	let mut filter: Option<String> = None;
	let mut i = 1;
	while i < args.len() {
		if let Some(value) = take_value(&args, &mut i, "--dll") {
			dll = Some(value);
		} else if let Some(value) = take_value(&args, &mut i, "--pdb") {
			pdb = Some(value);
		} else if let Some(value) = take_value(&args, &mut i, "--out") {
			out = Some(value);
		} else if let Some(value) = take_value(&args, &mut i, "--keys") {
			keys = Some(value);
		} else if let Some(value) = take_value(&args, &mut i, "--filter") {
			filter = Some(value);
		} else {
			eprintln!("xtask-pdb: unexpected argument `{}`\n{}", args[i], usage());
			return ExitCode::from(2);
		}
	}
	let (Some(dll), Some(pdb)) = (dll, pdb) else {
		eprintln!("xtask-pdb: --dll and --pdb are required\n{}", usage());
		return ExitCode::from(2);
	};
	let paths = Paths { dll, pdb };
	match command {
		"check" => cmd_check(&paths),
		"extract" => {
			let Some(out) = out else {
				eprintln!("xtask-pdb extract: --out is required\n{}", usage());
				return ExitCode::from(2);
			};
			cmd_extract(&paths, &out, keys.map(|list| list.split(',').map(str::to_string).collect()))
		}
		"list" => {
			let Some(filter) = filter else {
				eprintln!("xtask-pdb list: --filter is required\n{}", usage());
				return ExitCode::from(2);
			};
			cmd_list(&paths, &filter)
		}
		other => {
			eprintln!("xtask-pdb: unknown command `{other}`\n{}", usage());
			ExitCode::from(2)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn pdb_id(guid: [u8; 16], age: u32) -> PdbId {
		PdbId { guid, age, path: String::new() }
	}

	#[test]
	fn identity_gate_needs_guid_and_age() {
		let dll = pdb_id([7u8; 16], 1);
		let same = troll8_resolve::pdb::PdbIdentity { guid: [7u8; 16], age: 1 };
		assert!(identities_match(&dll, &same));
		let other_age = troll8_resolve::pdb::PdbIdentity { guid: [7u8; 16], age: 2 };
		assert!(!identities_match(&dll, &other_age), "age drift still refuses exact addresses");
		let other_guid = troll8_resolve::pdb::PdbIdentity { guid: [8u8; 16], age: 1 };
		assert!(!identities_match(&dll, &other_guid));
	}
}
