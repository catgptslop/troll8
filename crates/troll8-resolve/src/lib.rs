//! Locating functions and data inside an already-loaded module.
//!
//! # Why this exists instead of a forked `rusty_v8`
//!
//! The obvious approach is to fork `rusty_v8`, teach it to take function
//! pointers from `chrome.dll` instead of from its own bundled copy of V8, and
//! build that. It does not work, for one reason: `rusty_v8`'s entire model is
//! that *you own the V8*. It links a statically-linked copy of V8 (hundreds of
//! megabytes of archive) and every `v8::` call goes straight into it, bound at
//! link time. A process that already has a V8 then has two, and yours is
//! useless for the job: it has its own heap, its own isolates, and no
//! visibility whatsoever into the page's JavaScript.
//!
//! What is actually needed is much narrower than a V8 binding. The set of V8
//! entry points we need are a few dozen addresses that we call through pointers
//! we resolve at runtime. That is what this crate is: PE parsing, unwind data,
//! pattern matching, and a versioned table saying where things are.
//!
//! # The two hard constraints
//!
//! **Chromium exports no V8 symbols.** `chrome.exe` exports
//! `GetHandleVerifier` and `IsSandboxedProcess`; `chrome.dll` exports a handful
//! of unrelated names. `GetProcAddress` cannot reach `v8::Isolate::GetCurrent` or
//! anything in `v8::internal::`. A PDB, or signature scanning, is not one option
//! among several - it is the only mechanism.
//!
//! **Most of `v8::internal::` is unreachable even with a PDB.** V8 marks internal
//! API `V8_EXPORT_PRIVATE`, which means *hidden*: present in the symbol table
//! but absent from the binary's export table and not callable through an
//! ordinary link. Several things we would like - the GC heap iterator, the
//! caller accessor - are additionally declared only inline in headers, so no
//! symbol exists to resolve at all. See `troll8-v8` for what we do about it.
//!
//! # Layout
//!
//! - [`pe`] - PE/COFF reader that works on a file *or* a mapped image
//! - [`codeview`] - PDB identity (GUID/age) from debug directory records
//! - [`pdb`] - public symbols out of a PDB file (MSF container + DBI +
//!   symbol-record scan), dependency-free and positioned-IO only
//! - [`pdata`] - code address -> function entry point, via unwind data
//! - [`pattern`] - wildcard byte-pattern matching for builds with no PDB
//! - [`table`] - the on-disk artifact: versioned, identity-checked
//! - [`resolve`] - table entry -> callable address, with provenance
//! - [`module`] - find an already-loaded module

pub mod codeview;
pub mod error;
pub mod module;
pub mod pattern;
pub mod pdata;
pub mod pdb;
pub mod pe;
pub mod resolve;
pub mod table;

#[cfg(test)]
mod testpe;

pub use codeview::{PdbId, find_pdb_id, module_file_name, parse_codeview, symsrv_url};
pub use error::{Error, Result};
pub use module::Module;
pub use pattern::{Pattern, Prologue};
pub use pdata::{FunctionTable, RuntimeFunction};
pub use pdb::{PdbFile, PdbIdentity, PubSym};
pub use resolve::{Bound, Chain, Resolved, Resolver, ResolverCtx};
pub use table::{AddressKind, Entry, ModuleIdentity, Provenance, SignatureSpan, SymbolTable};
