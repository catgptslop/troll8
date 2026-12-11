//! Turning table entries into callable addresses.
//!
//! Three sources, in descending order of trust:
//!
//! 1. [`ExportResolver`] — the PE export table. Only works if the host actually
//!    exports the symbol, which for Chromium's V8 it does not, but it is
//!    correct when it does and it is free to check.
//! 2. [`RvaResolver`] — hard addresses from a PDB, gated on the build identity
//!    matching.
//! 3. [`PatternResolver`] — byte-pattern scanning plus `.pdata` to recover the
//!    function entry point.
//!
//! [`Chain`] runs them in that order and reports which one answered, so a
//! working setup can migrate from signatures to PDB addresses entry by entry
//! without changing any call sites.

use crate::error::{Error, Result};
use crate::pattern::Pattern;
use crate::pdata::FunctionTable;
use crate::table::{AddressKind, Entry, ModuleIdentity, Provenance, SignatureSpan, SymbolTable};
use crate::pe::Image;
use std::collections::BTreeMap;

/// A located address plus how much we trust it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
	/// Absolute address. `base + rva`.
	pub address: usize,
	pub rva: u32,
	pub kind: AddressKind,
	pub provenance: Provenance,
}

/// Everything a resolver needs. Bundled because every source needs all of it.
pub struct ResolverCtx<'a> {
	pub image: &'a Image<'a>,
	pub table: &'a SymbolTable,
	/// Load address of the module in this process.
	pub base: usize,
	/// Identity of the module as it is *now*, for the build check.
	pub actual: &'a ModuleIdentity,
}

pub trait Resolver {
	fn name(&self) -> &'static str;
	fn resolve(&self, key: &str, ctx: &ResolverCtx<'_>) -> Result<Resolved>;
}

/// Checks `module_base + rva` really lands in executable code.
fn require_executable(key: &str, ctx: &ResolverCtx<'_>, rva: u32) -> Result<u32> {
	if !ctx.image.is_executable(rva) {
		return Err(Error::NotCallable {
			key: key.into(),
			reason: format!("RVA 0x{rva:X} is not inside an executable section"),
		});
	}
	Ok(rva)
}

fn class_for(provenance: Provenance, entry_point_confirmed: bool) -> AddressKind {
	match (provenance, entry_point_confirmed) {
		(Provenance::Pdb, true) => AddressKind::FunctionEntry,
		(Provenance::Pdb, false) => AddressKind::AssumedFunctionEntry,
		(Provenance::Export, true) => AddressKind::FunctionEntry,
		_ => AddressKind::AssumedFunctionEntry,
	}
}

/// Hard addresses straight out of a PDB.
pub struct RvaResolver;

/// Byte-pattern scanning.
pub struct PatternResolver;

/// Reads the PE export directory.
pub struct ExportResolver;

/// Tries each resolver in turn.
pub struct Chain {
	resolvers: Vec<Box<dyn Resolver>>,
}

impl RvaResolver {
	pub fn new() -> Self {
		RvaResolver
	}
}

impl PatternResolver {
	pub fn new() -> Self {
		PatternResolver
	}
}

impl ExportResolver {
	pub fn new() -> Self {
		ExportResolver
	}
}

impl Default for RvaResolver {
	fn default() -> Self {
		Self::new()
	}
}
impl Default for PatternResolver {
	fn default() -> Self {
		Self::new()
	}
}
impl Default for ExportResolver {
	fn default() -> Self {
		Self::new()
	}
}

impl Resolver for RvaResolver {
	fn name(&self) -> &'static str {
		"pdb-rva"
	}

	fn resolve(&self, key: &str, ctx: &ResolverCtx<'_>) -> Result<Resolved> {
		let entry = ctx.table.get(key)?;
		let Entry::Rva { rva, provenance, .. } = entry else {
			return Err(Error::NotFound { key: key.into() });
		};

		// Only exact-build tables get this far. A signature table is
		// intentionally build-independent and must not be gated.
		if *provenance == Provenance::Pdb {
			ctx.table.module.check(ctx.actual)?;
		}

		require_executable(key, ctx, *rva)?;

		// A PDB-derived function entry point is still only a guess until the
		// unwind data agrees, and checking costs nothing.
		let confirmed = FunctionTable::from_image(ctx.image)
			.and_then(|t| t.function_start(*rva))
			.is_some_and(|start| start == *rva);

		Ok(Resolved {
			address: ctx.base + *rva as usize,
			rva: *rva,
			kind: class_for(*provenance, confirmed),
			provenance: *provenance,
		})
	}
}

impl Resolver for PatternResolver {
	fn name(&self) -> &'static str {
		"signature"
	}

	fn resolve(&self, key: &str, ctx: &ResolverCtx<'_>) -> Result<Resolved> {
		let (pattern, span, provenance) = match ctx.table.get(key)? {
			Entry::Signature { pattern, span, provenance, .. } => (pattern, *span, *provenance),
			_ => return Err(Error::NotFound { key: key.into() }),
		};
		let pattern = Pattern::parse(pattern)?;

		let mut hits: Vec<u32> = Vec::new();
		for section in ctx.image.code_sections() {
			let Some(bytes) = ctx.image.section_bytes(section) else {
				continue;
			};
			// Offsets are relative to the section; rebase them onto the image.
			for at in pattern.find_all(bytes) {
				let Some(rva) = at.checked_add(section.virtual_address as usize).and_then(|v| u32::try_from(v).ok()) else {
					continue;
				};
				hits.push(rva);
			}
		}

		match hits.len() {
			0 => Err(Error::NotFound { key: key.into() }),
			1 => {
				let hit = hits[0];
				let (rva, confirmed) = match span {
					SignatureSpan::MatchAddress => (hit, true),
					SignatureSpan::FunctionStart => match FunctionTable::from_image(ctx.image)
						.and_then(|t| t.function_start(hit))
					{
						Some(start) => (start, true),
						// No unwind record: leaf function, or our hit landed in
						// padding. Use the hit but stop calling it a verified
						// entry point.
						None => (hit, false),
					},
				};
				require_executable(key, ctx, rva)?;
				// Build the same way an RVA is, so a resolved signature is held
				// to the same standard.
				if provenance == Provenance::Signature {
					ctx.table.verify_prologue(key, ctx.image, rva)?;
				}
				Ok(Resolved {
					address: ctx.base + rva as usize,
					rva,
					kind: class_for(provenance, confirmed),
					provenance,
				})
			}
			n => Err(Error::Ambiguous { key: key.into(), hits: n }),
		}
	}
}

impl Resolver for ExportResolver {
	fn name(&self) -> &'static str {
		"export"
	}

	fn resolve(&self, key: &str, ctx: &ResolverCtx<'_>) -> Result<Resolved> {
		let rva = ctx
			.image
			.export_rva(key)
			.ok_or_else(|| Error::NotFound { key: key.into() })?;
		if rva == 0 {
			return Err(Error::NotCallable { key: key.into(), reason: "forwarded export".into() });
		}
		require_executable(key, ctx, rva)?;
		Ok(Resolved {
			address: ctx.base + rva as usize,
			rva,
			kind: class_for(Provenance::Export, true),
			provenance: Provenance::Export,
		})
	}
}

/// Key -> (resolved address, per-resolver errors).
pub type Bindings = BTreeMap<String, Bound>;

#[derive(Debug, Clone)]
pub struct Bound {
	pub resolved: Resolved,
	/// Which resolver won.
	pub via: &'static str,
	/// Why the other resolvers did not. Empty when only one was tried.
	pub rejected: Vec<(String, Error)>,
}

impl Chain {
	/// Defaults to the full ladder: exports, then PDB RVAs, then signatures.
	pub fn new() -> Self {
		Chain { resolvers: vec![Box::new(ExportResolver::new()), Box::new(RvaResolver::new()), Box::new(PatternResolver::new())] }
	}

	/// A signature-only chain, for engines whose PDBs we do not have.
	pub fn signatures_only() -> Self {
		Chain { resolvers: vec![Box::new(PatternResolver::new())] }
	}

	pub fn with(mut self, resolver: Box<dyn Resolver>) -> Self {
		self.resolvers.push(resolver);
		self
	}

	/// Resolve one key, reporting which resolver answered.
	pub fn bind(&self, key: &str, ctx: &ResolverCtx<'_>) -> Result<Bound> {
		let mut rejected = Vec::new();
		for resolver in &self.resolvers {
			match resolver.resolve(key, ctx) {
				Ok(resolved) => return Ok(Bound { resolved, via: resolver.name(), rejected }),
				Err(e) => rejected.push((resolver.name().to_string(), e)),
			}
		}
		// Prefer the identity mismatch if that is what happened: "you rebuilt the
		// browser" is a more useful error than "symbol not found". Otherwise
		// prefer a specific failure (ambiguous match, uncallable address) over
		// a generic NotFound, so callers can tell "matched twice" apart from
		// "matched nowhere".
		for (_, e) in &rejected {
			if matches!(e, Error::IdentityMismatch { .. }) {
				return Err(e.clone());
			}
		}
		for (_, e) in &rejected {
			if !matches!(e, Error::NotFound { .. }) {
				return Err(e.clone());
			}
		}
		Err(Error::NotFound { key: key.into() })
	}

	/// Resolve many keys, collecting failures instead of stopping at the first.
	///
	/// Partial success is the useful behaviour at startup: one unavailable
	/// capability should not cost you the other twenty.
	pub fn bind_all(&self, keys: &[&str], ctx: &ResolverCtx<'_>) -> (Bindings, BTreeMap<String, Error>) {
		let mut ok = Bindings::new();
		let mut errs = BTreeMap::new();
		for key in keys {
			match self.bind(key, ctx) {
				Ok(b) => {
					ok.insert((*key).to_string(), b);
				}
				Err(e) => {
					errs.insert((*key).to_string(), e);
				}
			}
		}
		(ok, errs)
	}
}

impl Default for Chain {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::codeview::PdbId;
	use crate::table::{Entry, Provenance, SignatureSpan};

	#[test]
	fn identity_mismatch_is_preferred_over_not_found() {
		// A table built for another browser must say so, even when the key
		// would otherwise look merely absent.
		let mut table = SymbolTable::new(ModuleIdentity {
			name: "chrome.dll".into(),
			machine: 0x8664,
			size_of_image: 0x1000,
			time_date_stamp: 1,
			pdb: None,
		});
		table.set(
			"v8::Isolate::GetCurrent",
			Entry::Rva { rva: 0x2000, size: 0x40, provenance: Provenance::Pdb },
		);
		let actual = ModuleIdentity { time_date_stamp: 2, ..table.module.clone() };
		let bytes = crate::testpe::synthetic(0x1000);
		let image = Image::parse(&bytes, crate::pe::ImageKind::File).unwrap();
		let ctx = ResolverCtx { image: &image, table: &table, base: 0x140000000, actual: &actual };
		let err = Chain::new().bind("v8::Isolate::GetCurrent", &ctx).unwrap_err();
		assert!(matches!(err, Error::IdentityMismatch { .. }), "{err:?}");
	}

	#[test]
	fn unsupported_entry_reports_as_not_found_with_its_own_reason() {
		let mut table = SymbolTable::new(ModuleIdentity {
			name: "m.dll".into(),
			machine: 0x8664,
			size_of_image: 0x1000,
			time_date_stamp: 1,
			pdb: None,
		});
		table.set(
			"v8::internal::Heap::CollectAllGarbage",
			Entry::Unsupported { reason: "V8_EXPORT_PRIVATE".into() },
		);
		let bytes = crate::testpe::synthetic(0x1000);
		let image = Image::parse(&bytes, crate::pe::ImageKind::File).unwrap();
		let ctx = ResolverCtx { image: &image, table: &table, base: 0, actual: &table.module };
		let err = Chain::new().bind("v8::internal::Heap::CollectAllGarbage", &ctx).unwrap_err();
		assert!(matches!(err, Error::NotFound { .. }), "{err:?}");
		assert!(table.get("v8::internal::Heap::CollectAllGarbage").unwrap().is_unsupported());
	}

	#[test]
	fn ambiguous_signature_is_refused() {
		let mut table = SymbolTable::new(ModuleIdentity {
			name: "m.dll".into(),
			machine: 0x8664,
			size_of_image: 0x1000,
			time_date_stamp: 1,
			pdb: None,
		});
		table.set(
			"dup",
			Entry::Signature {
				pattern: "90 90 90 90".into(),
				span: SignatureSpan::MatchAddress,
				prologue: None,
				provenance: Provenance::Signature,
			},
		);
		let mut bytes = crate::testpe::synthetic(0x1000);
		// Plant the pattern twice inside .text.
		let text_va = crate::testpe::TEXT_VA as usize;
		bytes[text_va + 0x10..text_va + 0x14].copy_from_slice(&[0x90, 0x90, 0x90, 0x90]);
		bytes[text_va + 0x40..text_va + 0x44].copy_from_slice(&[0x90, 0x90, 0x90, 0x90]);
		let image = Image::parse(&bytes, crate::pe::ImageKind::File).unwrap();
		let ctx = ResolverCtx { image: &image, table: &table, base: 0, actual: &table.module };
		let err = Chain::new().bind("dup", &ctx).unwrap_err();
		assert!(matches!(err, Error::Ambiguous { hits: 2, .. }), "{err:?}");
	}

	#[test]
	fn pdb_id_guard_uses_guid_not_age() {
		let a = PdbId { guid: [1u8; 16], age: 1, path: String::new() };
		let b = PdbId { guid: [1u8; 16], age: 99, path: String::new() };
		assert!(a.same_build(&b));
	}
}
