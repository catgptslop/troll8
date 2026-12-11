//! The on-disk artifact that makes all of this reproducible: a versioned,
//! identity-checked table of symbol locations.
//!
//! Reading a PDB and calling the right functions is the happy path. What
//! actually happens week to week is that the target browser auto-updates and
//! every address is wrong. The table is designed so that this failure is
//! *detectable* rather than catastrophic: it carries the identity of the build
//! it was generated from, and [`SymbolTable::validate`] refuses to hand out a
//! single address unless the module in memory matches.

use crate::codeview::PdbId;
use crate::error::{Error, Result};
use crate::pattern::{Pattern, Prologue};
use crate::pe::Image;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;

/// How an entry was located, carried through to the final report.
///
/// This is not decoration: when something misbehaves you need to know whether
/// you are on a hard PDB address or a heuristic signature match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
	/// Exact RVA from a PDB.
	Pdb,
	/// Found by scanning for a byte pattern.
	#[default]
	Signature,
	/// From the PE export table.
	Export,
	/// Hand-maintained (e.g. a build-time constant baked into the engine).
	Manual,
}

/// What a resolved address means, which decides how much we trust it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddressKind {
	/// Verified function entry point.
	FunctionEntry,
	/// Entry point asserted, but from a signature rather than unwind data.
	AssumedFunctionEntry,
	/// Points at data (a vtable slot, a global, a jump table).
	Data,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Entry {
	/// Hard address, from a PDB. Only valid for the exact build identified by
	/// [`ModuleIdentity`].
	Rva { rva: u32, size: u32, provenance: Provenance },
	/// Byte pattern, for builds we have no PDB for. `span` says how to turn the
	/// match into an address.
	Signature {
		pattern: String,
		span: SignatureSpan,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		prologue: Option<String>,
		#[serde(default)]
		provenance: Provenance,
	},
	/// Offset within a struct (or the vtable of a class).
	Field { offset: u32, size: u32, provenance: Provenance },
	/// A plain per-build numeric fact, e.g. an enum discriminant like
	/// `v8::internal::InstanceType::JS_BOUND_FUNCTION`, or a flag word.
	/// Resolvers ignore it (there is no address to bind); consumers read it
	/// with [`SymbolTable::get`] and interpret it themselves.
	Constant { value: u64, provenance: Provenance },
	/// Deliberately empty. Records *why* a capability is missing so the API can
	/// degrade with a message instead of crashing.
	Unsupported { reason: String },
}

impl Entry {
	pub fn provenance(&self) -> Option<Provenance> {
		match self {
			Entry::Rva { provenance, .. }
			| Entry::Signature { provenance, .. }
			| Entry::Field { provenance, .. }
			| Entry::Constant { provenance, .. } => Some(*provenance),
			Entry::Unsupported { .. } => None,
		}
	}

	pub fn is_unsupported(&self) -> bool {
		matches!(self, Entry::Unsupported { .. })
	}
}

/// How a signature match becomes an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureSpan {
	/// Map the match through `.pdata` to the containing function's start.
	FunctionStart,
	/// The match itself is the entry point.
	MatchAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleIdentity {
	pub name: String,
	pub machine: u16,
	pub size_of_image: u32,
	pub time_date_stamp: u32,
	#[serde(default)]
	pub pdb: Option<PdbId>,
}

impl ModuleIdentity {
	pub fn from_image(name: impl Into<String>, image: &Image<'_>) -> Self {
		ModuleIdentity {
			name: name.into(),
			machine: image.machine,
			size_of_image: image.size_of_image,
			time_date_stamp: image.time_date_stamp,
			pdb: crate::codeview::find_pdb_id(image).ok(),
		}
	}

	/// Reject the table unless it was generated for this exact module.
	///
	/// `size_of_image` and `time_date_stamp` are checked first because they are
	/// free and catch the overwhelming majority of updates. The PDB GUID is
	/// checked when both sides have one.
	pub fn check(&self, actual: &ModuleIdentity) -> Result<()> {
		let mismatch = |field: &str, expected: String, actual: String| {
			Err(Error::IdentityMismatch { field: field.to_string(), expected, actual })
		};
		if self.machine != actual.machine {
			return mismatch("machine", self.machine.to_string(), actual.machine.to_string());
		}
		if self.size_of_image != actual.size_of_image {
			return mismatch("size_of_image", self.size_of_image.to_string(), actual.size_of_image.to_string());
		}
		if self.time_date_stamp != actual.time_date_stamp {
			return mismatch("time_date_stamp", self.time_date_stamp.to_string(), actual.time_date_stamp.to_string());
		}
		match (&self.pdb, &actual.pdb) {
			(Some(expected), Some(actual_pdb)) if !expected.same_build(actual_pdb) => {
				return mismatch("pdb_guid", expected.guid_string(), actual_pdb.guid_string());
			}
			// One side lacking a PDB is not a contradiction: a stripped module can
			// be a legitimate target for a signature-only table.
			_ => {}
		}
		Ok(())
	}
}

/// A generated symbol table: the whole contract between "one offline run
/// against one specific build" and "the code running inside a game process".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolTable {
	pub schema: u32,
	pub module: ModuleIdentity,
	/// Keyed by a *demangled, engine-level* name such as
	/// `v8::Isolate::GetCurrent`, never by a decorated MSVC name.
	///
	/// Matching demangled names is what lets the same extractor work across
	/// toolchains and across engines: nothing in the pipeline has to know how
	/// MSVC decorates a static member function.
	pub entries: BTreeMap<String, Entry>,
	/// Free-form notes carried from generation time, e.g. "requires
	/// v8_enable_pointer_compression=false".
	#[serde(default)]
	pub notes: BTreeMap<String, String>,
}

impl SymbolTable {
	pub fn new(module: ModuleIdentity) -> Self {
		SymbolTable { schema: SCHEMA_VERSION, module, entries: BTreeMap::new(), notes: BTreeMap::new() }
	}

	pub fn set(&mut self, key: impl Into<String>, entry: Entry) {
		self.entries.insert(key.into(), entry);
	}

	pub fn get(&self, key: &str) -> Result<&Entry> {
		self.entries.get(key).ok_or_else(|| Error::NotFound { key: key.to_string() })
	}

	pub fn to_json(&self) -> Result<String> {
		serde_json::to_string_pretty(self).map_err(|e| Error::Malformed(format!("serialising table: {e}")))
	}

	pub fn from_json(text: &str) -> Result<Self> {
		let table: SymbolTable =
			serde_json::from_str(text).map_err(|e| Error::Malformed(format!("parsing table: {e}")))?;
		if table.schema != SCHEMA_VERSION {
			return Err(Error::IdentityMismatch {
				field: "schema".into(),
				expected: SCHEMA_VERSION.to_string(),
				actual: table.schema.to_string(),
			});
		}
		Ok(table)
	}

	/// Hard gate: is this table allowed to be used against this module at all?
	pub fn validate(&self, actual: &ModuleIdentity) -> Result<()> {
		self.module.check(actual)
	}

	/// The prologue check for signature entries, evaluated at a resolved RVA.
	///
	/// Callers pass the module bytes plus the RVA; the pattern must match at the
	/// function's first byte.
	pub fn verify_prologue(&self, key: &str, image: &Image<'_>, rva: u32) -> Result<()> {
		let Entry::Signature { prologue: Some(spec), .. } = self.get(key)? else {
			return Ok(());
		};
		let probe = Prologue::parse(spec)?;
		let bytes = image
			.slice(rva, probe.pattern.len())
			.ok_or_else(|| Error::NotCallable { key: key.into(), reason: "RVA outside image".into() })?;
		if probe.verify(bytes) {
			Ok(())
		} else {
			Err(Error::IdentityMismatch {
				field: format!("prologue:{key}"),
				expected: spec.clone(),
				actual: bytes.iter().map(|b| format!("{b:02X}")).collect(),
			})
		}
	}

	pub fn signature_pattern(&self, key: &str) -> Result<Option<(&str, SignatureSpan)>> {
		match self.get(key)? {
			Entry::Signature { pattern, span, .. } => Ok(Some((pattern, *span))),
			_ => Ok(None),
		}
	}

	pub fn compile_pattern(&self, key: &str) -> Result<Option<(Pattern, SignatureSpan)>> {
		Ok(self.signature_pattern(key)?.map(|(spec, span)| (Pattern::parse(spec).expect("pattern validated at generation"), span)))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn identity() -> ModuleIdentity {
		ModuleIdentity {
			name: "chrome.dll".into(),
			machine: 0x8664,
			size_of_image: 0x1000,
			time_date_stamp: 0x1234,
			pdb: Some(PdbId { guid: [7u8; 16], age: 1, path: String::new() }),
		}
	}

	#[test]
	fn roundtrips_through_json() {
		let mut t = SymbolTable::new(identity());
		t.set(
			"v8::Isolate::GetCurrent",
			Entry::Rva { rva: 0x1234, size: 0x40, provenance: Provenance::Pdb },
		);
		t.set(
			"v8::internal::Heap::CollectAllGarbage",
			Entry::Unsupported { reason: "V8_EXPORT_PRIVATE".into() },
		);
		t.set(
			"v8::Object::SetPrivate",
			Entry::Signature {
				pattern: "48 89 5C 24 ?? 48 8B F0".into(),
				span: SignatureSpan::FunctionStart,
				prologue: Some("40 55 56 57".into()),
				provenance: Provenance::Signature,
			},
		);
		t.set("v8::internal::Isolate::heap_", Entry::Field { offset: 0x318, size: 8, provenance: Provenance::Pdb });
		// Arbitrary value: the roundtrip only proves constants survive
		// serialisation. Real values come per-build out of the PDB via
		// xtask-pdb and must never be hardcoded.
		t.set(
			"v8::internal::InstanceType::JS_BOUND_FUNCTION",
			Entry::Constant { value: 0x1234_5678, provenance: Provenance::Pdb },
		);

		let text = t.to_json().unwrap();
		let back = SymbolTable::from_json(&text).unwrap();
		assert_eq!(t, back);
	}

	#[test]
	fn rejects_wrong_schema() {
		let t = SymbolTable::new(identity());
		let text = t.to_json().unwrap().replace("\"schema\": 1", "\"schema\": 99");
		assert!(matches!(SymbolTable::from_json(&text), Err(Error::IdentityMismatch { .. })));
	}

	#[test]
	fn identity_check_rejects_other_builds() {
		let t = SymbolTable::new(identity());
		t.validate(&identity()).unwrap();

		let mut other = identity();
		other.size_of_image += 0x1000;
		assert!(t.validate(&other).is_err());

		let mut other = identity();
		other.time_date_stamp = 9;
		assert!(t.validate(&other).is_err());

		let mut other = identity();
		other.pdb = Some(PdbId { guid: [8u8; 16], age: 1, path: String::new() });
		assert!(t.validate(&other).is_err());
	}

	#[test]
	fn stripped_module_does_not_trip_identity_check() {
		let mut table_identity = identity();
		table_identity.pdb = None;
		let t = SymbolTable::new(table_identity);
		// Actual module has a PDB, table does not claim one: fine.
		t.validate(&identity()).unwrap();
	}
}
