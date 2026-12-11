//! Reading a bound function's `this` straight from the heap.
//!
//! A `JSBoundFunction` keeps its bound `this` in an ordinary object field
//! (`bound_this`), invisible to JavaScript. No V8 function needs to be called
//! to read it: given the field offset from the symbol table, this is a pure
//! memory read plus tag arithmetic. That makes `getBoundThis` the one feature
//! that works *before* the engine is entered — no isolate, no handle scope,
//! no function pointers.
//!
//! # What must come from the table (per build, never hardcoded)
//!
//! - [`KEY_BOUND_THIS_FIELD`]: a `Field` entry with the byte offset of
//!   `bound_this` inside `JSBoundFunction`. Its `size` also selects the
//!   pointer width: 4 means compressed (32-bit tagged fields), 8 means full
//!   pointers.
//! - [`KEY_MAP_INSTANCE_TYPE`] + [`KEY_BOUND_FUNCTION_TYPE`] (optional but
//!   strongly recommended): a `Field` entry for the instance-type slot inside
//!   `Map`, plus a `Constant` entry with the numeric `JS_BOUND_FUNCTION`
//!   discriminant. When both are present the read verifies the object really
//!   is a bound function first; when either is missing verification is
//!   skipped and a non-bound-function input yields whatever bytes happen to
//!   sit at that offset (garbage in, garbage out — still memory-safe, since
//!   nothing is dereferenced blindly, but garbage).
//! - Table note `v8_enable_pointer_compression = true|false` (optional): when
//!   present it must agree with the width implied by the field size, otherwise
//!   binding fails loudly instead of misreading every pointer.
//!
//! # Tagging rules assumed (stable across V8 versions)
//!
//! - The lowest bit discriminates: 0 means Smi, 1 means heap-object reference
//!   (with the bit cleared to obtain the address payload).
//! - Compressed Smis hold a 31-bit payload: `value = (word as i32) >> 1`.
//! - Compressed heap references are zero-extended uint32 offsets from the
//!   pointer-compression cage base, which is the 4 GiB-aligned base of the
//!   4 GiB region containing any known heap object.
//! - Uncompressed 64-bit Smis are decoded as `((word as i64) >> 32) as i32`.
//!   **Verify this against your build's `smi.h` before trusting Smi values
//!   from uncompressed heaps**; every current Chromium build uses pointer
//!   compression, so this path is a fallback.

use troll8_core::{EngineError, Result};
use troll8_resolve::{Entry, SymbolTable};

/// Table key for the `bound_this` field offset inside `JSBoundFunction`.
pub const KEY_BOUND_THIS_FIELD: &str = "v8::internal::JSBoundFunction::bound_this";
/// Table key for the instance-type slot offset inside `Map` (verification).
pub const KEY_MAP_INSTANCE_TYPE: &str = "v8::internal::Map::instance_type";
/// Table key for the numeric `JS_BOUND_FUNCTION` discriminant (verification).
pub const KEY_BOUND_FUNCTION_TYPE: &str = "v8::internal::InstanceType::JS_BOUND_FUNCTION";
/// Table note declaring the build's pointer-compression mode.
pub const NOTE_PTR_COMPR: &str = "v8_enable_pointer_compression";

/// Size of the pointer-compression cage: 4 GiB, base-aligned.
const CAGE_SIZE: u64 = 0x1_0000_0000;
/// Lowest-bit tag: 0 = Smi, 1 = heap-object reference.
const SMI_TAG_MASK: u64 = 1;

/// A raw V8 tagged value read from the heap: either a Smi or a
/// (possibly still compressed) heap-object reference.
///
/// Owned bits with no lifetime. Turning a heap reference into a live `Handle`
/// still needs a `Scope` (future work); inspecting Smis and addresses works
/// immediately via the helpers below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaggedValue {
	raw: u64,
	compressed: bool,
}

impl TaggedValue {
	pub fn raw(&self) -> u64 {
		self.raw
	}

	/// Whether `raw` was read from a 32-bit (compressed) field.
	pub fn is_compressed(&self) -> bool {
		self.compressed
	}

	pub fn is_smi(&self) -> bool {
		self.raw & SMI_TAG_MASK == 0
	}

	pub fn is_heap_object(&self) -> bool {
		!self.is_smi()
	}

	/// Smi payload, or `None` for heap references.
	///
	/// Compressed decoding (`(word as i32) >> 1`) reflects the stable V8
	/// scheme. The uncompressed 64-bit formula is our best reconstruction —
	/// see the module docs — and must be verified per build.
	pub fn smi_value(&self) -> Option<i32> {
		if !self.is_smi() {
			return None;
		}
		if self.compressed {
			Some((self.raw as u32 as i32) >> 1)
		} else {
			Some(((self.raw as i64) >> 32) as i32)
		}
	}

	/// Payload with the heap-object tag cleared (low 32 bits for compressed
	/// values, full word otherwise). Still cage-relative when compressed; use
	/// [`decompress`] with the cage base for an absolute address.
	pub fn payload(&self) -> u64 {
		self.raw & !SMI_TAG_MASK
	}
}

/// Absolute address of a compressed heap reference.
///
/// `cage_base` is the 4 GiB-aligned base of the cage (see
/// [`cage_base_for`]). Returns `None` for Smis.
pub fn decompress(value: TaggedValue, cage_base: u64) -> Option<u64> {
	if !value.is_heap_object() || !value.compressed {
		return None;
	}
	Some(cage_base + (value.payload() & 0xFFFF_FFFF))
}

/// Cage base for a known heap object address: the 4 GiB-aligned base of the
/// region containing it.
pub fn cage_base_for(object_address: u64) -> u64 {
	object_address & !(CAGE_SIZE - 1)
}

/// How to find and verify the bound-`this` slot. Built once per table via
/// [`bound_function_layout`]; the read itself ([`read_bound_this`]) is then
/// pure arithmetic over this data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundFunctionLayout {
	/// True when tagged fields are 32-bit (pointer compression on).
	pub compressed: bool,
	/// Byte offset of the `bound_this` slot inside the bound-function object.
	pub bound_this_offset: u32,
	/// Instance-type verification, or `None` when the table lacks the keys.
	pub map_check: Option<MapCheck>,
}

/// Map-based bound-function verification: read `size` bytes at
/// `map + instance_type_offset` and require `expected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapCheck {
	pub instance_type_offset: u32,
	/// 1, 2, 4 or 8; anything else is rejected at layout time.
	pub instance_type_size: u8,
	pub expected_instance_type: u64,
}

fn entry_kind(entry: &Entry) -> &'static str {
	match entry {
		Entry::Rva { .. } => "rva",
		Entry::Signature { .. } => "signature",
		Entry::Field { .. } => "field",
		Entry::Constant { .. } => "constant",
		Entry::Unsupported { .. } => "unsupported",
	}
}

fn resolve_key(key: &str) -> String {
	key.to_string()
}

/// Build the read layout from a symbol table, validating everything up
/// front so [`read_bound_this`] never has to second-guess the table.
pub fn bound_function_layout(table: &SymbolTable) -> Result<BoundFunctionLayout> {
	let (bound_this_offset, size) = match table.get(KEY_BOUND_THIS_FIELD).map_err(|e| EngineError::Resolve {
		key: resolve_key(KEY_BOUND_THIS_FIELD),
		message: e.to_string(),
	})? {
		Entry::Field { offset, size, .. } => (*offset, *size),
		Entry::Unsupported { reason } => {
			return Err(EngineError::Unsupported { what: "bound_this", reason: reason.clone() });
		}
		other => {
			return Err(EngineError::Resolve {
				key: resolve_key(KEY_BOUND_THIS_FIELD),
				message: format!("expected a field entry, found {}", entry_kind(other)),
			});
		}
	};
	let compressed = match size {
		4 => true,
		8 => false,
		_ => {
			return Err(EngineError::Internal(format!(
				"bound_this field size {size} is neither 4 (compressed) nor 8 (full pointers)"
			)));
		}
	};
	if let Some(declared) = table.notes.get(NOTE_PTR_COMPR) {
		let note_says_compressed = match declared.as_str() {
			"true" => true,
			"false" => false,
			_ => {
				return Err(EngineError::Internal(format!(
					"table note {NOTE_PTR_COMPR} must be \"true\" or \"false\", found {declared:?}"
				)));
			}
		};
		if note_says_compressed != compressed {
			return Err(EngineError::Internal(format!(
				"table contradicts itself: field size implies compression={compressed} but note says {declared:?}"
			)));
		}
	}

	let map_field = match table.get(KEY_MAP_INSTANCE_TYPE) {
		Ok(Entry::Field { offset, size, .. }) => Some((*offset, *size)),
		Ok(other) => {
			return Err(EngineError::Resolve {
				key: resolve_key(KEY_MAP_INSTANCE_TYPE),
				message: format!("expected a field entry, found {}", entry_kind(other)),
			});
		}
		Err(_) => None,
	};
	let type_const = match table.get(KEY_BOUND_FUNCTION_TYPE) {
		Ok(Entry::Constant { value, .. }) => Some(*value),
		Ok(other) => {
			return Err(EngineError::Resolve {
				key: resolve_key(KEY_BOUND_FUNCTION_TYPE),
				message: format!("expected a constant entry, found {}", entry_kind(other)),
			});
		}
		Err(_) => None,
	};
	let map_check = match (map_field, type_const) {
		(Some((offset, size)), Some(value)) => {
			if ![1, 2, 4, 8].contains(&size) {
				return Err(EngineError::Internal(format!(
					"instance_type field size {size} is not 1, 2, 4 or 8"
				)));
			}
			Some(MapCheck { instance_type_offset: offset, instance_type_size: size as u8, expected_instance_type: value })
		}
		// Either verification key missing: skip the check (documented above).
		_ => None,
	};

	Ok(BoundFunctionLayout { compressed, bound_this_offset, map_check })
}

fn read_u32_at(address: usize) -> u32 {
	// SAFETY: caller (read_bound_this) guarantees readability of the word.
	unsafe { (address as *const u32).read_unaligned() }
}

fn read_u16_at(address: usize) -> u16 {
	// SAFETY: caller (read_bound_this) guarantees readability of the word.
	unsafe { (address as *const u16).read_unaligned() }
}

fn read_u8_at(address: usize) -> u8 {
	// SAFETY: caller (read_bound_this) guarantees readability of the byte.
	unsafe { (address as *const u8).read() }
}

fn read_u64_at(address: usize) -> u64 {
	// SAFETY: caller (read_bound_this) guarantees readability of the word.
	unsafe { (address as *const u64).read_unaligned() }
}

fn read_sized_at(address: usize, size: u8) -> u64 {
	// Each width reads exactly what it needs — no over-reads past the field.
	match size {
		1 => read_u8_at(address) as u64,
		2 => read_u16_at(address) as u64,
		4 => read_u32_at(address) as u64,
		_ => read_u64_at(address),
	}
}

/// Read the bound-`this` of the function in a `v8::Local` slot.
///
/// `function` points at handle storage holding the tagged object address
/// (what `Handle::as_ptr` yields for a live function handle). The return is
/// raw tagged bits — see [`TaggedValue`] — plus optional map verification
/// from `layout`.
///
/// This performs no V8 calls and needs no isolate: only the table-derived
/// `layout` and readable process memory.
///
/// # Safety
///
/// `function` must point to `size_of::<usize>()` readable bytes holding a
/// live `v8::Local`. Passing a dangling, freed or non-handle pointer can
/// fault the host process — the same contract as dereferencing a raw V8
/// handle anywhere else. An empty slot or a Smi is rejected safely without
/// further reads; a non-bound-function object is rejected with `TypeMismatch`
/// when `layout` carries a map check, and otherwise yields whatever bytes sit
/// at the offset (garbage in, garbage out).
pub unsafe fn read_bound_this(function: *mut (), layout: &BoundFunctionLayout) -> Result<TaggedValue> {
	let slot = read_u64_at(function as usize);
	if slot == 0 {
		return Err(EngineError::TypeMismatch { expected: "live function handle (slot is empty)" });
	}
	if slot & SMI_TAG_MASK == 0 {
		return Err(EngineError::TypeMismatch { expected: "bound function object (slot holds a Smi)" });
	}
	let object = slot & !SMI_TAG_MASK;
	let cage_base = cage_base_for(object);

	if let Some(check) = &layout.map_check {
		let map_address = if layout.compressed {
			let map_word = read_u32_at(object as usize) as u64;
			if map_word & SMI_TAG_MASK == 0 {
				return Err(EngineError::Internal("object map word is a Smi; not a heap object".to_string()));
			}
			cage_base + (map_word & !SMI_TAG_MASK & 0xFFFF_FFFF)
		} else {
			let map_word = read_u64_at(object as usize);
			if map_word & SMI_TAG_MASK == 0 {
				return Err(EngineError::Internal("object map word is a Smi; not a heap object".to_string()));
			}
			map_word & !SMI_TAG_MASK
		};
		let actual = read_sized_at(map_address as usize + check.instance_type_offset as usize, check.instance_type_size);
		if actual != check.expected_instance_type {
			return Err(EngineError::TypeMismatch { expected: "bound function object" });
		}
	}

	let raw = if layout.compressed {
		read_u32_at(object as usize + layout.bound_this_offset as usize) as u64
	} else {
		read_u64_at(object as usize + layout.bound_this_offset as usize)
	};
	let value = TaggedValue { raw, compressed: layout.compressed };
	if value.is_heap_object() && value.payload() == 0 {
		return Err(EngineError::Internal("bound_this field is null; not a bound function".to_string()));
	}
	Ok(value)
}

#[cfg(test)]
mod tests {
	use super::*;
	use troll8_resolve::{ModuleIdentity, Provenance};

	const BOUND_THIS_OFFSET: u32 = 0x10;
	const MAP_TYPE_OFFSET: u32 = 0x08;
	const BOUND_TYPE: u64 = 0x1234;

	fn identity() -> ModuleIdentity {
		ModuleIdentity { name: "chrome.dll".into(), machine: 0x8664, size_of_image: 0x1000, time_date_stamp: 1, pdb: None }
	}

	fn table_with(off: u32, size: u32) -> SymbolTable {
		let mut t = SymbolTable::new(identity());
		t.set(KEY_BOUND_THIS_FIELD, Entry::Field { offset: off, size, provenance: Provenance::Manual });
		t.set(KEY_MAP_INSTANCE_TYPE, Entry::Field { offset: MAP_TYPE_OFFSET, size: 2, provenance: Provenance::Manual });
		t.set(KEY_BOUND_FUNCTION_TYPE, Entry::Constant { value: BOUND_TYPE, provenance: Provenance::Manual });
		t
	}

	fn put_u32(buf: &mut [u8], at: usize, v: u32) {
		buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
	}

	fn put_u64(buf: &mut [u8], at: usize, v: u64) {
		buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
	}

	#[test]
	fn layout_derives_width_from_field_size() {
		let layout = bound_function_layout(&table_with(BOUND_THIS_OFFSET, 4)).unwrap();
		assert!(layout.compressed);
		assert_eq!(layout.bound_this_offset, BOUND_THIS_OFFSET);
		assert!(layout.map_check.is_some());

		let layout = bound_function_layout(&table_with(BOUND_THIS_OFFSET, 8)).unwrap();
		assert!(!layout.compressed);
	}

	#[test]
	fn layout_requires_the_bound_this_key() {
		let mut t = SymbolTable::new(identity());
		t.set(KEY_MAP_INSTANCE_TYPE, Entry::Field { offset: 8, size: 2, provenance: Provenance::Manual });
		let err = bound_function_layout(&t).unwrap_err();
		assert!(matches!(err, EngineError::Resolve { .. }), "{err:?}");
	}

	#[test]
	fn layout_without_verification_keys_skips_the_check() {
		let mut t = SymbolTable::new(identity());
		t.set(KEY_BOUND_THIS_FIELD, Entry::Field { offset: BOUND_THIS_OFFSET, size: 4, provenance: Provenance::Manual });
		let layout = bound_function_layout(&t).unwrap();
		assert!(layout.map_check.is_none());
	}

	#[test]
	fn layout_rejects_bad_sizes_and_contradictions() {
		assert!(bound_function_layout(&table_with(BOUND_THIS_OFFSET, 3)).is_err());

		let mut bad = table_with(BOUND_THIS_OFFSET, 4);
		bad.set(KEY_MAP_INSTANCE_TYPE, Entry::Field { offset: 8, size: 3, provenance: Provenance::Manual });
		assert!(bound_function_layout(&bad).is_err());

		let mut contra = table_with(BOUND_THIS_OFFSET, 4);
		contra.notes.insert(NOTE_PTR_COMPR.to_string(), "false".to_string());
		assert!(bound_function_layout(&contra).is_err());

		let mut agree = table_with(BOUND_THIS_OFFSET, 8);
		agree.notes.insert(NOTE_PTR_COMPR.to_string(), "false".to_string());
		assert!(bound_function_layout(&agree).is_ok());

		let mut unsupported = SymbolTable::new(identity());
		unsupported.set(KEY_BOUND_THIS_FIELD, Entry::Unsupported { reason: "needs unwind".into() });
		assert!(matches!(
			bound_function_layout(&unsupported).unwrap_err(),
			EngineError::Unsupported { .. }
		));

		let mut wrong_kind = table_with(BOUND_THIS_OFFSET, 4);
		wrong_kind.set(
			KEY_BOUND_FUNCTION_TYPE,
			Entry::Field { offset: 0, size: 2, provenance: Provenance::Manual },
		);
		let err = bound_function_layout(&wrong_kind).unwrap_err();
		assert!(matches!(err, EngineError::Resolve { .. }), "{err:?}");
	}

	#[test]
	fn tag_math_is_sane() {
		assert_eq!(cage_base_for(0x1_2345_6789), 0x1_0000_0000);
		let smi = TaggedValue { raw: 84, compressed: true };
		assert!(smi.is_smi() && !smi.is_heap_object());
		assert_eq!(smi.smi_value(), Some(42));
		let ptr = TaggedValue { raw: 0x101, compressed: true };
		assert!(ptr.is_heap_object());
		assert_eq!(ptr.payload(), 0x100);
		assert_eq!(decompress(ptr, 0x2_0000_0000), Some(0x2_0000_0100));
		assert_eq!(decompress(smi, 0x2_0000_0000), None);
		let full = TaggedValue { raw: 0x101, compressed: false };
		assert_eq!(decompress(full, 0x2_0000_0000), None);
	}

	/// Full compressed read against one synthetic buffer holding both the
	/// object and its map, so both land in the same 4 GiB cage by
	/// construction (asserted — a buffer straddling a cage boundary would
	/// fail loudly here rather than read across cages silently).
	#[test]
	fn full_read_compressed_with_verification() {
		const OBJ: usize = 0x100;
		const MAP: usize = 0x200;
		let mut heap = vec![0u8; 0x1000];
		let base = heap.as_ptr() as u64;
		let obj = base + OBJ as u64;
		let map = base + MAP as u64;
		assert_eq!(cage_base_for(obj), cage_base_for(map), "synthetic heap straddles a cage boundary");
		let cage = cage_base_for(obj);

		put_u32(&mut heap, OBJ, ((map - cage) as u32) | 1);
		put_u16_at(&mut heap, MAP + MAP_TYPE_OFFSET as usize, BOUND_TYPE as u16);
		put_u32(&mut heap, OBJ + BOUND_THIS_OFFSET as usize, 84); // Smi 42

		let mut slot = [0u8; 8];
		slot.copy_from_slice(&(obj | 1).to_le_bytes());
		let layout = bound_function_layout(&table_with(BOUND_THIS_OFFSET, 4)).unwrap();

		// SAFETY: `slot` and `heap` are live, correctly laid out, and unshared
		// for the duration of the call — exactly the contract under test.
		let got = unsafe { read_bound_this(slot.as_mut_ptr() as *mut (), &layout) }.unwrap();
		assert!(got.is_smi());
		assert_eq!(got.smi_value(), Some(42));
	}

	fn put_u16_at(buf: &mut [u8], at: usize, v: u16) {
		buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
	}

	/// Same path without compression: direct pointers, no cage involved.
	#[test]
	fn full_read_uncompressed_with_verification() {
		const OBJ: usize = 0x100;
		const MAP: usize = 0x200;
		const TARGET: usize = 0x300;
		let mut heap = vec![0u8; 0x1000];
		let base = heap.as_ptr() as u64;
		let obj = base + OBJ as u64;
		let map = base + MAP as u64;
		let target = base + TARGET as u64;

		put_u64(&mut heap, OBJ, map | 1);
		put_u16_at(&mut heap, MAP + MAP_TYPE_OFFSET as usize, BOUND_TYPE as u16);
		put_u64(&mut heap, OBJ + BOUND_THIS_OFFSET as usize, target | 1);

		let mut slot = [0u8; 8];
		slot.copy_from_slice(&(obj | 1).to_le_bytes());
		let layout = bound_function_layout(&table_with(BOUND_THIS_OFFSET, 8)).unwrap();

		// SAFETY: as above.
		let got = unsafe { read_bound_this(slot.as_mut_ptr() as *mut (), &layout) }.unwrap();
		assert!(got.is_heap_object());
		assert!(!got.compressed);
		assert_eq!(got.payload(), target);
	}

	#[test]
	fn rejects_empty_slots_smi_input_and_wrong_types() {
		let layout = bound_function_layout(&table_with(BOUND_THIS_OFFSET, 4)).unwrap();

		let mut empty = [0u8; 8];
		// SAFETY: readable zeroed slot; must be rejected, never dereferenced.
		let err = unsafe { read_bound_this(empty.as_mut_ptr() as *mut (), &layout) }.unwrap_err();
		assert!(matches!(err, EngineError::TypeMismatch { .. }), "{err:?}");

		let mut smi_slot = 84u64.to_le_bytes();
		// SAFETY: readable slot holding a Smi; the read stops at the tag check.
		let err = unsafe { read_bound_this(smi_slot.as_mut_ptr() as *mut (), &layout) }.unwrap_err();
		assert!(matches!(err, EngineError::TypeMismatch { .. }), "{err:?}");

		// Object whose map carries the wrong instance type.
		const OBJ: usize = 0x100;
		const MAP: usize = 0x200;
		let mut heap = vec![0u8; 0x1000];
		let base = heap.as_ptr() as u64;
		let obj = base + OBJ as u64;
		let map = base + MAP as u64;
		assert_eq!(cage_base_for(obj), cage_base_for(map));
		let cage = cage_base_for(obj);
		put_u32(&mut heap, OBJ, ((map - cage) as u32) | 1);
		put_u16_at(&mut heap, MAP + MAP_TYPE_OFFSET as usize, 0x9999);
		put_u32(&mut heap, OBJ + BOUND_THIS_OFFSET as usize, 84);
		let mut slot = (obj | 1).to_le_bytes();
		// SAFETY: live synthetic heap; the instance-type check must fire.
		let err = unsafe { read_bound_this(slot.as_mut_ptr() as *mut (), &layout) }.unwrap_err();
		assert!(matches!(err, EngineError::TypeMismatch { .. }), "{err:?}");
	}

	#[test]
	fn uncompressed_smi_decode_matches_assumed_layout() {
		// Pins the `>> 32` formula so a future correction updates code and
		// test together. VERIFY against real V8 `smi.h` (`kSmiShiftSize`)
		// before trusting Smi values from uncompressed heaps.
		let smi = TaggedValue { raw: (42u64 << 32), compressed: false };
		assert!(smi.is_smi());
		assert_eq!(smi.smi_value(), Some(42));
	}
}
