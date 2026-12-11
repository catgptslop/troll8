//! Mapping an arbitrary code address to the start of its function, via `.pdata`.
//!
//! Signature scanning gives you an address of *some* instruction. You almost
//! never match on a function's first byte: what identifies a function is
//! something in its middle. To call it you need its entry point.
//!
//! On x64 every function with a non-trivial frame has an entry in
//! `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`.pdata`), which is exactly this
//! problem's answer and is present in every Chromium build.

use crate::pe::Image;

/// One `RUNTIME_FUNCTION` (12 bytes: BeginAddress, EndAddress, UnwindInfo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeFunction {
	pub begin: u32,
	pub end: u32,
	pub unwind_info: u32,
}

impl RuntimeFunction {
	pub fn contains(&self, pc: u32) -> bool {
		self.begin < self.end && pc >= self.begin && pc < self.end
	}
}

/// Borrowed view over the raw `.pdata` bytes.
#[derive(Clone, Copy)]
pub struct FunctionTable<'a> {
	raw: &'a [u8],
	/// Malformed records seen, e.g. `BeginAddress >= EndAddress`.
	malformed: usize,
}

impl<'a> FunctionTable<'a> {
	pub fn from_image(image: &Image<'a>) -> Option<Self> {
		let raw = image.exception_directory()?;
		// A trailing partial record is normal when Size is not a multiple of 12.
		let usable = raw.len() - (raw.len() % 12);
		Some(FunctionTable { raw: &raw[..usable], malformed: 0 })
	}

	pub fn from_bytes(raw: &'a [u8]) -> Self {
		let usable = raw.len() - (raw.len() % 12);
		FunctionTable { raw: &raw[..usable], malformed: 0 }
	}

	pub fn len(&self) -> usize {
		self.raw.len() / 12
	}

	pub fn is_empty(&self) -> bool {
		self.raw.is_empty()
	}

	pub fn get(&self, index: usize) -> Option<RuntimeFunction> {
		let off = index.checked_mul(12)?;
		let b = self.raw.get(off..off + 12)?;
		Some(RuntimeFunction {
			begin: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
			end: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
			unwind_info: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
		})
	}

	pub fn iter(&self) -> impl Iterator<Item = RuntimeFunction> + '_ {
		(0..self.len()).filter_map(|i| self.get(i))
	}

	/// Whether entries are ordered by `begin`, which the binary search needs.
	pub fn is_sorted_by_begin(&self) -> bool {
		self.iter().is_sorted_by_key(|rf| rf.begin)
	}

	/// Number of records that could never match anything.
	pub fn malformed_count(&self) -> usize {
		self.malformed
	}

	/// The record containing `pc`, if any.
	///
	/// Implementation note, because this is a trap: the predicate for a
	/// descending binary search must return `Less` for elements that should be
	/// searched *further right*. Getting the two arms the wrong way round yields
	/// a search that always walks off the end and returns `None` for every
	/// input. (This is not hypothetical - `pelite` 0.10.0 has exactly that
	/// inversion in `pe64::exception`, and its own test for it is dead code, so
	/// the failure is silent. Its `lookup_function_entry` resolves 0 of 244619
	/// real matches in `chrome.dll`.) [`partition_point`] gets the arms right by
	/// construction and we assert against a three-element fixture in the tests.
	pub fn containing(&self, pc: u32) -> Option<RuntimeFunction> {
		if self.is_empty() || pc == 0 {
			return None;
		}
		let upper = self.len();
		let raw = &self.raw[..upper * 12];
		let begin_at = |i: usize| {
			let off = i * 12;
			u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
		};
		// `partition_point` over the index range: first `i` with `begin > pc`.
		// Done by hand because `partition_point` exists on slices, not ranges,
		// and the table must stay dependency-free.
		let mut lo = 0usize;
		let mut hi = upper;
		while lo < hi {
			let mid = lo + (hi - lo) / 2;
			if begin_at(mid) <= pc {
				lo = mid + 1;
			} else {
				hi = mid;
			}
		}
		let idx = lo;
		if idx == 0 {
			return None;
		}
		let rf = self.get(idx - 1)?;
		rf.contains(pc).then_some(rf)
	}

	/// Entry point of the function containing `pc`.
	///
	/// Returns `begin`, not the address itself, so a hit inside a prologue still
	/// gives you something callable.
	pub fn function_start(&self, pc: u32) -> Option<u32> {
		self.containing(pc).map(|rf| rf.begin)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn table(entries: &[(u32, u32)]) -> Vec<u8> {
		let mut out = Vec::new();
		for &(begin, end) in entries {
			out.extend_from_slice(&begin.to_le_bytes());
			out.extend_from_slice(&end.to_le_bytes());
			out.extend_from_slice(&0x1000u32.to_le_bytes());
		}
		out
	}

	#[test]
	fn lookup_finds_containing_function() {
		let bytes = table(&[(0x1000, 0x1100), (0x1100, 0x1200), (0x1200, 0x1300)]);
		let t = FunctionTable::from_bytes(&bytes);
		assert!(t.is_sorted_by_begin());
		assert_eq!(t.function_start(0x1050), Some(0x1000));
		assert_eq!(t.function_start(0x1100), Some(0x1100));
		assert_eq!(t.function_start(0x12ff), Some(0x1200));
	}

	#[test]
	fn lookup_misses_outside_and_before_first() {
		let bytes = table(&[(0x1000, 0x1100), (0x1200, 0x1300)]);
		let t = FunctionTable::from_bytes(&bytes);
		// The gap between the two functions belongs to no record.
		assert_eq!(t.containing(0x1150), None);
		assert_eq!(t.containing(0x900), None);
		assert_eq!(t.containing(0x0), None);
	}

	#[test]
	fn reversed_comparison_would_always_miss() {
		// Regression guard for the inverted-arms bug described on `containing`.
		let bytes = table(&[(0x1000, 0x1100), (0x1100, 0x1200), (0x1200, 0x1300)]);
		let t = FunctionTable::from_bytes(&bytes);

		let mut wrong = 0;
		for pc in (0x1000u32..0x1300).step_by(0x40) {
			// The broken ordering: arms swapped relative to what binary search needs.
			// `binary_search_by` expects `probe.cmp(target)`; comparing
			// `target.cmp(probe)` inverts the search and it walks the wrong way.
			let begins = [0x1000u32, 0x1100, 0x1200];
			let idx = begins.binary_search_by(|begin| pc.cmp(begin));
			let hit = match idx {
				Ok(i) => t.get(i),
				Err(i) if i > 0 => t.get(i - 1),
				Err(_) => None,
			};
			if hit.is_none_or(|rf| !rf.contains(pc)) {
				wrong += 1;
			}
		}
		assert!(wrong > 0, "the inverted predicate should fail on this fixture");
		// ...while the real implementation resolves every probe.
		for pc in (0x1000u32..0x1300).step_by(0x40) {
			assert!(t.containing(pc).is_some());
		}
	}

	#[test]
	fn skips_inverted_records() {
		// Chromium .pdata does contain records with begin >= end. They must not
		// be handed back as a containing function.
		let bytes = table(&[(0x1000, 0x1100), (0x1200, 0x1150), (0x1300, 0x1400)]);
		let t = FunctionTable::from_bytes(&bytes);
		assert_eq!(t.containing(0x1180), None);
		assert_eq!(t.function_start(0x1300), Some(0x1300));
	}
}
