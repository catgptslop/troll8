//! Wildcard byte-pattern matching, the PDB-free fallback.
//!
//! Syntax is the conventional one: pairs of hex digits separated by whitespace,
//! with `?` (or `??`) standing for a don't-care byte.
//!
//! Nibble-level masks (`4?`, `?A`) are deliberately *rejected* rather than
//! quietly reinterpreted. Two widely used Rust scanners error out on them, so a
//! pattern copied from a write-up containing one will fail loudly here instead
//! of matching the wrong bytes somewhere else in a 180 MB image.

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
	/// 0 = wildcard.
	bytes: Vec<u8>,
	len: usize,
}

impl Pattern {
	pub fn parse(spec: &str) -> Result<Self> {
		let tokens: Vec<&str> = spec.split_whitespace().collect();
		if tokens.is_empty() {
			return Err(Error::malformed("empty pattern"));
		}
		let mut bytes = Vec::with_capacity(tokens.len());
		for tok in tokens {
			if tok == "?" || tok == "??" {
				bytes.push(0);
			} else if tok.len() == 2 && tok.bytes().all(|c| c.is_ascii_hexdigit()) {
				bytes.push(u8::from_str_radix(tok, 16).expect("validated as hex digits"));
			} else if tok.contains('?') {
				return Err(Error::malformed(format!(
					"nibble mask `{tok}` is not supported; `?` must be a whole byte"
				)));
			} else {
				return Err(Error::malformed(format!("bad pattern token `{tok}`")));
			}
		}
		let len = bytes.len();
		Ok(Pattern { bytes, len })
	}

	pub fn len(&self) -> usize {
		self.len
	}

	pub fn is_empty(&self) -> bool {
		self.len == 0
	}

	fn matches_at(&self, hay: &[u8], at: usize) -> bool {
		let Some(window) = hay.get(at..at + self.len) else {
			return false;
		};
		window
			.iter()
			.zip(&self.bytes)
			.all(|(&got, &want)| want == 0 || got == want)
	}

	pub fn find(&self, hay: &[u8]) -> Option<usize> {
		hay.len().checked_sub(self.len).and_then(|last| {
			(0..=last).find(|&at| self.matches_at(hay, at))
		})
	}

	/// Every match offset, ascending.
	///
	/// Prefer `find` in hot paths. This walks the whole buffer by design so that
	/// "matched more than once" is a detectable condition rather than a coin
	/// flip.
	pub fn find_all(&self, hay: &[u8]) -> Vec<usize> {
		let Some(last) = hay.len().checked_sub(self.len) else {
			return Vec::new();
		};
		(0..=last).filter(|&at| self.matches_at(hay, at)).collect()
	}
}

/// Bytes at `rva` used as a cheap "is this still the build I think it is?" test.
///
/// A handful of bytes from a function's prologue are enough to catch a wrong
/// build before we call through an address we do not trust. Full function
/// signatures would be better; a prologue fragment is what stays stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prologue {
	pub pattern: Pattern,
}

impl Prologue {
	pub fn parse(spec: &str) -> Result<Self> {
		Ok(Prologue { pattern: Pattern::parse(spec)? })
	}

	pub fn verify(&self, bytes: &[u8]) -> bool {
		self.pattern.find(bytes).is_some_and(|at| at == 0)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn matches_with_wildcards() {
		let p = Pattern::parse("48 8B ?? 05 ? ? ? ?").unwrap();
		assert_eq!(p.len(), 8);
		let hay = [0x00, 0x48, 0x8B, 0x01, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
		assert_eq!(p.find(&hay), Some(1));
	}

	#[test]
	fn finds_all_and_is_ordered() {
		let p = Pattern::parse("AB ??").unwrap();
		let hay = [0xAB, 0x00, 0x11, 0xAB, 0x22, 0xAB, 0x33];
		assert_eq!(p.find_all(&hay), vec![0, 3, 5]);
	}

	#[test]
	fn rejects_nibble_masks() {
		let err = Pattern::parse("48 4? 05").unwrap_err();
		assert!(err.to_string().contains("nibble mask"), "{err}");
	}

	#[test]
	fn rejects_garbage_and_empty() {
		assert!(Pattern::parse("").is_err());
		assert!(Pattern::parse("48 zz").is_err());
		assert!(Pattern::parse("8").is_err());
	}

	#[test]
	fn pattern_longer_than_haystack_finds_nothing() {
		let p = Pattern::parse("01 02 03 04").unwrap();
		assert_eq!(p.find(&[0x01, 0x02]), None);
		assert!(p.find_all(&[0x01, 0x02]).is_empty());
	}

	#[test]
	fn prologue_must_match_at_offset_zero() {
		let p = Prologue::parse("40 55 48 8B EC").unwrap();
		assert!(p.verify(&[0x40, 0x55, 0x48, 0x8B, 0xEC]));
		assert!(!p.verify(&[0x90, 0x40, 0x55, 0x48, 0x8B, 0xEC]));
	}
}
