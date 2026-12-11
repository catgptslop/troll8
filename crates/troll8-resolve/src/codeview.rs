//! CodeView debug records: how a PE names the PDB it was built from.
//!
//! This is the join between "a module on disk" and "a symbol table", so getting
//! it exactly right is the difference between reading the right symbols and
//! reading a *different build's* symbols, which produces addresses that look
//! plausible and crash.

use crate::error::{Error, Result};
use crate::pe::Image;
use serde::{Deserialize, Serialize};

const RSDS: &[u8; 4] = b"RSDS";
const NB10: &[u8; 4] = b"NB10";

/// Identity of a PDB: GUID + age + the path recorded at build time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdbId {
	/// Raw 16-byte CodeView GUID, in wire order.
	pub guid: [u8; 16],
	pub age: u32,
	/// Path as recorded by the linker. Often useless for retrieval, kept for
	/// diagnostics and for matching tables produced by the same build machine.
	#[serde(default)]
	pub path: String,
}

impl PdbId {
	/// GUID as an uppercase, dash-free hex string.
	///
	/// This is the exact form symbol servers use as the directory component:
	/// `<module>.pdb/<GUID>/<module>.pdb`. The struct fields are stored
	/// little-endian, so the first three fields have to be byte-swapped back
	/// before formatting, or you produce a valid-looking key for the wrong PDB.
	pub fn guid_string(&self) -> String {
		let d = &self.guid;
		format!(
			"{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
			d[3], d[2], d[1], d[0], d[5], d[4], d[7], d[6], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]
		)
	}

	/// `chrome.dll.pdb/A81F0FE8757A3D7F4C4C44205044422E1/chrome.dll.pdb`
	pub fn symsrv_key(&self, module_file_name: &str) -> String {
		format!("{module_file_name}.pdb/{}/{}", self.guid_string().replace('-', ""), module_file_name)
	}

	/// GUID equality. Age is deliberately excluded: a symbol server may serve a
	/// newer age than the binary references, and the GUID is the part that
	/// actually identifies the build's code.
	pub fn same_build(&self, other: &PdbId) -> bool {
		self.guid == other.guid
	}
}

/// Parse a CodeView record payload.
///
/// Only RSDS is accepted. NB10 is pre-VS2010 and never appears in a Chromium
/// build; silently misparsing it as RSDS would be worse than refusing.
pub fn parse_codeview(payload: &[u8]) -> Result<PdbId> {
	let sig = payload.get(..4).ok_or_else(|| Error::malformed("codeview record too short"))?;
	if sig == NB10 {
		return Err(Error::malformed("NB10 codeview records are not supported"));
	}
	if sig != RSDS {
		return Err(Error::malformed(format!("unexpected codeview signature {sig:02X?}")));
	}
	let guid: [u8; 16] = payload
		.get(4..20)
		.ok_or_else(|| Error::malformed("codeview record truncated before guid"))?
		.try_into()
		.expect("slice length checked above");
	let age = u32::from_le_bytes(
		payload
			.get(20..24)
			.ok_or_else(|| Error::malformed("codeview record truncated before age"))?
			.try_into()
			.expect("slice length checked above"),
	);
	let path = payload
		.get(24..)
		.map(|t| {
			let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
			String::from_utf8_lossy(&t[..end]).into_owned()
		})
		.unwrap_or_default();
	Ok(PdbId { guid, age, path })
}

/// Find the CodeView record in a PE image.
pub fn find_pdb_id(image: &Image<'_>) -> Result<PdbId> {
	let entries = image.debug_entries()?;
	let cv = entries
		.iter()
		.find(|e| e.kind == crate::pe::DEBUG_TYPE_CODEVIEW)
		.ok_or_else(|| Error::malformed("no CodeView debug directory entry"))?;
	let payload = image
		.debug_payload(cv)
		.ok_or_else(|| Error::malformed("codeview payload outside image"))?;
	parse_codeview(payload)
}

/// Build a symbol-server URL for `https://host/`.
pub fn symsrv_url(host: &str, module_file_name: &str, id: &PdbId) -> String {
	format!("https://{host}/{}", id.symsrv_key(module_file_name))
}

/// File name of a module, e.g. `chrome.dll`, from a full path.
pub fn module_file_name(path: &str) -> &str {
	path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_rdsd() {
		let mut payload = Vec::new();
		payload.extend_from_slice(RSDS);
		payload.extend_from_slice(&[1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
		payload.extend_from_slice(&7u32.to_le_bytes());
		payload.extend_from_slice(b"C:\\build\\chrome.dll.pdb\0");

		let id = parse_codeview(&payload).expect("valid record");
		assert_eq!(id.age, 7);
		assert_eq!(id.path, r"C:\build\chrome.dll.pdb");
		// First three GUID fields are little-endian on the wire.
		assert_eq!(
			id.guid_string(),
			"04030201-0605-0807-090A-0B0C0D0E0F10"
		);
	}

	#[test]
	fn symsrv_key_drops_dashes() {
		let id = PdbId { guid: [0xAB; 16], age: 1, path: String::new() };
		assert_eq!(id.symsrv_key("chrome.dll"), "chrome.dll.pdb/ABABABABABABABABABABABABABABABAB/chrome.dll");
	}

	#[test]
	fn rejects_nb10() {
		let mut payload = Vec::from(*NB10);
		payload.extend_from_slice(&[0u8; 32]);
		assert!(matches!(parse_codeview(&payload), Err(Error::Malformed(_))));
	}

	#[test]
	fn rejects_truncated() {
		assert!(parse_codeview(b"RS").is_err());
		assert!(parse_codeview(b"RSDScut").is_err());
	}
}
