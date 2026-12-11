//! Minimal PE/COFF reader.
//!
//! Deliberately hand-rolled and dependency-free. `object`/`goblin` can parse a
//! file from disk, but half of our problem is a module that is *already mapped
//! into our own address space*, where we only get a base pointer and must not
//! touch the filesystem. One parser that reads a caller-supplied byte slice
//! handles both, and keeps the `.pdata` access we need (which no general-purpose
//! crate exposes).

use crate::error::{Error, Result};

pub const DIRECTORY_EXPORT: usize = 0;
pub const DIRECTORY_EXCEPTION: usize = 3;
pub const DIRECTORY_DEBUG: usize = 6;

pub const DEBUG_TYPE_CODEVIEW: u32 = 2;

pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;

const PE32_PLUS_MAGIC: u16 = 0x20b;

/// Whether the byte slice we hold is a file on disk or a mapped image.
///
/// The two differ in how an RVA becomes a byte offset: in a mapped image the
/// RVA *is* the offset, in a file it has to be mapped through the section
/// table. Getting this wrong yields garbage that still looks like code, so it
/// is an explicit parameter rather than a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
	File,
	Mapped,
}

#[derive(Debug, Clone)]
pub struct Section {
	pub name: String,
	pub virtual_address: u32,
	pub virtual_size: u32,
	pub raw_offset: u32,
	pub raw_size: u32,
	pub characteristics: u32,
}

impl Section {
	pub fn is_code(&self) -> bool {
		self.characteristics & SCN_CNT_CODE != 0 || self.characteristics & SCN_MEM_EXECUTE != 0
	}

	/// Bytes this section occupies in an image of `kind`.
	pub fn span(&self, kind: ImageKind) -> u32 {
		match kind {
			// A mapped section is [VirtualAddress, VirtualAddress + VirtualSize).
			ImageKind::Mapped => self.virtual_size,
			// A file section is [PointerToRawData, PointerToRawData + SizeOfRawData).
			ImageKind::File => self.raw_size,
		}
	}

	pub fn contains_rva(&self, rva: u32, kind: ImageKind) -> bool {
		rva >= self.virtual_address && rva - self.virtual_address < self.span(kind)
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
	pub name: Option<String>,
	pub ordinal: u32,
	/// 0 means ordinal-only or an ILT forwarder; check [`Export::forwarded`].
	pub rva: u32,
	pub forwarded: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DebugEntry {
	pub kind: u32,
	pub size: u32,
	/// RVA of the debug data *inside the image*.
	pub rva: u32,
	/// File offset of the debug data, for [`ImageKind::File`].
	pub file_offset: u32,
}

/// A parsed PE image over a borrowed byte slice.
pub struct Image<'a> {
	bytes: &'a [u8],
	kind: ImageKind,
	pub machine: u16,
	pub time_date_stamp: u32,
	pub size_of_image: u32,
	pub entry_point: u32,
	pub image_base: u64,
	sections: Vec<Section>,
	directories: Vec<(u32, u32)>,
}

fn rd_u16(b: &[u8], off: usize) -> Result<u16> {
	let s = b.get(off..off + 2).ok_or_else(|| Error::malformed("read past end"))?;
	Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Result<u32> {
	let s = b.get(off..off + 4).ok_or_else(|| Error::malformed("read past end"))?;
	Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(b: &[u8], off: usize) -> Result<u64> {
	let s = b.get(off..off + 8).ok_or_else(|| Error::malformed("read past end"))?;
	let mut a = [0u8; 8];
	a.copy_from_slice(s);
	Ok(u64::from_le_bytes(a))
}

impl<'a> Image<'a> {
	pub fn parse(bytes: &'a [u8], kind: ImageKind) -> Result<Self> {
		if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
			return Err(Error::malformed("missing MZ signature"));
		}
		let nt = rd_u32(bytes, 0x3c)? as usize;
		if bytes.get(nt..nt + 4) != Some(b"PE\0\0") {
			return Err(Error::malformed("missing PE signature"));
		}

		let coff = nt + 4;
		let machine = rd_u16(bytes, coff)?;
		let num_sections = rd_u16(bytes, coff + 2)? as usize;
		let time_date_stamp = rd_u32(bytes, coff + 4)?;
		let size_of_optional = rd_u16(bytes, coff + 16)? as usize;

		let opt = coff + 20;
		if rd_u16(bytes, opt)? != PE32_PLUS_MAGIC {
			// x64 is the only configuration this project targets; PE32 would
			// mean someone pointed us at a 32-bit module.
			return Err(Error::malformed("not a PE32+ image (x86-64 required)"));
		}
		let entry_point = rd_u32(bytes, opt + 16)?;
		// PE32+ optional header: image base is 8 bytes at +24.
		let image_base = rd_u64(bytes, opt + 24)?;
		let size_of_image = rd_u32(bytes, opt + 56)?;
		let num_dirs = rd_u32(bytes, opt + 108)? as usize;

		let dir_base = opt + 112;
		let mut directories = Vec::with_capacity(num_dirs.min(16));
		for i in 0..num_dirs.min(16) {
			let off = dir_base + i * 8;
			directories.push((rd_u32(bytes, off)?, rd_u32(bytes, off + 4)?));
		}

		let sec_base = opt + size_of_optional;
		let mut sections = Vec::with_capacity(num_sections);
		for i in 0..num_sections {
			let off = sec_base + i * 40;
			let raw_name = bytes.get(off..off + 8).ok_or_else(|| Error::malformed("truncated section table"))?;
			let end = raw_name.iter().position(|&c| c == 0).unwrap_or(8);
			sections.push(Section {
				name: String::from_utf8_lossy(&raw_name[..end]).into_owned(),
				virtual_size: rd_u32(bytes, off + 8)?,
				virtual_address: rd_u32(bytes, off + 12)?,
				raw_size: rd_u32(bytes, off + 16)?,
				raw_offset: rd_u32(bytes, off + 20)?,
				characteristics: rd_u32(bytes, off + 36)?,
			});
		}

		Ok(Image {
			bytes,
			kind,
			machine,
			time_date_stamp,
			size_of_image,
			entry_point,
			image_base,
			sections,
			directories,
		})
	}

	pub fn kind(&self) -> ImageKind {
		self.kind
	}

	pub fn bytes(&self) -> &'a [u8] {
		self.bytes
	}

	pub fn sections(&self) -> &[Section] {
		&self.sections
	}

	pub fn section(&self, name: &str) -> Option<&Section> {
		self.sections.iter().find(|s| s.name == name)
	}

	fn directory(&self, index: usize) -> Option<(u32, u32)> {
		self.directories.get(index).copied().filter(|&(rva, size)| rva != 0 && size != 0)
	}

	/// Convert an RVA to a byte offset into `self.bytes`.
	pub fn offset_of_rva(&self, rva: u32) -> Option<usize> {
		match self.kind {
			ImageKind::Mapped => {
				let o = rva as usize;
				(o < self.bytes.len()).then_some(o)
			}
			ImageKind::File => self
				.sections
				.iter()
				.filter(|s| s.contains_rva(rva, self.kind))
				.find_map(|s| {
					let o = s.raw_offset as usize + (rva - s.virtual_address) as usize;
					(o < self.bytes.len()).then_some(o)
				}),
		}
	}

	/// Bytes covering `[rva, rva + len)`, or `None` if that is not fully inside
	/// the image. Callers must pass an explicit `len`: the temptation to let a
	/// slice run to the end of the section is how you end up pattern-matching
	/// the whole image by accident.
	pub fn slice(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
		let start = self.offset_of_rva(rva)?;
		self.bytes.get(start..start.checked_add(len)?)
	}

	/// A whole section's bytes, truncated to its declared size.
	pub fn section_bytes(&self, section: &Section) -> Option<&'a [u8]> {
		self.slice(section.virtual_address, section.span(self.kind) as usize)
	}

	pub fn section_containing(&self, rva: u32) -> Option<&Section> {
		self.sections.iter().find(|s| s.contains_rva(rva, self.kind))
	}

	pub fn is_executable(&self, rva: u32) -> bool {
		self.section_containing(rva).is_some_and(|s| s.is_code() && s.characteristics & SCN_MEM_EXECUTE != 0)
	}

	pub fn code_sections(&self) -> impl Iterator<Item = &Section> {
		self.sections.iter().filter(|s| s.is_code())
	}

	fn cstr(&self, rva: u32) -> Result<String> {
		let start = self.offset_of_rva(rva).ok_or_else(|| Error::malformed("string rva out of image"))?;
		let tail = self
			.bytes
			.get(start..)
			.ok_or_else(|| Error::malformed("string rva out of image"))?;
		let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
		Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
	}

	/// The export directory, read straight out of the image.
	///
	/// We do this offline rather than calling `GetProcAddress`, because being
	/// able to *enumerate* exports of a module we have not loaded is what lets
	/// us prove a symbol is unreachable before we go looking for it in a PDB.
	pub fn exports(&self) -> Result<Vec<Export>> {
		let Some((export_rva, _)) = self.directory(DIRECTORY_EXPORT) else {
			return Ok(Vec::new());
		};
		let base = self.offset_of_rva(export_rva).ok_or_else(|| Error::malformed("export dir out of image"))?;
		let b = self.bytes;

		let number_of_functions = rd_u32(b, base + 20)? as usize;
		let number_of_names = rd_u32(b, base + 24)? as usize;
		let functions_rva = rd_u32(b, base + 28)?;
		let names_rva = rd_u32(b, base + 32)?;
		let ordinals_rva = rd_u32(b, base + 36)?;

		let mut by_ordinal: Vec<Export> = (0..number_of_functions)
			.map(|i| Export { name: None, ordinal: i as u32, rva: 0, forwarded: false })
			.collect();
		for i in 0..number_of_functions {
			let off = self.offset_of_rva(functions_rva + (i as u32) * 4).ok_or_else(|| Error::malformed("export table out of image"))?;
			let rva = rd_u32(b, off)?;
			by_ordinal[i].rva = rva;
			// An export RVA landing inside the export directory is an ILT forwarder.
			by_ordinal[i].forwarded = self.directory(DIRECTORY_EXPORT).is_some_and(|(d, size)| {
				rva >= d && rva < d.saturating_add(size)
			});
		}

		for i in 0..number_of_names {
			let name_ptr = self
				.offset_of_rva(names_rva + (i as u32) * 4)
				.ok_or_else(|| Error::malformed("export name table out of image"))?;
			let name = self.cstr(rd_u32(b, name_ptr)?)?;
			let ord_off = self
				.offset_of_rva(ordinals_rva + (i as u32) * 2)
				.ok_or_else(|| Error::malformed("export ordinal table out of image"))?;
			let ord = rd_u16(b, ord_off)? as usize;
			if let Some(slot) = by_ordinal.get_mut(ord) {
				slot.name = Some(name);
			}
		}

		Ok(by_ordinal)
	}

	/// Look up an export by name. Returns the RVA, not a pointer: the caller
	/// adds its own module base.
	pub fn export_rva(&self, name: &str) -> Option<u32> {
		self.exports().ok()?.into_iter().find(|e| e.name.as_deref() == Some(name)).map(|e| e.rva)
	}

	pub fn debug_entries(&self) -> Result<Vec<DebugEntry>> {
		let Some((rva, size)) = self.directory(DIRECTORY_DEBUG) else {
			return Ok(Vec::new());
		};
		let base = self.offset_of_rva(rva).ok_or_else(|| Error::malformed("debug dir out of image"))?;
		let count = (size / 28) as usize;
		let mut out = Vec::with_capacity(count);
		for i in 0..count {
			let off = base + i * 28;
			out.push(DebugEntry {
				kind: rd_u32(self.bytes, off + 12)?,
				size: rd_u32(self.bytes, off + 16)?,
				rva: rd_u32(self.bytes, off + 20)?,
				file_offset: rd_u32(self.bytes, off + 24)?,
			});
		}
		Ok(out)
	}

	/// Bytes of a debug entry's payload, regardless of how we hold the image.
	///
	/// Debug records are the one place where RVA and file offset routinely
	/// disagree, and which of the two is populated depends on the linker, so
	/// we try both — each interpreted correctly: RVAs through the section map,
	/// file offsets as raw byte offsets (never re-mapped; that was a real
	/// bug against chrome.dll, whose debug payload sits outside any section
	/// mapping).
	pub fn debug_payload(&self, entry: &DebugEntry) -> Option<&'a [u8]> {
		let len = entry.size as usize;
		let raw = entry.file_offset as usize;
		let raw_bytes = self.bytes.get(raw..raw.checked_add(len)?);
		match self.kind {
			ImageKind::Mapped => self.slice(entry.rva, len).or(raw_bytes),
			ImageKind::File => raw_bytes.or_else(|| self.slice(entry.rva, len)),
		}
	}

	/// The raw `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`) byte range.
	pub fn exception_directory(&self) -> Option<&'a [u8]> {
		let (rva, size) = self.directory(DIRECTORY_EXCEPTION)?;
		self.slice(rva, size as usize)
	}
}
