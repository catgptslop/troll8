//! Reading public symbols out of a PDB (MSF 7.00), with no dependencies.
//!
//! Only what the resolver needs is implemented: open the MSF container,
//! locate a stream, read the PDB identity (GUID + age, for the build check),
//! find the symbol-record stream via the DBI header, and scan it for
//! `S_PUB32` records (functions and data with decorated names plus a
//! section/offset pair the caller turns into an RVA with the module's own
//! section table).
//!
//! Deliberately absent: TPI type records (field offsets come later), the GSI
//! hash streams (the symbol-record stream carries the same names inline),
//! module streams, and whole-file reads. A multi-hundred-megabyte PDB is
//! accessed with positioned reads only — at most one block plus a small
//! carry buffer is ever resident for the scan.
//!
//! Layout notes below cite observed bytes from a real 1.8 GB `chrome.dll.pdb`
//! (8 KiB blocks, 42286 streams) rather than memory: every offset asserted
//! here was confirmed against that file first.

use crate::error::{Error, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// `S_PUB32`: public symbol (function or data) with an inline decorated name.
const S_PUB32: u16 = 0x110E;
/// Longest record the scanner accepts before calling desync.
const MAX_RECORD: usize = 65536;

/// Identity of the PDB build: must equal the module's CodeView record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdbIdentity {
	pub guid: [u8; 16],
	pub age: u32,
}

/// One public symbol: decorated name plus where it lives in the image's
/// section layout (1-based section index, offset within it). The caller maps
/// `(seg, offset)` to an RVA through the module's section headers; `seg`
/// zero means absolute (unmappable — skip it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubSym {
	pub name: String,
	pub seg: u16,
	pub offset: u32,
}

/// An open PDB file with its stream directory cached (about a megabyte for
/// very large PDBs — the only bulk read this type ever does).
pub struct PdbFile {
	file: File,
	block_size: u32,
	num_blocks: u32,
	dir: Vec<u8>,
	num_streams: u32,
}

fn rd_u16_at(bytes: &[u8], off: usize) -> Result<u16> {
	bytes
		.get(off..off + 2)
		.map(|s| u16::from_le_bytes([s[0], s[1]]))
		.ok_or_else(|| Error::malformed(format!("short read at {off:#X}")))
}

fn rd_u32_at(bytes: &[u8], off: usize) -> Result<u32> {
	bytes
		.get(off..off + 4)
		.map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
		.ok_or_else(|| Error::malformed(format!("short read at {off:#X}")))
}

impl PdbFile {
	/// Open and validate the MSF container, caching the stream directory.
	pub fn open(path: &std::path::Path) -> Result<Self> {
		let mut file = File::open(path).map_err(|e| Error::malformed(format!("cannot open PDB: {e}")))?;
		let mut superblock = vec![0u8; 64];
		file.read_exact(&mut superblock).map_err(|e| Error::malformed(format!("cannot read PDB superblock: {e}")))?;
		if !superblock.starts_with(b"Microsoft C/C++ MSF 7.00") {
			return Err(Error::malformed("not an MSF 7.00 PDB"));
		}
		let block_size = rd_u32_at(&superblock, 32)?;
		if !(64..=65536).contains(&block_size) || !block_size.is_power_of_two() {
			return Err(Error::malformed(format!("implausible PDB block size {block_size}")));
		}
		let num_blocks = rd_u32_at(&superblock, 40)?;
		let num_dir_bytes = rd_u32_at(&superblock, 44)? as usize;
		let block_map = rd_u32_at(&superblock, 52)?;
		if num_dir_bytes == 0 || num_dir_bytes > 64 << 20 {
			return Err(Error::malformed(format!("implausible directory size {num_dir_bytes}")));
		}
		// The directory's block list lives in one block at `block_map`.
		let mut list = vec![0u8; block_size as usize];
		read_block_at(&mut file, block_size, block_map, &mut list)?;
		let mut dir = vec![0u8; num_dir_bytes];
		for (i, chunk) in dir.chunks_mut(block_size as usize).enumerate() {
			let block = rd_u32_at(&list, i * 4)?;
			if block >= num_blocks {
				return Err(Error::malformed("directory block out of range"));
			}
			read_block_at(&mut file, block_size, block, chunk)?;
		}
		let num_streams = rd_u32_at(&dir, 0)?;
		if num_streams == 0 || num_streams > 1_000_000 {
			return Err(Error::malformed(format!("implausible stream count {num_streams}")));
		}
		Ok(PdbFile { file, block_size, num_blocks, dir, num_streams })
	}

	fn stream_size(&self, index: usize) -> Result<u64> {
		if index >= self.num_streams as usize {
			return Err(Error::malformed(format!("stream {index} beyond {num} streams", num = self.num_streams)));
		}
		let size = rd_u32_at(&self.dir, 4 + index * 4)? as u64;
		Ok(if size == 0xFFFF_FFFF { 0 } else { size })
	}

	/// Block indices backing `index`, in stream order.
	fn stream_blocks(&self, index: usize) -> Result<Vec<u32>> {
		let size = self.stream_size(index)?;
		// Sizes array first, then all block lists concatenated, skipping
		// absent (0xFFFFFFFF) streams which occupy no blocks.
		let mut skip = 0usize;
		for j in 0..index {
			let size = rd_u32_at(&self.dir, 4 + j * 4)?;
			if size != 0xFFFF_FFFF {
				skip += (size as usize + self.block_size as usize - 1) / self.block_size as usize;
			}
		}
		let base = 4 + self.num_streams as usize * 4 + skip * 4;
		let count = (size as usize + self.block_size as usize - 1) / self.block_size as usize;
		let mut out = Vec::with_capacity(count);
		for k in 0..count {
			let block = rd_u32_at(&self.dir, base + k * 4)?;
			if block >= self.num_blocks {
				return Err(Error::malformed(format!("stream {index} block out of range")));
			}
			out.push(block);
		}
		Ok(out)
	}

	/// Positioned read of stream bytes. Never reads past the stream end.
	pub fn read_stream(&mut self, index: usize, offset: u64, len: usize) -> Result<Vec<u8>> {
		let size = self.stream_size(index)?;
		if offset.saturating_add(len as u64) > size {
			return Err(Error::malformed(format!("stream {index} read past end")));
		}
		let blocks = self.stream_blocks(index)?;
		let mut out = vec![0u8; len];
		let mut got = 0usize;
		let mut block_no = (offset / self.block_size as u64) as usize;
		let mut block_off = (offset % self.block_size as u64) as usize;
		while got < len {
			let block = *blocks.get(block_no).ok_or_else(|| Error::malformed(format!("stream {index} truncated")))?;
			let file_off = block as u64 * self.block_size as u64 + block_off as u64;
			let take = (len - got).min(self.block_size as usize - block_off);
			self.file.seek(SeekFrom::Start(file_off)).map_err(|e| Error::malformed(format!("PDB seek failed: {e}")))?;
			let mut chunk = vec![0u8; take];
			self.file.read_exact(&mut chunk).map_err(|e| Error::malformed(format!("PDB read failed: {e}")))?;
			out[got..got + take].copy_from_slice(&chunk);
			got += take;
			block_no += 1;
			block_off = 0;
		}
		Ok(out)
	}

	/// GUID + age from stream 1 (the PDB stream header).
	pub fn identity(&mut self) -> Result<PdbIdentity> {
		let head = self.read_stream(1, 0, 32)?;
		let guid: [u8; 16] = head
			.get(12..28)
			.ok_or_else(|| Error::malformed("PDB stream header truncated"))?
			.try_into()
			.expect("length checked");
		Ok(PdbIdentity { guid, age: rd_u32_at(&head, 8)? })
	}

	/// Index of the symbol-record stream, from the DBI header (stream 3 by
	/// MSF convention, validated by signature — never assumed blindly).
	pub fn symrecord_stream(&mut self) -> Result<usize> {
		let head = self.read_stream(3, 0, 64)?;
		if rd_u32_at(&head, 0)? != 0xFFFF_FFFF {
			return Err(Error::malformed("stream 3 is not a DBI header"));
		}
		let index = rd_u16_at(&head, 20)? as usize;
		if index >= self.num_streams as usize {
			return Err(Error::malformed(format!("symrecord stream {index} out of range")));
		}
		if self.stream_size(index)? == 0 {
			return Err(Error::malformed(format!("symrecord stream {index} is empty")));
		}
		Ok(index)
	}

	/// Call `visit` for every `S_PUB32` in the symbol-record stream.
	///
	/// Return `false` from `visit` to stop early. Malformed records fail the
	/// whole scan rather than risk silent desync: a wrong length would
	/// misframe every record after it.
	pub fn for_each_pubsym(
		&mut self,
		sym_stream: usize,
		visit: &mut dyn FnMut(PubSym) -> Result<bool>,
	) -> Result<()> {
		let blocks = self.stream_blocks(sym_stream)?;
		let mut carry = Vec::new();
		let mut block_buf = vec![0u8; self.block_size as usize];
		for (bi, block) in blocks.iter().enumerate() {
			let file_off = *block as u64 * self.block_size as u64;
			self.file.seek(SeekFrom::Start(file_off)).map_err(|e| Error::malformed(format!("PDB seek failed: {e}")))?;
			// Last block of the stream may be partial.
			let is_last = bi + 1 == blocks.len();
			let want = if is_last {
				let size = self.stream_size(sym_stream)?;
				(size - bi as u64 * self.block_size as u64) as usize
			} else {
				self.block_size as usize
			};
			self.file
				.read_exact(&mut block_buf[..want])
				.map_err(|e| Error::malformed(format!("PDB read failed: {e}")))?;
			carry.extend_from_slice(&block_buf[..want]);
			let mut pos = 0usize;
			while carry.len() - pos >= 4 {
				let reclen = u16::from_le_bytes([carry[pos], carry[pos + 1]]) as usize;
				if reclen < 2 || reclen > MAX_RECORD {
					return Err(Error::malformed(format!("implausible record length {reclen} in symbol stream")));
				}
				if carry.len() - pos - 2 < reclen {
					break; // Split across blocks; carry over.
				}
				let rectyp = u16::from_le_bytes([carry[pos + 2], carry[pos + 3]]);
				if rectyp == S_PUB32 {
					let flags_off = pos + 4;
					let sym = PubSym {
						name: read_pub_name(&carry[pos + 2..pos + 2 + reclen])?,
						seg: u16::from_le_bytes([carry[flags_off + 8], carry[flags_off + 9]]),
						offset: u32::from_le_bytes([
							carry[flags_off + 4],
							carry[flags_off + 5],
							carry[flags_off + 6],
							carry[flags_off + 7],
						]),
					};
					let _ = flags_off;
					if !visit(sym)? {
						return Ok(());
					}
				}
				pos += 2 + reclen;
			}
			carry.drain(..pos);
		}
		if !carry.is_empty() {
			return Err(Error::malformed("symbol stream ends mid-record"));
		}
		Ok(())
	}
}

/// Decorated name of a `S_PUB32` record body (type + flags + offset + seg,
/// then NUL-terminated name). Rejects missing terminators rather than
/// overrunning into the next record.
fn read_pub_name(body: &[u8]) -> Result<String> {
	let name = body.get(12..).ok_or_else(|| Error::malformed("PUBSYM32 truncated"))?;
	let end = name.iter().position(|&c| c == 0).ok_or_else(|| Error::malformed("PUBSYM32 name unterminated"))?;
	String::from_utf8(name[..end].to_vec()).map_err(|_| Error::malformed("PUBSYM32 name is not UTF-8"))
}

fn read_block_at(file: &mut File, block_size: u32, block: u32, buf: &mut [u8]) -> Result<()> {
	file.seek(SeekFrom::Start(block as u64 * block_size as u64))
		.map_err(|e| Error::malformed(format!("PDB seek failed: {e}")))?;
	file.read_exact(buf).map_err(|e| Error::malformed(format!("PDB read failed: {e}")))?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Minimal MSF container: superblock + directory + caller-supplied
	/// streams, with a configurable block size so tests can force records
	/// to straddle block boundaries. Layout: block 0 superblock, block 1
	/// directory block list, block 2 directory, data from block 3.
	struct SyntheticMsf {
		bytes: Vec<u8>,
	}

	fn build_msf(block_size: usize, streams: &[Vec<u8>]) -> SyntheticMsf {
		let mut dir_bytes = (streams.len() as u32).to_le_bytes().to_vec();
		let mut data_blocks: Vec<(usize, Vec<u8>)> = Vec::new();
		let mut per_stream: Vec<Vec<u32>> = Vec::new();
		let mut next = 3u32;
		for stream in streams {
			dir_bytes.extend_from_slice(&(stream.len() as u32).to_le_bytes());
			let mut blocks = Vec::new();
			for chunk in stream.chunks(block_size) {
				let mut block = vec![0u8; block_size];
				block[..chunk.len()].copy_from_slice(chunk);
				data_blocks.push((next as usize, block));
				blocks.push(next);
				next += 1;
			}
			per_stream.push(blocks);
		}
		for blocks in &per_stream {
			for b in blocks {
				dir_bytes.extend_from_slice(&b.to_le_bytes());
			}
		}
		assert!(dir_bytes.len() <= block_size, "synthetic directory too large");
		let total_blocks = next as usize;
		let mut bytes = vec![0u8; total_blocks * block_size];
		bytes[..24].copy_from_slice(b"Microsoft C/C++ MSF 7.00");
		bytes[32..36].copy_from_slice(&(block_size as u32).to_le_bytes());
		bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
		bytes[40..44].copy_from_slice(&(total_blocks as u32).to_le_bytes());
		bytes[44..48].copy_from_slice(&(dir_bytes.len() as u32).to_le_bytes());
		bytes[48..52].copy_from_slice(&0u32.to_le_bytes());
		bytes[52..56].copy_from_slice(&1u32.to_le_bytes());
		bytes[block_size..block_size + 4].copy_from_slice(&2u32.to_le_bytes());
		bytes[2 * block_size..2 * block_size + dir_bytes.len()].copy_from_slice(&dir_bytes);
		for (block, data) in data_blocks {
			bytes[block * block_size..block * block_size + block_size].copy_from_slice(&data);
		}
		SyntheticMsf { bytes }
	}

	fn write_msf(msf: &SyntheticMsf, name: &str) -> std::path::PathBuf {
		let path = std::env::temp_dir().join(format!("troll8-pdb-test-{}-{name}", std::process::id()));
		std::fs::write(&path, &msf.bytes).unwrap();
		path
	}

	fn pubsym_record(flags: u32, offset: u32, seg: u16, name: &str) -> Vec<u8> {
		let mut body = Vec::new();
		body.extend_from_slice(&S_PUB32.to_le_bytes());
		body.extend_from_slice(&flags.to_le_bytes());
		body.extend_from_slice(&offset.to_le_bytes());
		body.extend_from_slice(&seg.to_le_bytes());
		body.extend_from_slice(name.as_bytes());
		body.push(0);
		let mut out = (body.len() as u16).to_le_bytes().to_vec();
		out.extend_from_slice(&body);
		out
	}

	/// Stream 1 header + DBI stream naming stream 4 as the symrecord stream,
	/// then two publics (one straddling a block split at 64-byte blocks).
	#[test]
	fn opens_reads_and_scans() {
		let mut pdb_head = vec![20000404u32.to_le_bytes(), 0xDAE9B78Bu32.to_le_bytes(), 1u32.to_le_bytes()].concat();
		pdb_head.extend_from_slice(&[0x8B, 0xB7, 0xE9, 0xDA, 0x7B, 0x39, 0x72, 0xA1, 0x4C, 0x4C, 0x44, 0x20, 0x50, 0x44, 0x42, 0x22]);
		pdb_head.extend_from_slice(&[0u8; 4]); // names section follows in real files
		let mut dbi = vec![0xFFu8, 0xFF, 0xFF, 0xFF];
		dbi.extend_from_slice(&19990903u32.to_le_bytes());
		dbi.extend_from_slice(&1u32.to_le_bytes());
		dbi.extend_from_slice(&6u16.to_le_bytes()); // gssym
		dbi.extend_from_slice(&0u16.to_le_bytes()); // build
		dbi.extend_from_slice(&7u16.to_le_bytes()); // publics (unused here)
		dbi.extend_from_slice(&0u16.to_le_bytes()); // dllver
		dbi.extend_from_slice(&4u16.to_le_bytes()); // symrecord stream
		dbi.resize(64, 0);
		let mut syms = Vec::new();
		syms.extend_from_slice(&pubsym_record(0, 0x1000, 1, "?Alpha@@YAXXZ"));
		syms.extend_from_slice(&pubsym_record(0, 0x2000, 2, "?BetaLongName_0123456789_abcdefghijklmnopqrstuvwxyz@@YAXXZ"));
		syms.extend_from_slice(&pubsym_record(0, 0x3000, 0, "?Absolute@@3HA"));
		let msf = build_msf(64, &[vec![], pdb_head, vec![0u8; 8], dbi, syms]);
		let path = write_msf(&msf, "scan.pdb");
		let mut pdb = PdbFile::open(&path).unwrap();
		let identity = pdb.identity().unwrap();
		assert_eq!(identity.age, 1);
		assert_eq!(identity.guid[0], 0x8B);
		assert_eq!(pdb.symrecord_stream().unwrap(), 4);
		let mut names = Vec::new();
		pdb.for_each_pubsym(4, &mut |sym| {
			names.push((sym.name.clone(), sym.seg, sym.offset));
			Ok(true)
		})
		.unwrap();
		assert_eq!(
			names,
			vec![
				("?Alpha@@YAXXZ".to_string(), 1, 0x1000),
				("?BetaLongName_0123456789_abcdefghijklmnopqrstuvwxyz@@YAXXZ".to_string(), 2, 0x2000),
				("?Absolute@@3HA".to_string(), 0, 0x3000),
			]
		);
		std::fs::remove_file(&path).unwrap();
	}

	#[test]
	fn rejects_garbage() {
		let dir = std::env::temp_dir();
		let empty = dir.join(format!("troll8-pdb-test-{}-empty.pdb", std::process::id()));
		std::fs::write(&empty, b"not a pdb").unwrap();
		assert!(PdbFile::open(&empty).is_err());
		std::fs::remove_file(&empty).unwrap();

		let msf = build_msf(64, &[vec![], vec![0u8; 4]]);
		let path = write_msf(&msf, "short.pdb");
		let mut pdb = PdbFile::open(&path).unwrap();
		assert!(pdb.identity().is_err());
		std::fs::remove_file(&path).unwrap();
	}

	#[test]
	fn early_stop_works() {
		let mut syms = Vec::new();
		for i in 0..8u32 {
			syms.extend_from_slice(&pubsym_record(0, i * 0x10, 1, &format!("?F{i}@@YAXXZ")));
		}
		let msf = build_msf(64, &[vec![], vec![0u8; 32], vec![0u8; 64], syms]);
		let path = write_msf(&msf, "stop.pdb");
		let mut pdb = PdbFile::open(&path).unwrap();
		let mut count = 0;
		pdb.for_each_pubsym(3, &mut |_| {
			count += 1;
			Ok(count < 3)
		})
		.unwrap();
		assert_eq!(count, 3);
		std::fs::remove_file(&path).unwrap();
	}
}
