//! A hand-assembled PE, used only by tests.
//!
//! Every parser in this crate is exercised against bytes we build here rather
//! than a fixture file, so the expected layout is visible next to the assertion.
//! Layout (all RVAs are also file offsets, `FileAlignment == SectionAlignment`):
//!
//! ```text
//! 0x0000  DOS header + stub            0x1000
//! 0x0200  export directory            0x1100
//! 0x0400  debug directory + RSDS      0x1200
//! 0x0600  .text   (code, executable)  0x2000
//! 0x0800  .pdata  (unwind records)    0x3000
//! ```

pub const HEADERS_VA: u32 = 0x1000;
pub const EXPORT_VA: u32 = 0x1100;
pub const DEBUG_VA: u32 = 0x1200;
pub const TEXT_VA: u32 = 0x2000;
pub const TEXT_SIZE: u32 = 0x1000;
pub const PDATA_VA: u32 = 0x3000;
pub const PDATA_SIZE: u32 = 0x200;

pub const SECTION_COUNT: u16 = 2;
pub const MACHINE_AMD64: u16 = 0x8664;
pub const TIME_DATE_STAMP: u32 = 0x6500_0000;

fn u16le(v: u16) -> [u8; 2] {
	v.to_le_bytes()
}
fn u32le(v: u32) -> [u8; 4] {
	v.to_le_bytes()
}

/// One unwind record.
pub const FN_A: (u32, u32) = (0x2000, 0x2100);
pub const FN_B: (u32, u32) = (0x2100, 0x2200);
/// Deliberately malformed, mirroring real Chromium `.pdata` records.
pub const FN_BAD: (u32, u32) = (0x2200, 0x2150);
pub const FN_C: (u32, u32) = (0x2300, 0x2400);

pub const EXPORT_NAME: &str = "?GetCurrent@v8@Isolate@@SAPEAV1@XZ";
pub const EXPORT_RVA: u32 = 0x2020;

/// Build a minimal PE32+ image.
///
/// `time_date_stamp` is a parameter so tests can assert the identity guard
/// rejects a different build.
pub fn synthetic(time_date_stamp: u32) -> Vec<u8> {
	// Headers (DOS + NT + dirs + section table) plus the synthetic export and
	// debug blobs all live below TEXT_VA; the vector must cover them before
	// any of the writes below run.
	let mut b = vec![0u8; TEXT_VA as usize];

	// --- DOS header ---
	b[0] = b'M';
	b[1] = b'Z';
	b[0x3c..0x40].copy_from_slice(&u32le(0x80));

	// --- NT headers ---
	let nt = 0x80;
	b[nt..nt + 4].copy_from_slice(b"PE\0\0");
	let coff = nt + 4;
	b[coff..coff + 2].copy_from_slice(&u16le(MACHINE_AMD64));
	b[coff + 2..coff + 4].copy_from_slice(&u16le(SECTION_COUNT));
	b[coff + 4..coff + 8].copy_from_slice(&u32le(time_date_stamp));
	let size_of_optional = 240u16;
	b[coff + 16..coff + 18].copy_from_slice(&u16le(size_of_optional));

	let opt = coff + 20;
	b[opt..opt + 2].copy_from_slice(&u16le(0x20b)); // PE32+
	b[opt + 16..opt + 20].copy_from_slice(&u32le(TEXT_VA)); // entry point
	b[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
	let size_of_image = PDATA_VA + PDATA_SIZE;
	b[opt + 56..opt + 60].copy_from_slice(&u32le(size_of_image));
	let num_dirs = 16u32;
	b[opt + 108..opt + 112].copy_from_slice(&u32le(num_dirs));

	let dir = opt + 112;
	// 0: export, 3: exception (.pdata), 6: debug
	b[dir..dir + 4].copy_from_slice(&u32le(EXPORT_VA));
	b[dir + 4..dir + 8].copy_from_slice(&u32le(0x100));
	b[dir + 3 * 8..dir + 3 * 8 + 4].copy_from_slice(&u32le(PDATA_VA));
	b[dir + 3 * 8 + 4..dir + 3 * 8 + 8].copy_from_slice(&u32le(PDATA_SIZE));
	b[dir + 6 * 8..dir + 6 * 8 + 4].copy_from_slice(&u32le(DEBUG_VA));
	b[dir + 6 * 8 + 4..dir + 6 * 8 + 8].copy_from_slice(&u32le(0x100));

	// --- section table ---
	let sec = opt + size_of_optional as usize;
	let mut write_section = |off: usize, name: &[u8; 8], vaddr: u32, vsize: u32, chars: u32| {
		b[off..off + 8].copy_from_slice(name);
		b[off + 8..off + 12].copy_from_slice(&u32le(vsize));
		b[off + 12..off + 16].copy_from_slice(&u32le(vaddr));
		b[off + 16..off + 20].copy_from_slice(&u32le(vsize)); // raw size == vsize
		b[off + 20..off + 24].copy_from_slice(&u32le(vaddr)); // raw offset == vaddr
		b[off + 36..off + 40].copy_from_slice(&u32le(chars));
	};
	write_section(sec, b".text\0\0\0", TEXT_VA, TEXT_SIZE, 0x6000_0020); // CNT_CODE | CNT_EXEC | READ
	write_section(sec + 40, b".pdata\0\0", PDATA_VA, PDATA_SIZE, 0x4000_0040); // INITIALIZED | READ

	// --- export directory at 0x1100 ---
	let e = EXPORT_VA as usize;
	b[e + 16..e + 20].copy_from_slice(&u32le(EXPORT_RVA)); // AddressOfFunctions
	b[e + 20..e + 24].copy_from_slice(&u32le(2)); // NumberOfFunctions
	b[e + 24..e + 28].copy_from_slice(&u32le(1)); // NumberOfNames
	b[e + 28..e + 32].copy_from_slice(&u32le(EXPORT_VA + 64)); // AddressOfFunctions
	b[e + 32..e + 36].copy_from_slice(&u32le(EXPORT_VA + 80)); // AddressOfNames
	b[e + 36..e + 40].copy_from_slice(&u32le(EXPORT_VA + 88)); // AddressOfOrdinals
	// function table: [EXPORT_RVA, 0]  (index 0 named, index 1 ordinal-only)
	b[e + 64..e + 68].copy_from_slice(&u32le(EXPORT_RVA));
	b[e + 68..e + 72].copy_from_slice(&u32le(0));
	// name pointer table
	b[e + 80..e + 84].copy_from_slice(&u32le(EXPORT_VA + 96));
	// ordinal table
	b[e + 88..e + 90].copy_from_slice(&u16le(0));
	b[e + 96..e + 96 + EXPORT_NAME.len()].copy_from_slice(EXPORT_NAME.as_bytes());
	b[e + 96 + EXPORT_NAME.len()] = 0;

	// --- debug directory at 0x1200: one CODEVIEW entry pointing at 0x1280 ---
	let d = DEBUG_VA as usize;
	b[d + 12..d + 16].copy_from_slice(&u32le(2)); // Type == IMAGE_DEBUG_TYPE_CODEVIEW
	b[d + 16..d + 20].copy_from_slice(&u32le(0x40)); // SizeOfData
	b[d + 20..d + 24].copy_from_slice(&u32le(DEBUG_VA + 0x80)); // AddressOfRawData
	b[d + 24..d + 28].copy_from_slice(&u32le(DEBUG_VA + 0x80)); // PointerToRawData
	let cv = (DEBUG_VA + 0x80) as usize;
	b[cv..cv + 4].copy_from_slice(b"RSDS");
	b[cv + 4..cv + 20].copy_from_slice(&[0x44, 0x33, 0x22, 0x11, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]);
	b[cv + 20..cv + 24].copy_from_slice(&u32le(9));
	b[cv + 24..cv + 24 + 3].copy_from_slice(b"x\0\0");

	// --- .text: recognisable filler so pattern tests have something to hit ---
	b.resize(TEXT_VA as usize, 0);
	b.resize((TEXT_VA + TEXT_SIZE) as usize, 0xCC);
	// A function prologue at EXPORT_RVA so `is_executable` and `.pdata` agree.
	b[EXPORT_RVA as usize..EXPORT_RVA as usize + 4].copy_from_slice(&[0x40, 0x55, 0x48, 0x83]);

	// --- .pdata: 4 records, one malformed ---
	let p = PDATA_VA as usize;
	b.resize(p, 0);
	b.resize((PDATA_VA + PDATA_SIZE) as usize, 0);
	let mut push = |at: usize, (begin, end): (u32, u32)| {
		b[at..at + 4].copy_from_slice(&u32le(begin));
		b[at + 4..at + 8].copy_from_slice(&u32le(end));
		b[at + 8..at + 12].copy_from_slice(&u32le(0x1000));
	};
	push(p + 0, FN_A);
	push(p + 12, FN_B);
	push(p + 24, FN_BAD);
	push(p + 36, FN_C);

	b.resize(size_of_image as usize, 0);
	b
}
