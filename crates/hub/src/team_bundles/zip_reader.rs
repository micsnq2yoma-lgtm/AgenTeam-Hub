//! Zero-dependency, strict streaming ZIP reader and RFC 1951 DEFLATE inflater
//! for organization team bundles.
//!
//! Security guarantees:
//! * Enforces archive size (<= 8 MiB), total unpacked size (<= 16 MiB),
//!   entry count (<= 257: `agenteam-team.json` + <= 256 objects), and
//!   compression ratio (<= 100:1) during streaming decompression.
//! * Rejects encrypted entries, ZIP64, multi-disk archives, trailing/polyglot
//!   bytes, overlapping local entries, directories, Unix symlinks / non-regular
//!   files, duplicate entry names (exact or case-folded), non-UTF-8 entry names,
//!   and Local/Central directory header mismatches.

use std::collections::HashSet;

pub const MAX_ARCHIVE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_UNPACKED_BYTES: usize = 16 * 1024 * 1024;
/// `agenteam-team.json` + up to 256 content-addressed objects.
pub const MAX_ZIP_ENTRIES: usize = 257;
pub const MAX_COMPRESSION_RATIO: usize = 100;
/// Small entries below this unpacked threshold are exempted from per-entry
/// ratio checks (whole-archive ratio still applies above this threshold).
const RATIO_MIN_UNPACKED_BYTES: usize = 4096;

const SIG_LOCAL_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const FLAG_STRONG_ENCRYPTED: u16 = 0x0040;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    ArchiveTooLarge,
    Malformed(String),
    TooManyEntries,
    UnpackedTooLarge,
    CompressionRatioExceeded,
    UnsupportedFeature(String),
    CrcMismatch(String),
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZipError::ArchiveTooLarge => write!(f, "zip archive exceeds 8 MiB limit"),
            ZipError::Malformed(msg) => write!(f, "malformed zip archive: {msg}"),
            ZipError::TooManyEntries => write!(f, "zip archive exceeds entry count limit"),
            ZipError::UnpackedTooLarge => {
                write!(f, "zip archive exceeds 16 MiB unpacked size limit")
            }
            ZipError::CompressionRatioExceeded => {
                write!(f, "zip archive exceeds 100:1 compression ratio limit")
            }
            ZipError::UnsupportedFeature(msg) => write!(f, "disallowed zip feature: {msg}"),
            ZipError::CrcMismatch(name) => write!(f, "crc32 mismatch for entry {name}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedZip {
    pub entries: Vec<ZipEntry>,
    pub total_unpacked_bytes: usize,
}

pub fn parse_strict_zip(data: &[u8]) -> Result<ParsedZip, ZipError> {
    if data.len() > MAX_ARCHIVE_BYTES {
        return Err(ZipError::ArchiveTooLarge);
    }
    if data.len() < 22 {
        return Err(ZipError::Malformed("archive too short".into()));
    }

    let eocd_pos = find_eocd(data)?;
    let disk_num = read_u16(data, eocd_pos + 4)?;
    let cd_disk = read_u16(data, eocd_pos + 6)?;
    let disk_entries = read_u16(data, eocd_pos + 8)?;
    let total_entries = read_u16(data, eocd_pos + 10)?;
    let cd_size = read_u32(data, eocd_pos + 12)?;
    let cd_offset = read_u32(data, eocd_pos + 16)?;
    let comment_len = read_u16(data, eocd_pos + 20)? as usize;

    if eocd_pos + 22 + comment_len != data.len() {
        return Err(ZipError::Malformed(
            "trailing bytes after end of central directory".into(),
        ));
    }
    if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
        return Err(ZipError::UnsupportedFeature(
            "multi-disk archives are not allowed".into(),
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(ZipError::UnsupportedFeature(
            "zip64 archives are not allowed".into(),
        ));
    }
    let entry_count = usize::from(total_entries);
    if entry_count == 0 {
        return Err(ZipError::Malformed("archive contains no entries".into()));
    }
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(ZipError::TooManyEntries);
    }

    let cd_start = cd_offset as usize;
    let cd_end = cd_start
        .checked_add(cd_size as usize)
        .ok_or_else(|| ZipError::Malformed("central directory overflow".into()))?;
    if cd_end != eocd_pos {
        return Err(ZipError::Malformed(
            "central directory bounds do not match EOCD".into(),
        ));
    }

    let mut cursor = cd_start;
    let mut seen_names = HashSet::with_capacity(entry_count);
    let mut seen_lower = HashSet::with_capacity(entry_count);
    let mut used_ranges: Vec<(usize, usize)> = Vec::with_capacity(entry_count);
    let mut entries = Vec::with_capacity(entry_count);
    let mut total_unpacked: usize = 0;
    let mut total_compressed: usize = 0;

    for _ in 0..entry_count {
        if cursor + 46 > cd_end {
            return Err(ZipError::Malformed(
                "truncated central directory header".into(),
            ));
        }
        if read_u32(data, cursor)? != SIG_CENTRAL_HEADER {
            return Err(ZipError::Malformed(
                "invalid central directory signature".into(),
            ));
        }
        let version_made_by = read_u16(data, cursor + 4)?;
        let flags = read_u16(data, cursor + 8)?;
        let method = read_u16(data, cursor + 10)?;
        let expected_crc = read_u32(data, cursor + 16)?;
        let comp_size = read_u32(data, cursor + 20)? as usize;
        let uncomp_size = read_u32(data, cursor + 24)? as usize;
        let name_len = read_u16(data, cursor + 28)? as usize;
        let extra_len = read_u16(data, cursor + 30)? as usize;
        let entry_comment_len = read_u16(data, cursor + 32)? as usize;
        let start_disk = read_u16(data, cursor + 34)?;
        let external_attrs = read_u32(data, cursor + 38)?;
        let local_offset = read_u32(data, cursor + 42)? as usize;

        if start_disk != 0 {
            return Err(ZipError::UnsupportedFeature(
                "multi-disk entry is not allowed".into(),
            ));
        }
        if (flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTED)) != 0 {
            return Err(ZipError::UnsupportedFeature(
                "encrypted zip entries are not allowed".into(),
            ));
        }
        if method != METHOD_STORED && method != METHOD_DEFLATE {
            return Err(ZipError::UnsupportedFeature(format!(
                "unsupported compression method {method}"
            )));
        }

        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| ZipError::Malformed("entry name overflow".into()))?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(entry_comment_len))
            .ok_or_else(|| ZipError::Malformed("central header overflow".into()))?;
        if next_cursor > cd_end {
            return Err(ZipError::Malformed("central header exceeds bounds".into()));
        }

        let name_str = std::str::from_utf8(&data[name_start..name_end])
            .map_err(|_| ZipError::Malformed("non-utf8 entry name".into()))?;
        if name_str.is_empty() || name_str.ends_with('/') || name_str.contains('\\') {
            return Err(ZipError::UnsupportedFeature(
                "directory entries or backslashes are not allowed".into(),
            ));
        }
        check_entry_attributes(version_made_by, external_attrs)?;

        if !seen_names.insert(name_str.to_string()) {
            return Err(ZipError::Malformed(format!(
                "duplicate zip entry: {name_str}"
            )));
        }
        if !seen_lower.insert(name_str.to_ascii_lowercase()) {
            return Err(ZipError::Malformed(format!(
                "case-colliding zip entry: {name_str}"
            )));
        }

        // Declared size & ratio pre-checks before allocating or inflating.
        let remaining_budget = MAX_UNPACKED_BYTES
            .checked_sub(total_unpacked)
            .ok_or(ZipError::UnpackedTooLarge)?;
        if uncomp_size > remaining_budget {
            return Err(ZipError::UnpackedTooLarge);
        }
        if comp_size == 0 && uncomp_size > 0 {
            return Err(ZipError::CompressionRatioExceeded);
        }
        if uncomp_size > RATIO_MIN_UNPACKED_BYTES
            && uncomp_size > comp_size.saturating_mul(MAX_COMPRESSION_RATIO)
        {
            return Err(ZipError::CompressionRatioExceeded);
        }

        // Validate matching Local File Header.
        if local_offset + 30 > cd_start {
            return Err(ZipError::Malformed("local header out of bounds".into()));
        }
        if read_u32(data, local_offset)? != SIG_LOCAL_HEADER {
            return Err(ZipError::Malformed("invalid local header signature".into()));
        }
        let local_flags = read_u16(data, local_offset + 6)?;
        let local_method = read_u16(data, local_offset + 8)?;
        let local_crc = read_u32(data, local_offset + 14)?;
        let local_comp = read_u32(data, local_offset + 18)? as usize;
        let local_uncomp = read_u32(data, local_offset + 22)? as usize;
        let local_name_len = read_u16(data, local_offset + 26)? as usize;
        let local_extra_len = read_u16(data, local_offset + 28)? as usize;

        if (local_flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTED)) != 0 {
            return Err(ZipError::UnsupportedFeature(
                "encrypted local header is not allowed".into(),
            ));
        }
        if local_method != method {
            return Err(ZipError::Malformed(
                "local/central compression method mismatch".into(),
            ));
        }
        if (local_flags & FLAG_DATA_DESCRIPTOR) == 0
            && (local_crc != expected_crc || local_comp != comp_size || local_uncomp != uncomp_size)
        {
            return Err(ZipError::Malformed(
                "local/central size or crc mismatch".into(),
            ));
        }

        let local_name_start = local_offset + 30;
        let local_name_end = local_name_start
            .checked_add(local_name_len)
            .ok_or_else(|| ZipError::Malformed("local name overflow".into()))?;
        let data_start = local_name_end
            .checked_add(local_extra_len)
            .ok_or_else(|| ZipError::Malformed("local extra overflow".into()))?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| ZipError::Malformed("entry data overflow".into()))?;
        if data_end > cd_start {
            return Err(ZipError::Malformed(
                "entry payload overlaps central directory".into(),
            ));
        }
        if &data[local_name_start..local_name_end] != name_str.as_bytes() {
            return Err(ZipError::Malformed(
                "local/central entry name mismatch".into(),
            ));
        }
        used_ranges.push((local_offset, data_end));

        let raw_payload = &data[data_start..data_end];
        let unpacked = match method {
            METHOD_STORED => {
                if comp_size != uncomp_size {
                    return Err(ZipError::Malformed(
                        "stored entry compressed/uncompressed size mismatch".into(),
                    ));
                }
                raw_payload.to_vec()
            }
            METHOD_DEFLATE => {
                let entry_limit = remaining_budget.min(uncomp_size);
                let out = inflate_raw(raw_payload, entry_limit)?;
                if out.len() != uncomp_size {
                    return Err(ZipError::Malformed(
                        "inflated byte count does not match declared size".into(),
                    ));
                }
                out
            }
            _ => unreachable!(),
        };

        let actual_crc = crc32_ieee(&unpacked);
        if actual_crc != expected_crc {
            return Err(ZipError::CrcMismatch(name_str.to_string()));
        }

        total_unpacked = total_unpacked
            .checked_add(unpacked.len())
            .ok_or(ZipError::UnpackedTooLarge)?;
        if total_unpacked > MAX_UNPACKED_BYTES {
            return Err(ZipError::UnpackedTooLarge);
        }
        total_compressed = total_compressed.saturating_add(comp_size);
        if total_unpacked > RATIO_MIN_UNPACKED_BYTES
            && total_unpacked > total_compressed.saturating_mul(MAX_COMPRESSION_RATIO)
        {
            return Err(ZipError::CompressionRatioExceeded);
        }

        entries.push(ZipEntry {
            name: name_str.to_string(),
            bytes: unpacked,
        });
        cursor = next_cursor;
    }

    if cursor != cd_end {
        return Err(ZipError::Malformed(
            "central directory contains trailing garbage".into(),
        ));
    }

    // Reject overlapping local file records (zip polyglot / overlap attack).
    used_ranges.sort_unstable_by_key(|&(start, _)| start);
    for pair in used_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(ZipError::Malformed(
                "overlapping local file entries are not allowed".into(),
            ));
        }
    }

    Ok(ParsedZip {
        entries,
        total_unpacked_bytes: total_unpacked,
    })
}

fn check_entry_attributes(version_made_by: u16, external_attrs: u32) -> Result<(), ZipError> {
    // DOS directory bit (0x10)
    if (external_attrs & 0x10) != 0 {
        return Err(ZipError::UnsupportedFeature(
            "directory entry attributes are not allowed".into(),
        ));
    }
    let host_os = version_made_by >> 8;
    let unix_mode = (external_attrs >> 16) & 0o170_000;
    if unix_mode == 0o120_000 {
        return Err(ZipError::UnsupportedFeature(
            "symbolic link entries are not allowed".into(),
        ));
    }
    if unix_mode == 0o040_000 {
        return Err(ZipError::UnsupportedFeature(
            "directory entries are not allowed".into(),
        ));
    }
    if host_os == 3 && unix_mode != 0 && unix_mode != 0o100_000 {
        return Err(ZipError::UnsupportedFeature(
            "non-regular unix file entries are not allowed".into(),
        ));
    }
    Ok(())
}

fn find_eocd(data: &[u8]) -> Result<usize, ZipError> {
    let min_start = data.len().saturating_sub(22 + usize::from(u16::MAX));
    let mut pos = data.len() - 22;
    loop {
        if read_u32(data, pos)? == SIG_EOCD {
            let comment_len = read_u16(data, pos + 20)? as usize;
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
        if pos == min_start {
            break;
        }
        pos -= 1;
    }
    Err(ZipError::Malformed(
        "end of central directory record not found".into(),
    ))
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, ZipError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| ZipError::Malformed("unexpected EOF".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, ZipError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| ZipError::Malformed("unexpected EOF".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ---------------------------------------------------------------------- CRC-32

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Standard IEEE 802.3 CRC-32 used by ZIP and RFC 1952 GZIP.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

// ------------------------------------------------------- RFC 1951 Raw Inflater

const MAX_BITS: usize = 15;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), ZipError> {
        while self.bit_count < n {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| ZipError::Malformed("unexpected EOF in deflate stream".into()))?;
            self.pos += 1;
            self.bit_buf |= u64::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ZipError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_count % 8;
        self.bit_buf >>= drop_bits;
        self.bit_count -= drop_bits;
    }

    fn bytes_consumed_aligned(&mut self) -> usize {
        self.align_to_byte();
        let buffered_bytes = usize::from(self.bit_count / 8);
        self.pos - buffered_bytes
    }

    fn read_aligned_u16(&mut self) -> Result<u16, ZipError> {
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, count: usize, out: &mut Vec<u8>) -> Result<(), ZipError> {
        let mut remaining = count;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            let end = self
                .pos
                .checked_add(remaining)
                .ok_or_else(|| ZipError::Malformed("stored deflate block overflow".into()))?;
            let slice = self
                .data
                .get(self.pos..end)
                .ok_or_else(|| ZipError::Malformed("truncated stored deflate block".into()))?;
            out.extend_from_slice(slice);
            self.pos = end;
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ZipError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(ZipError::Malformed("huffman code length > 15".into()));
            }
            if l > 0 {
                counts[l] = counts[l]
                    .checked_add(1)
                    .ok_or_else(|| ZipError::Malformed("huffman count overflow".into()))?;
            }
        }

        // Check for oversubscribed tree (RFC 1951 section 3.2.2).
        let mut left: i32 = 1;
        for &c in &counts[1..=MAX_BITS] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(ZipError::Malformed("oversubscribed huffman tree".into()));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total += usize::from(counts[bits]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ZipError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = (index + (code - first)) as usize;
                return self.symbols.get(sym_idx).copied().ok_or_else(|| {
                    ZipError::Malformed("huffman symbol index out of range".into())
                });
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(ZipError::Malformed("invalid huffman code".into()))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), ZipError> {
    let mut lit_len = [0u8; 288];
    for item in &mut lit_len[0..=143] {
        *item = 8;
    }
    for item in &mut lit_len[144..=255] {
        *item = 9;
    }
    for item in &mut lit_len[256..=279] {
        *item = 7;
    }
    for item in &mut lit_len[280..=287] {
        *item = 8;
    }
    let dist = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_len)?,
        HuffmanTree::from_lengths(&dist)?,
    ))
}

fn read_dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), ZipError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(ZipError::Malformed(
            "invalid dynamic huffman header counts".into(),
        ));
    }

    let mut code_lengths = [0u8; 19];
    for i in 0..hclen {
        code_lengths[CODE_LENGTH_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let code_tree = HuffmanTree::from_lengths(&code_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = code_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| ZipError::Malformed("repeat code 16 with no previous".into()))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(ZipError::Malformed("huffman length repeat overflow".into()));
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(ZipError::Malformed("huffman zero repeat overflow".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(ZipError::Malformed("huffman zero repeat overflow".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(ZipError::Malformed("invalid code length symbol".into())),
        }
    }

    if lengths[256] == 0 {
        return Err(ZipError::Malformed(
            "dynamic huffman block missing end-of-block symbol".into(),
        ));
    }
    let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

/// Inflate a raw RFC 1951 DEFLATE stream while strictly enforcing `max_output`
/// on every emitted byte.
pub fn inflate_raw(input: &[u8], max_output: usize) -> Result<Vec<u8>, ZipError> {
    inflate_raw_with_consumed(input, max_output).map(|(out, _)| out)
}

/// Inflate a raw RFC 1951 DEFLATE stream while strictly enforcing `max_output`,
/// returning both the decompressed bytes and the exact byte-aligned count of
/// input bytes consumed by the DEFLATE stream (for RFC 1952 GZIP trailers).
pub fn inflate_raw_with_consumed(
    input: &[u8],
    max_output: usize,
) -> Result<(Vec<u8>, usize), ZipError> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(ZipError::Malformed(
                        "stored deflate block len/nlen mismatch".into(),
                    ));
                }
                let len_usize = usize::from(len);
                if out.len().saturating_add(len_usize) > max_output {
                    return Err(ZipError::UnpackedTooLarge);
                }
                reader.read_aligned_bytes(len_usize, &mut out)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    read_dynamic_trees(&mut reader)?
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_output {
                                return Err(ZipError::UnpackedTooLarge);
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let extra_len = reader.read_bits(LENGTH_EXTRA[idx])? as usize;
                            let length = usize::from(LENGTH_BASE[idx]) + extra_len;

                            let dist_sym = dist_tree.decode(&mut reader)? as usize;
                            if dist_sym >= DIST_BASE.len() {
                                return Err(ZipError::Malformed(
                                    "invalid deflate distance symbol".into(),
                                ));
                            }
                            let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                            let distance = usize::from(DIST_BASE[dist_sym]) + extra_dist;
                            if distance == 0 || distance > out.len() {
                                return Err(ZipError::Malformed(
                                    "deflate back-reference exceeds output".into(),
                                ));
                            }
                            if out.len().saturating_add(length) > max_output {
                                return Err(ZipError::UnpackedTooLarge);
                            }
                            for _ in 0..length {
                                let b = out[out.len() - distance];
                                out.push(b);
                            }
                        }
                        _ => {
                            return Err(ZipError::Malformed(
                                "invalid deflate literal/length symbol".into(),
                            ));
                        }
                    }
                }
            }
            _ => return Err(ZipError::Malformed("reserved deflate block type 3".into())),
        }

        if bfinal != 0 {
            break;
        }
    }

    let consumed = reader.bytes_consumed_aligned();
    Ok((out, consumed))
}

// --------------------------------------------------- Test / Builder Utilities

/// Build a valid uncompressed (Stored) ZIP archive from `(name, bytes)` pairs.
pub fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let items: Vec<RawZipEntry<'_>> = files
        .iter()
        .map(|&(name, bytes)| RawZipEntry {
            name,
            method: METHOD_STORED,
            flags: 0,
            compressed: bytes,
            uncompressed_len: bytes.len() as u32,
            crc32: crc32_ieee(bytes),
            version_made_by: 0x0314,
            external_attrs: 0o100_644u32 << 16,
        })
        .collect();
    build_raw_zip(&items)
}

/// Low-level ZIP builder for constructing stored, deflated, or adversarial archives in tests.
pub struct RawZipEntry<'a> {
    pub name: &'a str,
    pub method: u16,
    pub flags: u16,
    pub compressed: &'a [u8],
    pub uncompressed_len: u32,
    pub crc32: u32,
    pub version_made_by: u16,
    pub external_attrs: u32,
}

pub fn build_raw_zip(entries: &[RawZipEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(entries.len());

    for entry in entries {
        offsets.push(out.len() as u32);
        let name_bytes = entry.name.as_bytes();
        out.extend_from_slice(&SIG_LOCAL_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&(entry.compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.uncompressed_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(entry.compressed);
    }

    let cd_offset = out.len() as u32;
    for (entry, &offset) in entries.iter().zip(&offsets) {
        let name_bytes = entry.name.as_bytes();
        out.extend_from_slice(&SIG_CENTRAL_HEADER.to_le_bytes());
        out.extend_from_slice(&entry.version_made_by.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&(entry.compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.uncompressed_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&entry.external_attrs.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }
    let cd_size = out.len() as u32 - cd_offset;

    let count = entries.len() as u16;
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stored_zip_roundtrip() {
        let zip = build_stored_zip(&[
            ("agenteam-team.json", b"{\"schemaVersion\":1}"),
            ("objects/aaa", b"hello"),
        ]);
        let parsed = parse_strict_zip(&zip).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].name, "agenteam-team.json");
        assert_eq!(parsed.entries[1].bytes, b"hello");
    }

    #[test]
    fn inflates_real_fixed_and_dynamic_huffman_deflate_vectors() {
        // Generated via Node.js zlib.deflateRawSync("Hello AgenTeam Deflate!")
        let short_comp = hex::decode("f348cdc9c957704c4fcd0b494dcc5570494dcb492c49550400").unwrap();
        let short_expected = b"Hello AgenTeam Deflate!";
        assert_eq!(
            inflate_raw(&short_comp, 1024).unwrap(),
            short_expected.as_slice()
        );

        // Generated via Node.js zlib.deflateRawSync(JSON with 120x repeated text)
        let long_comp = hex::decode(
            "edc8bb0980301405d055e4d6b1b04d27b881621fcd2506f2019354e2ee222ee000af3b9c0b653f18cdcab3f89ca00785ad251b3887e6a06119735f692214aaaf81d0981873b77c97726581c6e898deea040281e027703f",
        )
        .unwrap();
        let repeated = "AgenTeam ".repeat(120);
        let long_expected = format!(
            "{{\"schemaVersion\":1,\"bundleSlug\":\"demo-team\",\"title\":\"Demo Team\",\"notes\":\"{repeated}\"}}"
        );
        let zip = build_raw_zip(&[RawZipEntry {
            name: "agenteam-team.json",
            method: METHOD_DEFLATE,
            flags: 0,
            compressed: &long_comp,
            uncompressed_len: long_expected.len() as u32,
            crc32: crc32_ieee(long_expected.as_bytes()),
            version_made_by: 0x0314,
            external_attrs: 0o100_644u32 << 16,
        }]);
        let parsed = parse_strict_zip(&zip).unwrap();
        assert_eq!(parsed.entries[0].bytes, long_expected.as_bytes());
    }

    #[test]
    fn rejects_zip_bomb_compression_ratio() {
        // 32768 bytes of 'A' compressed to 47 bytes (~697:1 ratio > 100:1)
        let bomb_comp = hex::decode(
            "edc181000000008020b6fda516a90a0000000000000000000000000000000000000000000000000000000000000018",
        )
        .unwrap();
        let bomb_plain = vec![b'A'; 32768];
        let zip = build_raw_zip(&[RawZipEntry {
            name: "objects/bomb",
            method: METHOD_DEFLATE,
            flags: 0,
            compressed: &bomb_comp,
            uncompressed_len: bomb_plain.len() as u32,
            crc32: crc32_ieee(&bomb_plain),
            version_made_by: 0x0314,
            external_attrs: 0o100_644u32 << 16,
        }]);
        assert_eq!(
            parse_strict_zip(&zip).unwrap_err(),
            ZipError::CompressionRatioExceeded
        );
    }

    #[test]
    fn rejects_symlink_directory_encrypted_and_duplicate_entries() {
        // Unix symlink (0o120777)
        let symlink_zip = build_raw_zip(&[RawZipEntry {
            name: "agenteam-team.json",
            method: METHOD_STORED,
            flags: 0,
            compressed: b"/etc/passwd",
            uncompressed_len: 11,
            crc32: crc32_ieee(b"/etc/passwd"),
            version_made_by: 0x0314,
            external_attrs: 0o120_777u32 << 16,
        }]);
        assert!(matches!(
            parse_strict_zip(&symlink_zip),
            Err(ZipError::UnsupportedFeature(_))
        ));

        // Directory entry
        let dir_zip = build_stored_zip(&[("objects/", b"")]);
        assert!(matches!(
            parse_strict_zip(&dir_zip),
            Err(ZipError::UnsupportedFeature(_))
        ));

        // Encrypted entry
        let enc_zip = build_raw_zip(&[RawZipEntry {
            name: "agenteam-team.json",
            method: METHOD_STORED,
            flags: FLAG_ENCRYPTED,
            compressed: b"{}",
            uncompressed_len: 2,
            crc32: crc32_ieee(b"{}"),
            version_made_by: 0x0314,
            external_attrs: 0o100_644u32 << 16,
        }]);
        assert!(matches!(
            parse_strict_zip(&enc_zip),
            Err(ZipError::UnsupportedFeature(_))
        ));

        // Duplicate entry
        let dup_zip =
            build_stored_zip(&[("agenteam-team.json", b"{}"), ("agenteam-team.json", b"{}")]);
        assert!(matches!(
            parse_strict_zip(&dup_zip),
            Err(ZipError::Malformed(_))
        ));
    }
}
