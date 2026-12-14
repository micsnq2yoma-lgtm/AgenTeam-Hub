//! Zero-dependency, bounded RFC 1952 GZIP decompressor for organization LLM
//! gateway request bodies.
//!
//! Security guarantees:
//! * Enforces a hard output ceiling (`max_output`, typically 16 MiB) on every
//!   emitted byte during streaming DEFLATE inflation so gzip bombs are stopped
//!   immediately at `max_output + 1` with [`GzipError::TooLarge`] and bounded
//!   memory.
//! * Strictly validates RFC 1952 magic bytes, compression method (`8`),
//!   reserved flag bits, optional header fields (`FEXTRA`, `FNAME`, `FCOMMENT`,
//!   `FHCRC` with CRC-16 verification), and the 8-byte trailer (`CRC32` +
//!   `ISIZE`) for every member, rejecting trailing garbage.

use crate::team_bundles::zip_reader::{crc32_ieee, inflate_raw_with_consumed, ZipError};

const GZIP_ID1: u8 = 0x1f;
const GZIP_ID2: u8 = 0x8b;
const GZIP_METHOD_DEFLATE: u8 = 8;

const FLG_FHCRC: u8 = 0x02;
const FLG_FEXTRA: u8 = 0x04;
const FLG_FNAME: u8 = 0x08;
const FLG_FCOMMENT: u8 = 0x10;
const FLG_RESERVED: u8 = 0xE0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GzipError {
    TooLarge,
    Invalid(&'static str),
}

impl std::fmt::Display for GzipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GzipError::TooLarge => write!(f, "decompressed gzip body exceeds size limit"),
            GzipError::Invalid(reason) => write!(f, "invalid gzip body: {reason}"),
        }
    }
}

/// Decompress one or more concatenated RFC 1952 GZIP members while enforcing a
/// strict `max_output` byte ceiling across the entire decompressed output.
pub fn gunzip_bounded(input: &[u8], max_output: usize) -> Result<Vec<u8>, GzipError> {
    if input.is_empty() {
        return Err(GzipError::Invalid("empty gzip stream"));
    }

    let mut offset = 0usize;
    let mut combined: Option<Vec<u8>> = None;

    while offset < input.len() {
        let member_start = offset;
        let header_end = parse_member_header(input, member_start)?;

        let already_written = combined.as_ref().map_or(0, Vec::len);
        let remaining_budget = max_output
            .checked_sub(already_written)
            .ok_or(GzipError::TooLarge)?;

        let (member_out, consumed) =
            inflate_raw_with_consumed(&input[header_end..], remaining_budget).map_err(|err| {
                match err {
                    ZipError::UnpackedTooLarge => GzipError::TooLarge,
                    _ => GzipError::Invalid("corrupt deflate stream"),
                }
            })?;

        let trailer_start = header_end
            .checked_add(consumed)
            .ok_or(GzipError::Invalid("gzip stream offset overflow"))?;
        let trailer_end = trailer_start
            .checked_add(8)
            .ok_or(GzipError::Invalid("gzip trailer offset overflow"))?;
        let trailer = input
            .get(trailer_start..trailer_end)
            .ok_or(GzipError::Invalid("truncated gzip trailer"))?;

        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

        if crc32_ieee(&member_out) != expected_crc {
            return Err(GzipError::Invalid("gzip crc32 mismatch"));
        }
        if (member_out.len() as u32) != expected_isize {
            return Err(GzipError::Invalid("gzip isize mismatch"));
        }

        match combined.as_mut() {
            None => combined = Some(member_out),
            Some(buf) => buf.extend_from_slice(&member_out),
        }

        offset = trailer_end;
    }

    Ok(combined.unwrap_or_default())
}

fn parse_member_header(input: &[u8], start: usize) -> Result<usize, GzipError> {
    let fixed_end = start
        .checked_add(10)
        .ok_or(GzipError::Invalid("gzip header offset overflow"))?;
    let fixed = input
        .get(start..fixed_end)
        .ok_or(GzipError::Invalid("truncated gzip header"))?;

    if fixed[0] != GZIP_ID1 || fixed[1] != GZIP_ID2 {
        return Err(GzipError::Invalid("invalid gzip magic"));
    }
    if fixed[2] != GZIP_METHOD_DEFLATE {
        return Err(GzipError::Invalid("unsupported gzip compression method"));
    }
    let flags = fixed[3];
    if (flags & FLG_RESERVED) != 0 {
        return Err(GzipError::Invalid("non-zero reserved gzip header flags"));
    }

    let mut pos = fixed_end;

    if (flags & FLG_FEXTRA) != 0 {
        let len_end = pos
            .checked_add(2)
            .ok_or(GzipError::Invalid("gzip FEXTRA length overflow"))?;
        let xlen_bytes = input
            .get(pos..len_end)
            .ok_or(GzipError::Invalid("truncated gzip FEXTRA length"))?;
        let xlen = usize::from(u16::from_le_bytes([xlen_bytes[0], xlen_bytes[1]]));
        pos = len_end
            .checked_add(xlen)
            .ok_or(GzipError::Invalid("gzip FEXTRA payload overflow"))?;
        if pos > input.len() {
            return Err(GzipError::Invalid("truncated gzip FEXTRA payload"));
        }
    }

    if (flags & FLG_FNAME) != 0 {
        pos = skip_nul_terminated(input, pos, "unterminated gzip FNAME")?;
    }

    if (flags & FLG_FCOMMENT) != 0 {
        pos = skip_nul_terminated(input, pos, "unterminated gzip FCOMMENT")?;
    }

    if (flags & FLG_FHCRC) != 0 {
        let hcrc_end = pos
            .checked_add(2)
            .ok_or(GzipError::Invalid("gzip FHCRC offset overflow"))?;
        let hcrc_bytes = input
            .get(pos..hcrc_end)
            .ok_or(GzipError::Invalid("truncated gzip FHCRC"))?;
        let expected_hcrc = u16::from_le_bytes([hcrc_bytes[0], hcrc_bytes[1]]);
        let actual_hcrc = (crc32_ieee(&input[start..pos]) & 0xFFFF) as u16;
        if actual_hcrc != expected_hcrc {
            return Err(GzipError::Invalid("gzip header crc16 mismatch"));
        }
        pos = hcrc_end;
    }

    Ok(pos)
}

fn skip_nul_terminated(
    input: &[u8],
    start: usize,
    err_msg: &'static str,
) -> Result<usize, GzipError> {
    let tail = input.get(start..).ok_or(GzipError::Invalid(err_msg))?;
    let rel = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(GzipError::Invalid(err_msg))?;
    Ok(start + rel + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real RFC 1952 gzip generated via Node.js `zlib.gzipSync` for:
    /// `{"model":"deepseek-chat","max_tokens":1024,"stream":false,"messages":[{"role":"user","content":"hello "...x80}]}`
    const REAL_JSON_GZIP_HEX: &str = "1f8b080000000000000aedc4410ac2400c05d0ab94bf1e41c555ae2222a1fd5a686622930842e9dd7b0fe95bbc15d5271a0413f90972398db3260aaafe9ee90b5b402ee7ebad20b2532be4a5162ca88cd03703725fd1dd08c137d851307a4bb68460a6990fc7ff3ab6c7b603220504cf44020000";

    /// Real RFC 1952 gzip generated via Node.js `zlib.gzipSync(Buffer.alloc(65536, 0x41))`
    /// (64 KiB of `'A'` compressed to 97 bytes).
    const BLOCK_64K_GZIP_HEX: &str = "1f8b080000000000020aedc181000000008020b6fda516a90a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006a80069ba000000100";

    fn build_stored_gzip(payload: &[u8], with_optional_headers: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let flags = if with_optional_headers {
            FLG_FEXTRA | FLG_FNAME | FLG_FCOMMENT | FLG_FHCRC
        } else {
            0
        };
        let header = [
            GZIP_ID1,
            GZIP_ID2,
            GZIP_METHOD_DEFLATE,
            flags,
            0,
            0,
            0,
            0,
            0,
            3,
        ];
        out.extend_from_slice(&header);
        if with_optional_headers {
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(b"AT");
            out.extend_from_slice(b"payload.json\0");
            out.extend_from_slice(b"hub-test\0");
            let hcrc = (crc32_ieee(&out) & 0xFFFF) as u16;
            out.extend_from_slice(&hcrc.to_le_bytes());
        }
        // Raw DEFLATE stored blocks (max 65535 bytes each).
        if payload.is_empty() {
            out.push(0x01); // BFINAL=1, BTYPE=00
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(!0u16).to_le_bytes());
        } else {
            let chunks: Vec<&[u8]> = payload.chunks(u16::MAX as usize).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                let bfinal = u8::from(idx + 1 == chunks.len());
                out.push(bfinal);
                let len = chunk.len() as u16;
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&(!len).to_le_bytes());
                out.extend_from_slice(chunk);
            }
        }
        out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn decompresses_real_node_zlib_gzip_payload() {
        let gz = hex::decode(REAL_JSON_GZIP_HEX).expect("valid hex");
        let expected = format!(
            "{{\"model\":\"deepseek-chat\",\"max_tokens\":1024,\"stream\":false,\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
            "hello ".repeat(80)
        );
        let decoded = gunzip_bounded(&gz, 16 * 1024 * 1024).expect("gunzip succeeds");
        assert_eq!(decoded, expected.as_bytes());
    }

    #[test]
    fn decompresses_optional_headers_with_hcrc_and_concatenated_members() {
        let part1 = build_stored_gzip(b"{\"a\":1,", true);
        let part2 = build_stored_gzip(b"\"b\":2}", false);
        let mut combined = part1;
        combined.extend_from_slice(&part2);
        let decoded = gunzip_bounded(&combined, 1024).expect("concatenated gzip succeeds");
        assert_eq!(decoded, b"{\"a\":1,\"b\":2}");
    }

    #[test]
    fn rejects_corrupt_crc_isize_header_and_trailing_garbage() {
        let valid = hex::decode(REAL_JSON_GZIP_HEX).expect("valid hex");

        // Corrupt CRC32
        let mut bad_crc = valid.clone();
        let len = bad_crc.len();
        bad_crc[len - 8] ^= 0xFF;
        assert!(matches!(
            gunzip_bounded(&bad_crc, 4096),
            Err(GzipError::Invalid("gzip crc32 mismatch"))
        ));

        // Corrupt ISIZE
        let mut bad_isize = valid.clone();
        bad_isize[len - 1] ^= 0x01;
        assert!(matches!(
            gunzip_bounded(&bad_isize, 4096),
            Err(GzipError::Invalid("gzip isize mismatch"))
        ));

        // Truncated trailer
        assert!(matches!(
            gunzip_bounded(&valid[..len - 2], 4096),
            Err(GzipError::Invalid(_))
        ));

        // Trailing garbage bytes after valid member
        let mut trailing = valid.clone();
        trailing.extend_from_slice(b"junk");
        assert!(matches!(
            gunzip_bounded(&trailing, 4096),
            Err(GzipError::Invalid(_))
        ));

        // Reserved flag bit set
        let mut bad_flags = valid.clone();
        bad_flags[3] |= 0x20;
        assert!(matches!(
            gunzip_bounded(&bad_flags, 4096),
            Err(GzipError::Invalid("non-zero reserved gzip header flags"))
        ));

        // Corrupt header CRC16
        let mut with_hcrc = build_stored_gzip(b"hello", true);
        with_hcrc[10] ^= 0x01;
        assert!(matches!(
            gunzip_bounded(&with_hcrc, 4096),
            Err(GzipError::Invalid("gzip header crc16 mismatch"))
        ));
    }

    #[test]
    fn enforces_exact_max_output_bound_without_oom_on_gzip_bomb() {
        let block = hex::decode(BLOCK_64K_GZIP_HEX).expect("valid hex");

        // Single 64 KiB member succeeds at exact limit and fails at limit - 1.
        let exact = gunzip_bounded(&block, 65536).expect("exact limit");
        assert_eq!(exact.len(), 65536);
        assert_eq!(gunzip_bounded(&block, 65535), Err(GzipError::TooLarge));

        // 257 concatenated 64 KiB members = 16 MiB + 64 KiB (only ~25 KiB wire size)
        // must be stopped immediately at the 16 MiB ceiling.
        let mut bomb = Vec::with_capacity(block.len() * 257);
        for _ in 0..257 {
            bomb.extend_from_slice(&block);
        }
        assert!(bomb.len() < 32 * 1024);
        assert_eq!(
            gunzip_bounded(&bomb, 16 * 1024 * 1024),
            Err(GzipError::TooLarge)
        );
    }
}
