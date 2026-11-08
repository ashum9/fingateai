//! Month 1, Week 1: Zero-Copy FIX 4.2/4.4/5.0 Wire Scanner & Streaming TCP Defragmenter.
//!
//! Provides:
//! 1. `FixWireView<'a>`: Zero-heap-allocation, stack-resident tag-value scanner over raw
//!    FIX wire bytes (`SOH = 0x01` or pipe `'|'` delimited).
//! 2. Exact `BeginString (8)`, `BodyLength (9)`, and modulo-256 `CheckSum (10)` verification
//!    implementing FIX 4.4 Vol 2 Garbled Message isolation (Rule `R25` / Invariant `I1`).
//! 3. `FixFrameBuilder`: Fast wire encoder with optional fault injection (`corrupt_checksum`,
//!    `corrupt_body_length`) for chaos testing.
//! 4. `FixTcpDefragmenter`: Streaming ring/accumulator buffer that reconstructs complete
//!    FIX frames across fragmented TCP `recv()` calls and Nagle-coalesced multi-message packets.

use std::str;

pub const SOH: u8 = 0x01;
pub const MAX_INLINE_TAGS: usize = 64;

/// A zero-copy byte-offset slice representing a single `tag=value` field inside a wire buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagSlice {
    pub tag: u32,
    pub val_start: u16,
    pub val_len: u16,
}

/// Classification of wire-level framing errors per FIX 4.4 Vol 2 ("Garbled Messages").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFramingError {
    EmptyFrame,
    MissingBeginString,
    MissingBodyLength,
    InvalidBodyLengthValue,
    BodyLengthMismatch { declared: usize, actual: usize },
    MissingCheckSum,
    InvalidCheckSumFormat,
    CheckSumMismatch { declared: u8, computed: u8 },
    MalformedTagField,
    TooManyTags,
}

/// Zero-heap-allocation parsed view over a validated FIX wire frame (`&'a [u8]`).
#[derive(Debug, Clone)]
pub struct FixWireView<'a> {
    raw: &'a [u8],
    delim: u8,
    tags: [TagSlice; MAX_INLINE_TAGS],
    tag_count: usize,
    pub body_length: usize,
    pub checksum: u8,
}

impl<'a> FixWireView<'a> {
    /// Parse and validate a single raw FIX wire frame (`SOH` `0x01` or `'|'` delimited)
    /// with zero heap allocations.
    #[inline]
    pub fn parse_and_validate(raw: &'a [u8]) -> Result<Self, WireFramingError> {
        if raw.is_empty() {
            return Err(WireFramingError::EmptyFrame);
        }
        let delim = if raw.contains(&SOH) { SOH } else { b'|' };

        // 1. First tag must be 8=FIX...
        if raw.len() < 12 || &raw[0..6] != b"8=FIX." {
            return Err(WireFramingError::MissingBeginString);
        }
        let first_delim = memchr_byte(delim, raw, 6).ok_or(WireFramingError::MissingBeginString)?;

        // 2. Second tag must be 9=<BodyLength>
        let tag9_start = first_delim + 1;
        if tag9_start + 2 >= raw.len() || &raw[tag9_start..tag9_start + 2] != b"9=" {
            return Err(WireFramingError::MissingBodyLength);
        }
        let second_delim =
            memchr_byte(delim, raw, tag9_start + 2).ok_or(WireFramingError::MissingBodyLength)?;
        let declared_body_len = parse_u64_ascii(&raw[tag9_start + 2..second_delim])
            .ok_or(WireFramingError::InvalidBodyLengthValue)? as usize;

        // 3. Final tag must be 10=<3-digit CheckSum><delim>
        if raw[raw.len() - 1] != delim || raw.len() < second_delim + 1 + 7 {
            return Err(WireFramingError::MissingCheckSum);
        }
        let trailer_start = raw.len() - 7; // "<delim>10=XYZ<delim>" -> 10=XYZ<delim> is 7 bytes
        if raw[trailer_start - 1] != delim || &raw[trailer_start..trailer_start + 3] != b"10=" {
            return Err(WireFramingError::MissingCheckSum);
        }

        let actual_body_len = trailer_start - (second_delim + 1);
        if actual_body_len != declared_body_len {
            return Err(WireFramingError::BodyLengthMismatch {
                declared: declared_body_len,
                actual: actual_body_len,
            });
        }

        let cs_bytes = &raw[trailer_start + 3..trailer_start + 6];
        if !cs_bytes[0].is_ascii_digit()
            || !cs_bytes[1].is_ascii_digit()
            || !cs_bytes[2].is_ascii_digit()
        {
            return Err(WireFramingError::InvalidCheckSumFormat);
        }
        let declared_cs =
            (cs_bytes[0] - b'0') * 100 + (cs_bytes[1] - b'0') * 10 + (cs_bytes[2] - b'0');

        // Compute modulo-256 CheckSum across prefix [0..trailer_start], treating '|' as SOH (0x01)
        let mut sum: u32 = 0;
        for &b in &raw[..trailer_start] {
            sum += if b == delim { SOH as u32 } else { b as u32 };
        }
        let computed_cs = (sum % 256) as u8;
        if computed_cs != declared_cs {
            return Err(WireFramingError::CheckSumMismatch {
                declared: declared_cs,
                computed: computed_cs,
            });
        }

        // 4. Scan all tags into stack-resident array
        let mut tags = [TagSlice {
            tag: 0,
            val_start: 0,
            val_len: 0,
        }; MAX_INLINE_TAGS];
        let mut tag_count = 0usize;
        let mut cursor = 0usize;

        while cursor < raw.len() {
            if tag_count >= MAX_INLINE_TAGS {
                return Err(WireFramingError::TooManyTags);
            }
            let eq_pos = memchr_byte(b'=', raw, cursor).ok_or(WireFramingError::MalformedTagField)?;
            let end_pos =
                memchr_byte(delim, raw, eq_pos + 1).ok_or(WireFramingError::MalformedTagField)?;
            let tag_num = parse_u64_ascii(&raw[cursor..eq_pos])
                .ok_or(WireFramingError::MalformedTagField)? as u32;

            tags[tag_count] = TagSlice {
                tag: tag_num,
                val_start: (eq_pos + 1) as u16,
                val_len: (end_pos - (eq_pos + 1)) as u16,
            };
            tag_count += 1;
            cursor = end_pos + 1;
        }

        Ok(Self {
            raw,
            delim,
            tags,
            tag_count,
            body_length: declared_body_len,
            checksum: declared_cs,
        })
    }

    /// Look up a tag value as `&'a str` in O(N_tags) linear scan over L1-cached stack slice.
    #[inline]
    pub fn get_str(&self, tag: u32) -> Option<&'a str> {
        for i in 0..self.tag_count {
            let ts = self.tags[i];
            if ts.tag == tag {
                let start = ts.val_start as usize;
                let end = start + ts.val_len as usize;
                return str::from_utf8(&self.raw[start..end]).ok();
            }
        }
        None
    }

    /// Look up an integer tag value (`34=MsgSeqNum`, `36=NewSeqNo`, `7=BeginSeqNo`, etc.).
    #[inline]
    pub fn get_u64(&self, tag: u32) -> Option<u64> {
        for i in 0..self.tag_count {
            let ts = self.tags[i];
            if ts.tag == tag {
                let start = ts.val_start as usize;
                let end = start + ts.val_len as usize;
                return parse_u64_ascii(&self.raw[start..end]);
            }
        }
        None
    }

    /// Look up a boolean FIX flag (`'Y'` -> `Some(true)`, `'N'` -> `Some(false)`).
    #[inline]
    pub fn get_bool(&self, tag: u32) -> Option<bool> {
        self.get_str(tag).and_then(|s| match s {
            "Y" | "true" => Some(true),
            "N" | "false" => Some(false),
            _ => None,
        })
    }

    #[inline]
    pub fn msg_type(&self) -> Option<&'a str> {
        self.get_str(35)
    }

    #[inline]
    pub fn msg_seq_num(&self) -> Option<u64> {
        self.get_u64(34)
    }

    #[inline]
    pub fn tag_count(&self) -> usize {
        self.tag_count
    }

    #[inline]
    pub fn delimiter(&self) -> u8 {
        self.delim
    }
}

#[inline(always)]
fn memchr_byte(needle: u8, haystack: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline(always)]
fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    Some(acc)
}

/// Builder for wire-level FIX 4.4 frames (`8=FIX.4.4\x019=...\x0110=...\x01`).
#[derive(Debug, Clone, Default)]
pub struct FixFrameBuilder {
    body_buf: Vec<u8>,
}

impl FixFrameBuilder {
    pub fn new() -> Self {
        Self {
            body_buf: Vec::with_capacity(256),
        }
    }

    pub fn clear(&mut self) {
        self.body_buf.clear();
    }

    pub fn push_str(&mut self, tag: u32, val: &str) -> &mut Self {
        push_u32_ascii(&mut self.body_buf, tag);
        self.body_buf.push(b'=');
        self.body_buf.extend_from_slice(val.as_bytes());
        self.body_buf.push(SOH);
        self
    }

    pub fn push_u64(&mut self, tag: u32, val: u64) -> &mut Self {
        push_u32_ascii(&mut self.body_buf, tag);
        self.body_buf.push(b'=');
        push_u64_ascii(&mut self.body_buf, val);
        self.body_buf.push(SOH);
        self
    }

    pub fn push_bool(&mut self, tag: u32, val: bool) -> &mut Self {
        self.push_str(tag, if val { "Y" } else { "N" })
    }

    /// Encode complete SOH-delimited FIX 4.4 wire bytes with optional chaos fault injection.
    pub fn finish_soh_bytes(
        &self,
        corrupt_checksum: bool,
        corrupt_body_length: bool,
    ) -> Vec<u8> {
        let mut body_len = self.body_buf.len();
        if corrupt_body_length {
            body_len += 7;
        }
        let mut out = Vec::with_capacity(32 + self.body_buf.len());
        out.extend_from_slice(b"8=FIX.4.4\x019=");
        push_u64_ascii(&mut out, body_len as u64);
        out.push(SOH);
        out.extend_from_slice(&self.body_buf);

        let mut sum: u32 = 0;
        for &b in &out {
            sum += b as u32;
        }
        let mut cs = (sum % 256) as u8;
        if corrupt_checksum {
            cs = cs.wrapping_add(42);
        }
        out.extend_from_slice(b"10=");
        out.push(b'0' + (cs / 100));
        out.push(b'0' + ((cs / 10) % 10));
        out.push(b'0' + (cs % 10));
        out.push(SOH);
        out
    }

    /// Encode pipe-delimited string (`8=FIX.4.4|9=...|10=...|`) for human/JSON logs.
    pub fn finish_pipe_string(
        &self,
        corrupt_checksum: bool,
        corrupt_body_length: bool,
    ) -> String {
        let bytes = self.finish_soh_bytes(corrupt_checksum, corrupt_body_length);
        bytes
            .into_iter()
            .map(|b| if b == SOH { '|' } else { b as char })
            .collect()
    }
}

#[inline(always)]
fn push_u32_ascii(buf: &mut Vec<u8>, mut n: u32) {
    if n == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 10];
    let mut i = 10;
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

#[inline(always)]
fn push_u64_ascii(buf: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = 20;
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

/// Outcome of extracting a frame from a streaming TCP buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefragmentedFrame {
    /// A complete raw frame extracted from the wire (may be valid or garbled).
    RawFrame(Vec<u8>),
}

/// Streaming TCP frame accumulator that handles half-frame segmentation and Nagle coalescing.
/// Extracts individual FIX messages bounded by `8=FIX.` and trailer `\x0110=XYZ\x01`.
#[derive(Debug, Default)]
pub struct FixTcpDefragmenter {
    buf: Vec<u8>,
}

impl FixTcpDefragmenter {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    /// Feed newly received TCP bytes and drain all complete FIX wire frames.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();

        loop {
            if self.buf.len() < 18 {
                break;
            }
            let delim = if self.buf.contains(&SOH) { SOH } else { b'|' };
            // Locate trailer `<delim>10=XYZ<delim>`
            let mut found_end: Option<usize> = None;
            let mut i = 0usize;
            while i + 8 <= self.buf.len() {
                if self.buf[i] == delim
                    && &self.buf[i + 1..i + 4] == b"10="
                    && self.buf[i + 7] == delim
                {
                    found_end = Some(i + 8);
                    break;
                }
                i += 1;
            }

            if let Some(end_idx) = found_end {
                let frame = self.buf[..end_idx].to_vec();
                self.buf.drain(..end_idx);
                frames.push(frame);
            } else {
                break;
            }
        }

        frames
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }
}
