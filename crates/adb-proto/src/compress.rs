//! Pure-Rust streaming & one-shot compression codecs for ADB Sync v2 (`zstd`, `lz4`, `brotli`).
//!
//! Zero C/FFI dependencies: powered by `mzstd`, `lz4_flex`, and `brotli`.
//! Provides true O(1)-RAM chunk-streaming codecs (`SyncStreamEncoder`, `SyncStreamDecoder`)
//! with decompression-bomb protection, XXH32 LZ4 integrity checks, and strict EOF verification.

use std::io::{self, Write};

use crate::sync::SyncFlags;

/// Default maximum decompressed buffer size (64 MiB) for one-shot decompression helpers
/// to defend against zip/zstd/lz4/brotli decompression bombs.
pub const DEFAULT_MAX_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;

const STREAM_SCRATCH_SIZE: usize = 64 * 1024;
const VALID_SYNC_FLAG_MASK: u32 =
    SyncFlags::BROTLI | SyncFlags::LZ4 | SyncFlags::ZSTD | SyncFlags::DRY_RUN;
const COMPRESSION_FLAG_MASK: u32 = SyncFlags::BROTLI | SyncFlags::LZ4 | SyncFlags::ZSTD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncCompression {
    #[default]
    None,
    Zstd,
    Lz4,
    Brotli,
}

impl SyncCompression {
    pub fn from_flags(flags: SyncFlags) -> Self {
        if flags.is_zstd() {
            Self::Zstd
        } else if flags.is_lz4() {
            Self::Lz4
        } else if flags.is_brotli() {
            Self::Brotli
        } else {
            Self::None
        }
    }

    /// Strict AOSP flag validation: rejects unknown flag bits and multiple simultaneous codecs.
    pub fn try_from_flags(flags: SyncFlags) -> io::Result<Self> {
        if (flags.0 & !VALID_SYNC_FLAG_MASK) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported sync v2 flags: 0x{:08x}", flags.0),
            ));
        }
        let codec_bits = flags.0 & COMPRESSION_FLAG_MASK;
        if codec_bits.count_ones() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("multiple sync v2 compression flags set: 0x{:08x}", flags.0),
            ));
        }
        Ok(Self::from_flags(flags))
    }

    pub fn to_flag(&self) -> u32 {
        match self {
            Self::None => SyncFlags::NONE,
            Self::Zstd => SyncFlags::ZSTD,
            Self::Lz4 => SyncFlags::LZ4,
            Self::Brotli => SyncFlags::BROTLI,
        }
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "zstd" => Some(Self::Zstd),
            "lz4" => Some(Self::Lz4),
            "brotli" => Some(Self::Brotli),
            _ => None,
        }
    }

    /// AOSP `parse_compression_type`: `Some(None)` = `any` (negotiate the best codec both sides
    /// support), `Some(Some(c))` = a specific codec, `None` = invalid. `allow_numbers` (used for
    /// `$ADB_COMPRESSION`) additionally accepts `0` (= none) and `1` (= any). Names are matched
    /// case-sensitively like upstream.
    pub fn parse_request(s: &str, allow_numbers: bool) -> Option<Option<Self>> {
        match s {
            "0" if allow_numbers => Some(Some(Self::None)),
            "1" if allow_numbers => Some(None),
            "any" => Some(None),
            "none" => Some(Some(Self::None)),
            "brotli" => Some(Some(Self::Brotli)),
            "lz4" => Some(Some(Self::Lz4)),
            "zstd" => Some(Some(Self::Zstd)),
            _ => None,
        }
    }
}

/// True O(1)-RAM chunk-streaming encoder for ADB Sync v2 (`zstd`, `lz4`, `brotli`, `none`).
pub enum SyncStreamEncoder {
    None,
    Zstd(Box<mzstd::EncoderSessionOwned>),
    Lz4(Box<lz4_flex::frame::FrameEncoder<Vec<u8>>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
}

impl SyncStreamEncoder {
    pub fn new(compression: SyncCompression) -> io::Result<Self> {
        match compression {
            SyncCompression::None => Ok(Self::None),
            SyncCompression::Zstd => {
                let comp = mzstd::Compressor::new(mzstd::EncoderConfig::default())
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let session = comp.into_session(mzstd::StreamConfig::default());
                Ok(Self::Zstd(Box::new(session)))
            }
            SyncCompression::Lz4 => Ok(Self::Lz4(Box::new(lz4_flex::frame::FrameEncoder::new(
                Vec::with_capacity(STREAM_SCRATCH_SIZE),
            )))),
            SyncCompression::Brotli => Ok(Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::with_capacity(STREAM_SCRATCH_SIZE),
                4096,
                4,
                22,
            )))),
        }
    }

    /// Compress an uncompressed input chunk and append any ready compressed bytes into `out`.
    pub fn push_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if input.is_empty() {
            return Ok(());
        }
        match self {
            Self::None => {
                out.extend_from_slice(input);
                Ok(())
            }
            Self::Zstd(session) => {
                let mut rem = input;
                let mut scratch = [0u8; STREAM_SCRATCH_SIZE];
                while !rem.is_empty() {
                    let progress = session
                        .process(rem, &mut scratch, mzstd::Operation::Continue)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if progress.produced > 0 {
                        out.extend_from_slice(&scratch[..progress.produced]);
                    }
                    rem = &rem[progress.consumed..];
                    if progress.consumed == 0 && progress.produced == 0 {
                        return Err(io::Error::other(
                            "zstd encoder stalled with unconsumed input",
                        ));
                    }
                }
                Ok(())
            }
            Self::Lz4(enc) => {
                enc.write_all(input)?;
                let buf = enc.get_mut();
                if !buf.is_empty() {
                    out.extend_from_slice(buf);
                    buf.clear();
                }
                Ok(())
            }
            Self::Brotli(enc) => {
                enc.write_all(input)?;
                let buf = enc.get_mut();
                if !buf.is_empty() {
                    out.extend_from_slice(buf);
                    buf.clear();
                }
                Ok(())
            }
        }
    }

    /// Finalize the compressed frame and append all remaining trailer bytes into `out`.
    pub fn finish(self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Zstd(mut session) => {
                let mut scratch = [0u8; STREAM_SCRATCH_SIZE];
                loop {
                    let progress = session
                        .finish(&mut scratch)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if progress.produced > 0 {
                        out.extend_from_slice(&scratch[..progress.produced]);
                    }
                    if progress.status == mzstd::EncoderStatus::Finished {
                        break;
                    }
                }
                Ok(())
            }
            Self::Lz4(enc) => {
                let buf = enc
                    .finish()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if !buf.is_empty() {
                    out.extend_from_slice(&buf);
                }
                Ok(())
            }
            Self::Brotli(mut enc) => {
                enc.flush()?;
                let buf = enc.into_inner();
                if !buf.is_empty() {
                    out.extend_from_slice(&buf);
                }
                Ok(())
            }
        }
    }
}

/// Pure-Rust streaming XXH32 hasher (RFC / LZ4 Frame spec v1.6.1, seed = 0).
#[derive(Clone)]
struct Xxh32Hasher {
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    mem: [u8; 16],
    mem_len: usize,
}

impl Xxh32Hasher {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    fn new(seed: u32) -> Self {
        Self {
            total_len: 0,
            v1: seed.wrapping_add(Self::P1).wrapping_add(Self::P2),
            v2: seed.wrapping_add(Self::P2),
            v3: seed,
            v4: seed.wrapping_sub(Self::P1),
            mem: [0u8; 16],
            mem_len: 0,
        }
    }

    #[inline]
    fn round(acc: u32, input: u32) -> u32 {
        acc.wrapping_add(input.wrapping_mul(Self::P2))
            .rotate_left(13)
            .wrapping_mul(Self::P1)
    }

    #[inline]
    fn consume_stripe(&mut self, stripe: &[u8]) {
        self.v1 = Self::round(self.v1, u32::from_le_bytes(stripe[0..4].try_into().unwrap()));
        self.v2 = Self::round(self.v2, u32::from_le_bytes(stripe[4..8].try_into().unwrap()));
        self.v3 = Self::round(self.v3, u32::from_le_bytes(stripe[8..12].try_into().unwrap()));
        self.v4 = Self::round(
            self.v4,
            u32::from_le_bytes(stripe[12..16].try_into().unwrap()),
        );
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.mem_len + data.len() < 16 {
            self.mem[self.mem_len..self.mem_len + data.len()].copy_from_slice(data);
            self.mem_len += data.len();
            return;
        }
        if self.mem_len > 0 {
            let fill = 16 - self.mem_len;
            self.mem[self.mem_len..16].copy_from_slice(&data[..fill]);
            let stripe = self.mem;
            self.consume_stripe(&stripe);
            data = &data[fill..];
            self.mem_len = 0;
        }
        while data.len() >= 16 {
            self.consume_stripe(&data[..16]);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.mem[..data.len()].copy_from_slice(data);
            self.mem_len = data.len();
        }
    }

    fn finish(&self) -> u32 {
        let mut h = if self.total_len >= 16 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            self.v3.wrapping_add(Self::P5)
        };
        h = h.wrapping_add(self.total_len as u32);

        let mut i = 0;
        while i + 4 <= self.mem_len {
            let lane = u32::from_le_bytes(self.mem[i..i + 4].try_into().unwrap());
            h = h
                .wrapping_add(lane.wrapping_mul(Self::P3))
                .rotate_left(17)
                .wrapping_mul(Self::P4);
            i += 4;
        }
        while i < self.mem_len {
            h = h
                .wrapping_add((self.mem[i] as u32).wrapping_mul(Self::P5))
                .rotate_left(11)
                .wrapping_mul(Self::P1);
            i += 1;
        }
        h ^= h >> 15;
        h = h.wrapping_mul(Self::P2);
        h ^= h >> 13;
        h = h.wrapping_mul(Self::P3);
        h ^= h >> 16;
        h
    }

    fn oneshot(data: &[u8]) -> u32 {
        let mut h = Self::new(0);
        h.update(data);
        h.finish()
    }
}

/// Incremental O(1)-RAM LZ4 Frame (spec v1.6.1) stream decoder backed by `lz4_flex::block`.
///
/// Validates XXH32 header, block, and content checksums, reserved FLG/BD bits, Content Size,
/// and rejects dictionary-dependent frames and zero-length non-EndMark blocks. Uses a read
/// cursor over `buf` to eliminate O(N²) `Vec::drain` shifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lz4State {
    ReadMagic,
    ReadFrameDesc,
    SkipFrame(usize),
    ReadBlockSize,
    ReadBlockData { compressed: bool, size: usize },
    ReadContentChecksum,
}

struct Lz4FrameStreamDecoder {
    state: Lz4State,
    buf: Vec<u8>,
    pos: usize,
    block_independent: bool,
    has_block_checksum: bool,
    has_content_checksum: bool,
    expected_content_size: Option<u64>,
    frame_decoded_bytes: u64,
    skippable_bytes: u64,
    content_hasher: Xxh32Hasher,
    max_block_size: usize,
    dict: Vec<u8>,
    scratch: Vec<u8>,
    frames_decoded: u64,
}

impl Lz4FrameStreamDecoder {
    const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;
    const LZ4_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
    const LZ4_SKIPPABLE_MAGIC: u32 = 0x184D_2A50;
    const MAX_DICT_SIZE: usize = 64 * 1024;
    const MAX_SKIPPABLE_BYTES: u64 = 1024 * 1024;

    fn new() -> Self {
        Self {
            state: Lz4State::ReadMagic,
            buf: Vec::with_capacity(STREAM_SCRATCH_SIZE),
            pos: 0,
            block_independent: true,
            has_block_checksum: false,
            has_content_checksum: false,
            expected_content_size: None,
            frame_decoded_bytes: 0,
            skippable_bytes: 0,
            content_hasher: Xxh32Hasher::new(0),
            max_block_size: 64 * 1024,
            dict: Vec::new(),
            scratch: Vec::new(),
            frames_decoded: 0,
        }
    }

    #[inline]
    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 64 * 1024 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn push(
        &mut self,
        input: &[u8],
        total_out: &mut u64,
        max_total_bytes: Option<u64>,
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.extend_from_slice(input);
        loop {
            match self.state {
                Lz4State::ReadMagic => {
                    if self.avail().len() < 4 {
                        break;
                    }
                    let magic = u32::from_le_bytes(self.avail()[0..4].try_into().unwrap());
                    if magic == Self::LZ4_FRAME_MAGIC {
                        self.consume(4);
                        self.state = Lz4State::ReadFrameDesc;
                    } else if (magic & Self::LZ4_SKIPPABLE_MASK) == Self::LZ4_SKIPPABLE_MAGIC {
                        if self.avail().len() < 8 {
                            break;
                        }
                        let skip_len =
                            u32::from_le_bytes(self.avail()[4..8].try_into().unwrap()) as usize;
                        self.skippable_bytes =
                            self.skippable_bytes.saturating_add(skip_len as u64);
                        if self.skippable_bytes > Self::MAX_SKIPPABLE_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "LZ4 skippable frame bytes {} exceed limit {}",
                                    self.skippable_bytes,
                                    Self::MAX_SKIPPABLE_BYTES
                                ),
                            ));
                        }
                        self.consume(8);
                        self.state = Lz4State::SkipFrame(skip_len);
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid LZ4 frame magic: 0x{magic:08x}"),
                        ));
                    }
                }
                Lz4State::SkipFrame(rem) => {
                    let take = rem.min(self.avail().len());
                    self.consume(take);
                    if take < rem {
                        self.state = Lz4State::SkipFrame(rem - take);
                        break;
                    }
                    self.state = Lz4State::ReadMagic;
                }
                Lz4State::ReadFrameDesc => {
                    if self.avail().len() < 2 {
                        break;
                    }
                    let flg = self.avail()[0];
                    let bd = self.avail()[1];
                    if (flg >> 6) != 0b01 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported LZ4 frame version in FLG=0x{flg:02x}"),
                        ));
                    }
                    // Spec v1.6.1: FLG bit 1 and BD bits 0..3, 7 are reserved and MUST be 0.
                    if (flg & 0x02) != 0 || (bd & 0x8F) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("non-zero reserved bits in LZ4 header: FLG=0x{flg:02x} BD=0x{bd:02x}"),
                        ));
                    }
                    let has_content_size = (flg & 0x08) != 0;
                    let has_dict_id = (flg & 0x01) != 0;
                    if has_dict_id {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "LZ4 external dictionary frames (DictID) are unsupported",
                        ));
                    }
                    let desc_len = 2 + if has_content_size { 8 } else { 0 } + 1;
                    if self.avail().len() < desc_len {
                        break;
                    }
                    // Verify 1-byte XXH32 Header Checksum: `(XXH32(desc[..desc_len-1], 0) >> 8) & 0xFF`.
                    let hc_expected =
                        ((Xxh32Hasher::oneshot(&self.avail()[..desc_len - 1]) >> 8) & 0xFF) as u8;
                    let hc_actual = self.avail()[desc_len - 1];
                    if hc_actual != hc_expected {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "LZ4 header checksum mismatch: expected 0x{hc_expected:02x}, got 0x{hc_actual:02x}"
                            ),
                        ));
                    }
                    self.expected_content_size = if has_content_size {
                        let csz = u64::from_le_bytes(self.avail()[2..10].try_into().unwrap());
                        if let Some(limit) = max_total_bytes
                            && total_out.saturating_add(csz) > limit
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("LZ4 frame content size {csz} exceeds safety limit {limit}"),
                            ));
                        }
                        Some(csz)
                    } else {
                        None
                    };
                    self.block_independent = (flg & 0x20) != 0;
                    self.has_block_checksum = (flg & 0x10) != 0;
                    self.has_content_checksum = (flg & 0x04) != 0;
                    self.max_block_size = match (bd >> 4) & 0x07 {
                        4 => 64 * 1024,
                        5 => 256 * 1024,
                        6 => 1024 * 1024,
                        7 => 4 * 1024 * 1024,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid LZ4 max block size id: {other}"),
                            ));
                        }
                    };
                    self.dict.clear();
                    self.frame_decoded_bytes = 0;
                    self.content_hasher = Xxh32Hasher::new(0);
                    self.consume(desc_len);
                    self.state = Lz4State::ReadBlockSize;
                }
                Lz4State::ReadBlockSize => {
                    if self.avail().len() < 4 {
                        break;
                    }
                    let raw = u32::from_le_bytes(self.avail()[0..4].try_into().unwrap());
                    self.consume(4);
                    if raw == 0 {
                        if let Some(exp) = self.expected_content_size
                            && self.frame_decoded_bytes != exp
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "LZ4 content size mismatch: header declared {exp}, decoded {}",
                                    self.frame_decoded_bytes
                                ),
                            ));
                        }
                        if self.has_content_checksum {
                            self.state = Lz4State::ReadContentChecksum;
                        } else {
                            self.frames_decoded += 1;
                            self.state = Lz4State::ReadMagic;
                        }
                    } else {
                        let uncompressed = (raw & 0x8000_0000) != 0;
                        let size = (raw & 0x7FFF_FFFF) as usize;
                        if size == 0 || size > self.max_block_size {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid LZ4 block size {size} (max {})",
                                    self.max_block_size
                                ),
                            ));
                        }
                        if uncompressed {
                            if let Some(limit) = max_total_bytes
                                && total_out.saturating_add(size as u64) > limit
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "uncompressed LZ4 block ({size} B) exceeds safety limit {limit}"
                                    ),
                                ));
                            }
                            if let Some(exp) = self.expected_content_size
                                && self.frame_decoded_bytes.saturating_add(size as u64) > exp
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "uncompressed LZ4 block ({size} B) exceeds declared content size {exp}"
                                    ),
                                ));
                            }
                        }
                        self.state = Lz4State::ReadBlockData {
                            compressed: !uncompressed,
                            size,
                        };
                    }
                }
                Lz4State::ReadBlockData { compressed, size } => {
                    let needed = size + if self.has_block_checksum { 4 } else { 0 };
                    if self.avail().len() < needed {
                        break;
                    }
                    if self.has_block_checksum {
                        let expected_csum =
                            u32::from_le_bytes(self.avail()[size..size + 4].try_into().unwrap());
                        let actual_csum = Xxh32Hasher::oneshot(&self.avail()[..size]);
                        if actual_csum != expected_csum {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "LZ4 block checksum mismatch",
                            ));
                        }
                    }

                    if compressed {
                        // Compute cap strictly in u64 to prevent 32-bit `as usize` truncation
                        // (e.g. `0x1_0000_0001u64 as usize == 1` on armv7/i686) and enforce both
                        // `max_total_bytes` and declared `expected_content_size` immediately.
                        let mut cap_u64 = self.max_block_size as u64;
                        if let Some(limit) = max_total_bytes {
                            cap_u64 = cap_u64.min(limit.saturating_sub(*total_out).saturating_add(1));
                        }
                        if let Some(exp) = self.expected_content_size {
                            cap_u64 = cap_u64.min(
                                exp.saturating_sub(self.frame_decoded_bytes).saturating_add(1),
                            );
                        }
                        let scratch_cap = (cap_u64 as usize).max(1);
                        if self.scratch.len() < scratch_cap {
                            self.scratch.resize(scratch_cap, 0);
                        }
                        let dec_len = lz4_flex::block::decompress_into_with_dict(
                            &self.buf[self.pos..self.pos + size],
                            &mut self.scratch[..scratch_cap],
                            &self.dict,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                        self.consume(needed);

                        self.frame_decoded_bytes =
                            self.frame_decoded_bytes.saturating_add(dec_len as u64);
                        if let Some(exp) = self.expected_content_size
                            && self.frame_decoded_bytes > exp
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "LZ4 decoded bytes ({}) exceed declared content size {exp}",
                                    self.frame_decoded_bytes
                                ),
                            ));
                        }
                        if self.has_content_checksum {
                            self.content_hasher.update(&self.scratch[..dec_len]);
                        }
                        for sub in self.scratch[..dec_len].chunks(STREAM_SCRATCH_SIZE) {
                            SyncStreamDecoder::check_and_emit(
                                total_out,
                                max_total_bytes,
                                sub,
                                emit,
                            )?;
                        }
                        if !self.block_independent {
                            update_lz4_dict(&mut self.dict, &self.scratch[..dec_len]);
                        }
                    } else {
                        let start = self.pos;
                        let end = self.pos + size;
                        self.frame_decoded_bytes =
                            self.frame_decoded_bytes.saturating_add(size as u64);
                        if self.has_content_checksum {
                            self.content_hasher.update(&self.buf[start..end]);
                        }
                        for sub in self.buf[start..end].chunks(STREAM_SCRATCH_SIZE) {
                            SyncStreamDecoder::check_and_emit(
                                total_out,
                                max_total_bytes,
                                sub,
                                emit,
                            )?;
                        }
                        if !self.block_independent {
                            update_lz4_dict(&mut self.dict, &self.buf[start..end]);
                        }
                        self.consume(needed);
                    }
                    self.state = Lz4State::ReadBlockSize;
                }
                Lz4State::ReadContentChecksum => {
                    if self.avail().len() < 4 {
                        break;
                    }
                    let expected = u32::from_le_bytes(self.avail()[0..4].try_into().unwrap());
                    let actual = self.content_hasher.finish();
                    self.consume(4);
                    if actual != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "LZ4 content checksum mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
                            ),
                        ));
                    }
                    self.frames_decoded += 1;
                    self.state = Lz4State::ReadMagic;
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        if self.state != Lz4State::ReadMagic
            || !self.avail().is_empty()
            || self.frames_decoded == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated LZ4 frame stream",
            ));
        }
        Ok(())
    }
}

fn update_lz4_dict(dict: &mut Vec<u8>, decoded: &[u8]) {
    if decoded.len() >= Lz4FrameStreamDecoder::MAX_DICT_SIZE {
        dict.clear();
        dict.extend_from_slice(&decoded[decoded.len() - Lz4FrameStreamDecoder::MAX_DICT_SIZE..]);
    } else {
        dict.extend_from_slice(decoded);
        if dict.len() > Lz4FrameStreamDecoder::MAX_DICT_SIZE {
            let drop_len = dict.len() - Lz4FrameStreamDecoder::MAX_DICT_SIZE;
            dict.drain(..drop_len);
        }
    }
}

/// True O(1)-RAM Brotli incremental stream decoder backed directly by `brotli::BrotliDecompressStream`.
///
/// Emits at most 64 KiB per `NeedsMoreOutput` step (even when `max_total_bytes == None`),
/// eliminating single-chunk RAM bombs, and requires `BrotliResult::ResultSuccess` on `finish()`.
struct BrotliStreamDecoder {
    state: brotli::BrotliState<
        brotli::HeapAlloc<u8>,
        brotli::HeapAlloc<u32>,
        brotli::HeapAlloc<brotli::HuffmanCode>,
    >,
    finished: bool,
    total_written: usize,
    scratch: Vec<u8>,
}

impl BrotliStreamDecoder {
    fn new() -> Self {
        Self {
            state: brotli::BrotliState::new(
                brotli::HeapAlloc::<u8>::new(0),
                brotli::HeapAlloc::<u32>::new(0),
                brotli::HeapAlloc::<brotli::HuffmanCode>::new(brotli::HuffmanCode::default()),
            ),
            finished: false,
            total_written: 0,
            scratch: vec![0u8; STREAM_SCRATCH_SIZE],
        }
    }

    fn push(
        &mut self,
        input: &[u8],
        total_out: &mut u64,
        max_total_bytes: Option<u64>,
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut available_in = input.len();
        let mut input_offset = 0usize;
        loop {
            let mut available_out = self.scratch.len();
            let mut output_offset = 0usize;
            let res = brotli::BrotliDecompressStream(
                &mut available_in,
                &mut input_offset,
                input,
                &mut available_out,
                &mut output_offset,
                &mut self.scratch,
                &mut self.total_written,
                &mut self.state,
            );
            if output_offset > 0 {
                SyncStreamDecoder::check_and_emit(
                    total_out,
                    max_total_bytes,
                    &self.scratch[..output_offset],
                    emit,
                )?;
            }
            match res {
                brotli::BrotliResult::ResultSuccess => {
                    self.finished = true;
                    if available_in > 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trailing garbage after Brotli stream end",
                        ));
                    }
                    break;
                }
                brotli::BrotliResult::NeedsMoreOutput => {
                    continue;
                }
                brotli::BrotliResult::NeedsMoreInput => {
                    break;
                }
                brotli::BrotliResult::ResultFailure => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupted Brotli compressed stream",
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(
        mut self,
        total_out: &mut u64,
        max_total_bytes: Option<u64>,
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.finished {
            // Drive one final zero-input pass in case buffered output remains.
            self.push(&[], total_out, max_total_bytes, emit)?;
        }
        if !self.finished {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Brotli compressed stream",
            ));
        }
        Ok(())
    }
}

enum DecoderInner {
    None,
    Zstd(Box<mzstd::DecoderSessionOwned>),
    Lz4(Box<Lz4FrameStreamDecoder>),
    Brotli(Box<BrotliStreamDecoder>),
}

/// True O(1)-RAM chunk-streaming decoder for ADB Sync v2 (`zstd`, `lz4`, `brotli`, `none`)
/// with optional cumulative byte limit (decompression bomb defense).
pub struct SyncStreamDecoder {
    inner: DecoderInner,
    total_out: u64,
    max_total_bytes: Option<u64>,
    zero_output_input_bytes: u64,
}

/// Cap consecutive compressed input bytes producing zero decoded output (defeats unlimited
/// Zstd/Brotli skippable-frame or empty-block streams bypassing `max_total_bytes`).
const MAX_ZERO_OUTPUT_INPUT_BYTES: u64 = 1024 * 1024;

impl SyncStreamDecoder {
    pub fn new(compression: SyncCompression, max_total_bytes: Option<u64>) -> io::Result<Self> {
        let inner = match compression {
            SyncCompression::None => DecoderInner::None,
            SyncCompression::Zstd => {
                // Cap Zstd window log to 23 (8 MiB, matching standard AOSP/zstd streaming limits)
                // and pass `max_total_bytes` into `mzstd` limits to prevent 128 MiB header amplification.
                let mut limits = mzstd::DecodeLimits::default()
                    .with_max_window_log(23)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if let Some(max_b) = max_total_bytes {
                    limits = limits.with_max_output_bytes(Some(max_b));
                }
                let cfg = mzstd::DecoderConfig::default().with_limits(limits);
                let dec = mzstd::Decompressor::new(cfg);
                DecoderInner::Zstd(Box::new(dec.into_session()))
            }
            SyncCompression::Lz4 => DecoderInner::Lz4(Box::new(Lz4FrameStreamDecoder::new())),
            SyncCompression::Brotli => DecoderInner::Brotli(Box::new(BrotliStreamDecoder::new())),
        };
        Ok(Self {
            inner,
            total_out: 0,
            max_total_bytes,
            zero_output_input_bytes: 0,
        })
    }

    pub fn total_decompressed(&self) -> u64 {
        self.total_out
    }

    fn check_and_emit(
        total_out: &mut u64,
        max_total_bytes: Option<u64>,
        slice: &[u8],
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if slice.is_empty() {
            return Ok(());
        }
        let next = total_out.saturating_add(slice.len() as u64);
        if let Some(limit) = max_total_bytes
            && next > limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("decompressed stream exceeds safety limit of {limit} bytes"),
            ));
        }
        *total_out = next;
        emit(slice)
    }

    /// Feed a compressed chunk and invoke `emit` with decoded plaintext slices (each <= 64 KiB).
    pub fn push_chunk(
        &mut self,
        input: &[u8],
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if input.is_empty() {
            return Ok(());
        }
        match &mut self.inner {
            DecoderInner::None => {
                Self::check_and_emit(&mut self.total_out, self.max_total_bytes, input, emit)
            }
            DecoderInner::Zstd(session) => {
                let mut rem = input;
                let mut scratch = [0u8; STREAM_SCRATCH_SIZE];
                while !rem.is_empty() {
                    let progress = session
                        .process(rem, &mut scratch, mzstd::DecodeOperation::Process)
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.into_error().to_string())
                        })?;
                    if progress.produced > 0 {
                        self.zero_output_input_bytes = 0;
                        Self::check_and_emit(
                            &mut self.total_out,
                            self.max_total_bytes,
                            &scratch[..progress.produced],
                            emit,
                        )?;
                    } else {
                        self.zero_output_input_bytes = self
                            .zero_output_input_bytes
                            .saturating_add(progress.consumed as u64);
                        if self.zero_output_input_bytes > MAX_ZERO_OUTPUT_INPUT_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "zstd stream exceeded zero-output input limit (skippable frame flood)",
                            ));
                        }
                    }
                    rem = &rem[progress.consumed..];
                    if progress.consumed == 0 && progress.produced == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zstd decoder stalled with unconsumed input",
                        ));
                    }
                }
                Ok(())
            }
            DecoderInner::Lz4(dec) => {
                dec.push(input, &mut self.total_out, self.max_total_bytes, emit)
            }
            DecoderInner::Brotli(dec) => {
                dec.push(input, &mut self.total_out, self.max_total_bytes, emit)
            }
        }
    }

    /// Signal end-of-stream and flush any remaining decoded bytes into `emit`.
    pub fn finish(
        mut self,
        emit: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        match self.inner {
            DecoderInner::None => Ok(()),
            DecoderInner::Zstd(mut session) => {
                let mut scratch = [0u8; STREAM_SCRATCH_SIZE];
                loop {
                    let progress = session.finish(&mut scratch).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, e.into_error().to_string())
                    })?;
                    if progress.produced > 0 {
                        Self::check_and_emit(
                            &mut self.total_out,
                            self.max_total_bytes,
                            &scratch[..progress.produced],
                            emit,
                        )?;
                    }
                    if progress.status == mzstd::DecoderStatus::Finished {
                        break;
                    }
                }
                if session.frames_decoded() == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "zstd stream contained no data frames",
                    ));
                }
                Ok(())
            }
            DecoderInner::Lz4(dec) => dec.finish(),
            DecoderInner::Brotli(dec) => {
                dec.finish(&mut self.total_out, self.max_total_bytes, emit)
            }
        }
    }
}

/// Compress an uncompressed data slice into a compressed buffer (100% pure Rust).
pub fn compress_buffer(data: &[u8], compression: SyncCompression) -> io::Result<Vec<u8>> {
    let mut enc = SyncStreamEncoder::new(compression)?;
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    enc.push_chunk(data, &mut out)?;
    enc.finish(&mut out)?;
    Ok(out)
}

/// Decompress a compressed buffer into raw uncompressed bytes with a strict upper bound
/// to prevent decompression bomb OOM attacks (100% pure Rust).
pub fn decompress_buffer_with_limit(
    data: &[u8],
    compression: SyncCompression,
    max_output_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut dec = SyncStreamDecoder::new(compression, Some(max_output_bytes as u64))?;
    let mut out = Vec::new();
    dec.push_chunk(data, &mut |slice| {
        out.extend_from_slice(slice);
        Ok(())
    })?;
    dec.finish(&mut |slice| {
        out.extend_from_slice(slice);
        Ok(())
    })?;
    Ok(out)
}

/// Decompress a raw LZ4 block (used by Incremental Install v4 `incfs` 4 KiB blocks).
pub fn decompress_lz4_raw_block(input: &[u8], max_output_size: usize) -> io::Result<Vec<u8>> {
    lz4_flex::block::decompress(input, max_output_size)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Decompress a compressed buffer using `DEFAULT_MAX_DECOMPRESS_BYTES` cap.
pub fn decompress_buffer(data: &[u8], compression: SyncCompression) -> io::Result<Vec<u8>> {
    decompress_buffer_with_limit(data, compression, DEFAULT_MAX_DECOMPRESS_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_matches_aosp_parse_compression_type() {
        assert_eq!(SyncCompression::parse_request("any", false), Some(None));
        assert_eq!(SyncCompression::parse_request("none", false), Some(Some(SyncCompression::None)));
        assert_eq!(SyncCompression::parse_request("zstd", false), Some(Some(SyncCompression::Zstd)));
        assert_eq!(SyncCompression::parse_request("lz4", false), Some(Some(SyncCompression::Lz4)));
        assert_eq!(SyncCompression::parse_request("brotli", false), Some(Some(SyncCompression::Brotli)));
        // Numbers only for $ADB_COMPRESSION.
        assert_eq!(SyncCompression::parse_request("0", false), None);
        assert_eq!(SyncCompression::parse_request("1", false), None);
        assert_eq!(SyncCompression::parse_request("0", true), Some(Some(SyncCompression::None)));
        assert_eq!(SyncCompression::parse_request("1", true), Some(None));
        assert_eq!(SyncCompression::parse_request("ZSTD", true), None);
        assert_eq!(SyncCompression::parse_request("2", true), None);
    }

    #[test]
    fn test_zstd_compression_roundtrip() {
        let original = b"Hello, ADB Sync v2 with high performance Zstd compression! ".repeat(100);
        let compressed = compress_buffer(&original, SyncCompression::Zstd).unwrap();
        assert!(compressed.len() < original.len());
        let decompressed = decompress_buffer(&compressed, SyncCompression::Zstd).unwrap();
        assert_eq!(original, decompressed.as_slice());
    }

    #[test]
    fn test_lz4_compression_roundtrip() {
        let original = b"Hello, ADB Sync v2 with high performance LZ4 compression! ".repeat(100);
        let compressed = compress_buffer(&original, SyncCompression::Lz4).unwrap();
        assert!(compressed.len() < original.len());
        let decompressed = decompress_buffer(&compressed, SyncCompression::Lz4).unwrap();
        assert_eq!(original, decompressed.as_slice());
    }

    #[test]
    fn test_brotli_compression_roundtrip() {
        let original = b"Hello, ADB Sync v2 with pure-Rust Brotli compression! ".repeat(100);
        let compressed = compress_buffer(&original, SyncCompression::Brotli).unwrap();
        assert!(compressed.len() < original.len());
        let decompressed = decompress_buffer(&compressed, SyncCompression::Brotli).unwrap();
        assert_eq!(original, decompressed.as_slice());
    }

    #[test]
    fn test_streaming_tiny_chunk_roundtrip_all_codecs() {
        let mut original = Vec::with_capacity(300 * 1024);
        for i in 0u32..(75 * 1024) {
            original.extend_from_slice(&i.wrapping_mul(2654435761).to_le_bytes());
        }

        for algo in [
            SyncCompression::None,
            SyncCompression::Zstd,
            SyncCompression::Lz4,
            SyncCompression::Brotli,
        ] {
            let mut enc = SyncStreamEncoder::new(algo).unwrap();
            let mut compressed = Vec::new();
            for chunk in original.chunks(13_337) {
                enc.push_chunk(chunk, &mut compressed).unwrap();
            }
            enc.finish(&mut compressed).unwrap();

            let mut dec = SyncStreamDecoder::new(algo, None).unwrap();
            let mut recovered = Vec::new();
            let mut max_slice = 0usize;
            for chunk in compressed.chunks(997) {
                dec.push_chunk(chunk, &mut |slice| {
                    max_slice = max_slice.max(slice.len());
                    recovered.extend_from_slice(slice);
                    Ok(())
                })
                .unwrap();
            }
            dec.finish(&mut |slice| {
                max_slice = max_slice.max(slice.len());
                recovered.extend_from_slice(slice);
                Ok(())
            })
            .unwrap();
            assert_eq!(recovered, original, "streaming mismatch for {algo:?}");
            assert!(
                max_slice <= STREAM_SCRATCH_SIZE,
                "codec {algo:?} emitted >64 KiB slice ({max_slice})"
            );
        }
    }

    #[test]
    fn test_decompression_bomb_and_truncation_rejected() {
        let bomb_src = vec![0u8; 2 * 1024 * 1024];
        for algo in [
            SyncCompression::Zstd,
            SyncCompression::Lz4,
            SyncCompression::Brotli,
        ] {
            let compressed = compress_buffer(&bomb_src, algo).unwrap();
            assert!(compressed.len() < 16 * 1024);
            let err = decompress_buffer_with_limit(&compressed, algo, 64 * 1024).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            // Truncated stream MUST fail in `finish()` (especially Brotli!)
            let truncated = &compressed[..compressed.len() / 2];
            assert!(
                decompress_buffer_with_limit(truncated, algo, 4 * 1024 * 1024).is_err(),
                "truncated {algo:?} stream was falsely accepted!"
            );
        }
    }

    #[test]
    fn test_lz4_corrupted_header_checksum_rejected() {
        let mut frame = compress_buffer(b"hello lz4 checksum test!", SyncCompression::Lz4).unwrap();
        // Flip header checksum byte (byte 6 of minimal 7-byte header)
        frame[6] ^= 0xFF;
        assert!(decompress_buffer(&frame, SyncCompression::Lz4).is_err());
    }
}
