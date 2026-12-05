//! Port of AOSP `PriorityBlocksForFile` (`client/incremental_utils.cpp`): the data blocks of an
//! APK the device needs first during Incremental Install, which the block server sends ahead
//! of the rest of the file while prefetching (`IncrementalServer::RunPrefetching`).
//!
//! For a `*.apk` (case-insensitive) with an APK Signing Block the list is, de-duplicated with
//! the first occurrence kept (`unduplicate`):
//! 1. `ZipPriorityBlocks`: the blocks from the signing block to the end of the file (central
//!    directory + EOCD), with the last 17 blocks (the EOCD search window of zip readers: 64 KiB
//!    of comment + 1 block) first when the range is longer than that, then block 0.
//! 2. `InstallationPriorityBlocks`: for `AndroidManifest.xml`, `resources.arsc` and
//!    `lib/**.so` entries, every block covering the entry's data (plus its 16-byte data
//!    descriptor, if any); for `classes.dex` only its first two blocks.
//!
//! Anything else (other file names, no signing block) has no priority blocks.

use std::os::unix::fs::FileExt;

use crate::incremental::INCFS_BLOCK_SIZE;

/// AOSP `offsetToBlockIndex`.
fn offset_to_block_index(offset: i64) -> i64 {
    (offset & !(INCFS_BLOCK_SIZE as i64 - 1)) >> 12
}

/// AOSP `valueAt<T>`: little-endian value at `offset`, all bits set when it cannot be read.
fn value_at<const N: usize>(f: &std::fs::File, offset: i64) -> [u8; N] {
    let mut b = [0u8; N];
    match u64::try_from(offset) {
        Ok(off) if f.read_exact_at(&mut b, off).is_ok() => b,
        _ => [0xff; N],
    }
}

fn i16_at(f: &std::fs::File, offset: i64) -> i16 {
    i16::from_le_bytes(value_at(f, offset))
}

fn i32_at(f: &std::fs::File, offset: i64) -> i32 {
    i32::from_le_bytes(value_at(f, offset))
}

fn i64_at(f: &std::fs::File, offset: i64) -> i64 {
    i64::from_le_bytes(value_at(f, offset))
}

/// AOSP `appendBlocks`.
fn append_blocks(start: i64, count: i64, blocks: &mut Vec<i64>) {
    blocks.extend(start..start + count.max(0));
}

/// AOSP `CentralDirOffset`: EOCD offset minus the central directory size, or -1.
fn central_dir_offset(f: &std::fs::File, file_size: i64) -> i64 {
    const ZIP_EOCD_REC_MIN_SIZE: i64 = 22;
    const ZIP_EOCD_REC_SIG: i32 = 0x0605_4b50;
    const ZIP_EOCD_CENTRAL_DIR_SIZE_FIELD_OFFSET: i64 = 12;
    const ZIP_EOCD_COMMENT_LENGTH_FIELD_OFFSET: i64 = 20;

    let max_eocd_offset = file_size - ZIP_EOCD_REC_MIN_SIZE;
    // Upstream counts with an `int16_t` (so at most 32767 comment bytes are searched; past that
    // it wraps around and never matches again); stop there instead of spinning.
    let mut eocd_offset = -1;
    for comment_len in 0..=i64::from(i16::MAX) {
        if comment_len >= file_size {
            break;
        }
        if i32_at(f, max_eocd_offset - comment_len) == ZIP_EOCD_REC_SIG
            && i64::from(i16_at(
                f,
                max_eocd_offset - comment_len + ZIP_EOCD_COMMENT_LENGTH_FIELD_OFFSET,
            )) == comment_len
        {
            eocd_offset = max_eocd_offset - comment_len;
            break;
        }
    }
    if eocd_offset < 0 {
        return -1;
    }
    let cd_len = i64::from(i32_at(f, eocd_offset + ZIP_EOCD_CENTRAL_DIR_SIZE_FIELD_OFFSET));
    eocd_offset - cd_len
}

/// AOSP `SignerBlockOffset`: start of the APK Signing Block, or -1 (APKs up to 4 GiB only).
fn signer_block_offset(f: &std::fs::File, file_size: i64) -> i64 {
    const APK_SIG_BLOCK_MIN_SIZE: i64 = 32;
    const APK_SIG_BLOCK_FOOTER_SIZE: i64 = 24;
    const APK_SIG_BLOCK_MAGIC_HI: i64 = 0x3234_206b_636f_6c42;
    const APK_SIG_BLOCK_MAGIC_LO: i64 = 0x2067_6953_204b_5041;

    let cd_offset = central_dir_offset(f, file_size);
    if cd_offset < 0 {
        return -1;
    }
    if cd_offset < APK_SIG_BLOCK_MIN_SIZE
        || i64_at(f, cd_offset - 16) != APK_SIG_BLOCK_MAGIC_LO
        || i64_at(f, cd_offset - 8) != APK_SIG_BLOCK_MAGIC_HI
    {
        return -1;
    }
    let signer_size_in_footer = i32_at(f, cd_offset - APK_SIG_BLOCK_FOOTER_SIZE);
    let signer_block_offset = cd_offset - i64::from(signer_size_in_footer) - 8;
    if signer_block_offset < 0 {
        return -1;
    }
    if i32_at(f, signer_block_offset) != signer_size_in_footer {
        return -1;
    }
    signer_block_offset
}

/// AOSP `ZipPriorityBlocks`.
fn zip_priority_blocks(signer_block_offset: i64, file_size: i64) -> Vec<i64> {
    let signer_block_index = offset_to_block_index(signer_block_offset);
    let last_block_index = offset_to_block_index(file_size);
    let num_priority_blocks = last_block_index - signer_block_index + 1;

    let mut blocks = Vec::new();
    // Most zip libraries scan for the EOCD record starting a maximum comment size from the end,
    // so the last 65-ish KiB are read first, followed by the rest of the central directory.
    const MAX_ZIP_COMMENT_SIZE: i64 = 64 * 1024;
    const NUM_BLOCKS_IN_EOCD_SEARCH: i64 = MAX_ZIP_COMMENT_SIZE / INCFS_BLOCK_SIZE as i64 + 1;
    if num_priority_blocks > NUM_BLOCKS_IN_EOCD_SEARCH {
        append_blocks(
            last_block_index - NUM_BLOCKS_IN_EOCD_SEARCH + 1,
            NUM_BLOCKS_IN_EOCD_SEARCH,
            &mut blocks,
        );
        append_blocks(signer_block_index, num_priority_blocks - NUM_BLOCKS_IN_EOCD_SEARCH, &mut blocks);
    } else {
        append_blocks(signer_block_index, num_priority_blocks, &mut blocks);
    }
    // The start of the archive is accessed too.
    append_blocks(0, 1, &mut blocks);
    blocks
}

/// One central directory entry as libziparchive's `ZipEntry64` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZipEntry {
    pub name: Vec<u8>,
    /// Offset of the entry data (past the local file header).
    pub offset: i64,
    pub method: u16,
    pub compressed_length: u64,
    pub uncompressed_length: u64,
    pub has_data_descriptor: bool,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The central directory entries of a zip archive in directory order (libziparchive
/// `OpenArchive` + `FindEntry`, including Zip64 records), or `None` if it is not a valid zip.
pub(crate) fn zip_entries(f: &std::fs::File, file_size: u64) -> Option<Vec<ZipEntry>> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const EOCD_SIZE: u64 = 22;
    const ZIP64_LOCATOR_SIG: u32 = 0x0705_4b50;
    const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
    const CD_SIG: u32 = 0x0201_4b50;
    const LFH_SIG: u32 = 0x0403_4b50;
    const MAX_COMMENT: u64 = 0xffff;

    if file_size < EOCD_SIZE {
        return None;
    }
    let read = |off: u64, len: u64| -> Option<Vec<u8>> {
        let mut b = vec![0u8; usize::try_from(len).ok()?];
        f.read_exact_at(&mut b, off).ok()?;
        Some(b)
    };
    // Scan backwards for the EOCD signature within the maximum comment window.
    let window = file_size.min(MAX_COMMENT + EOCD_SIZE);
    let tail_start = file_size - window;
    let tail = read(tail_start, window)?;
    let i = (0..=tail.len() - EOCD_SIZE as usize).rev().find(|&i| le32(&tail, i) == Some(EOCD_SIG))?;
    let eocd_offset = tail_start + i as u64;
    let comment_len = u64::from(le16(&tail, i + 20)?);
    if eocd_offset + EOCD_SIZE + comment_len > file_size {
        return None;
    }
    let mut num_entries = u64::from(le16(&tail, i + 10)?);
    let mut cd_size = u64::from(le32(&tail, i + 12)?);
    let mut cd_offset = u64::from(le32(&tail, i + 16)?);
    let mut cd_end_limit = eocd_offset;
    if num_entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        let loc_off = eocd_offset.checked_sub(20)?;
        let loc = read(loc_off, 20)?;
        if le32(&loc, 0) != Some(ZIP64_LOCATOR_SIG) {
            return None;
        }
        let z64_off = le64(&loc, 8)?;
        let z64 = read(z64_off, 56)?;
        if le32(&z64, 0) != Some(ZIP64_EOCD_SIG) {
            return None;
        }
        num_entries = le64(&z64, 32)?;
        cd_size = le64(&z64, 40)?;
        cd_offset = le64(&z64, 48)?;
        cd_end_limit = z64_off;
    }
    if cd_offset.checked_add(cd_size)? > cd_end_limit {
        return None;
    }
    let cd = read(cd_offset, cd_size)?;

    let mut entries = Vec::new();
    let mut p = 0usize;
    for _ in 0..num_entries {
        if le32(&cd, p) != Some(CD_SIG) {
            return None;
        }
        let gpbf = le16(&cd, p + 8)?;
        let method = le16(&cd, p + 10)?;
        let mut compressed = u64::from(le32(&cd, p + 20)?);
        let mut uncompressed = u64::from(le32(&cd, p + 24)?);
        let name_len = usize::from(le16(&cd, p + 28)?);
        let extra_len = usize::from(le16(&cd, p + 30)?);
        let comment_len = usize::from(le16(&cd, p + 32)?);
        let mut lfh_offset = u64::from(le32(&cd, p + 42)?);
        let name = cd.get(p + 46..p + 46 + name_len)?.to_vec();
        let extra = cd.get(p + 46 + name_len..p + 46 + name_len + extra_len)?;
        if uncompressed == 0xffff_ffff || compressed == 0xffff_ffff || lfh_offset == 0xffff_ffff {
            // Zip64 extended information extra field (id 0x0001): only the fields whose
            // central directory value is saturated, in this order.
            let mut e = 0usize;
            let mut z64 = None;
            while e + 4 <= extra.len() {
                let id = le16(extra, e)?;
                let len = usize::from(le16(extra, e + 2)?);
                let body = extra.get(e + 4..e + 4 + len)?;
                if id == 0x0001 {
                    z64 = Some(body);
                    break;
                }
                e += 4 + len;
            }
            let z64 = z64?;
            let mut q = 0usize;
            for field in [&mut uncompressed, &mut compressed, &mut lfh_offset] {
                if *field == 0xffff_ffff {
                    *field = le64(z64, q)?;
                    q += 8;
                }
            }
        }
        p += 46 + name_len + extra_len + comment_len;

        let lfh = read(lfh_offset, 30)?;
        if le32(&lfh, 0) != Some(LFH_SIG) {
            return None;
        }
        let data_offset = lfh_offset + 30 + u64::from(le16(&lfh, 26)?) + u64::from(le16(&lfh, 28)?);
        entries.push(ZipEntry {
            name,
            offset: i64::try_from(data_offset).ok()?,
            method,
            compressed_length: compressed,
            uncompressed_length: uncompressed,
            has_data_descriptor: gpbf & 0x0008 != 0,
        });
    }
    Some(entries)
}

/// AOSP `InstallationPriorityBlocks`.
///
/// libziparchive yields the matching entries in its name hash table order (`std::hash` of the
/// name, an implementation detail of the C++ library); this port uses central directory order.
/// Only the relative order of these blocks differs; the set is the same.
fn installation_priority_blocks(f: &std::fs::File, file_size: u64) -> Vec<i64> {
    const ADDITIONAL_MATCHES: [&[u8]; 3] = [b"resources.arsc", b"AndroidManifest.xml", b"classes.dex"];
    const COMPRESS_STORED: u16 = 0;
    let Some(entries) = zip_entries(f, file_size) else {
        return Vec::new();
    };
    let mut blocks = Vec::new();
    for entry in entries {
        let name = entry.name.as_slice();
        let matches = (name.starts_with(b"lib/") && name.ends_with(b".so"))
            || ADDITIONAL_MATCHES.contains(&name);
        if !matches {
            continue;
        }
        if name == b"classes.dex" {
            // Only the head is needed for installation.
            append_blocks(offset_to_block_index(entry.offset), 2, &mut blocks);
        } else {
            // Full entries are needed for installation.
            let len = if entry.method == COMPRESS_STORED {
                entry.uncompressed_length
            } else {
                entry.compressed_length
            };
            let start = entry.offset;
            let end = start
                .saturating_add(i64::try_from(len).unwrap_or(i64::MAX))
                .saturating_add(if entry.has_data_descriptor { 16 } else { 0 });
            let start_block = offset_to_block_index(start);
            let end_block = offset_to_block_index(end);
            append_blocks(start_block, end_block - start_block + 1, &mut blocks);
        }
    }
    blocks
}

/// AOSP `PriorityBlocksForFile`: block indices to send first, in order (may name blocks past
/// the end of the file, which the server skips like upstream does).
pub fn priority_blocks_for_file(path: &std::path::Path, f: &std::fs::File, file_size: u64) -> Vec<usize> {
    // `android::base::EndsWithIgnoreCase(filepath, ".apk")`.
    let p = path.as_os_str().as_encoded_bytes();
    let is_apk = p.len() >= 4 && p[p.len() - 4..].eq_ignore_ascii_case(b".apk");
    if !is_apk {
        return Vec::new();
    }
    let Ok(size) = i64::try_from(file_size) else {
        return Vec::new();
    };
    let signer_offset = signer_block_offset(f, size);
    if signer_offset < 0 {
        // No signer block? Not a valid APK.
        return Vec::new();
    }
    let mut blocks = zip_priority_blocks(signer_offset, size);
    blocks.extend(installation_priority_blocks(f, file_size));
    // AOSP `unduplicate`: keep the first occurrence of each block.
    let mut seen = std::collections::HashSet::new();
    blocks
        .into_iter()
        .filter(|&b| seen.insert(b))
        .filter_map(|b| usize::try_from(b).ok())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One entry for [`build_apk`]: name, method, data length, general purpose flags.
    pub(crate) struct Entry<'a> {
        pub name: &'a str,
        pub method: u16,
        pub len: usize,
        pub data_descriptor: bool,
    }

    /// Build a zip archive with the given entries, followed by an APK Signing Block whose
    /// payload is `signing_payload` bytes, then the central directory and EOCD. Returns the
    /// bytes and each entry's data offset.
    pub(crate) fn build_apk(entries: &[Entry<'_>], signing_payload: usize) -> (Vec<u8>, Vec<usize>) {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        let mut offsets = Vec::new();
        for (n, e) in entries.iter().enumerate() {
            let lfh = out.len();
            let flags: u16 = if e.data_descriptor { 0x0008 } else { 0 };
            // Stored entries: compressed == uncompressed; others: pretend 2:1.
            let (clen, ulen) = if e.method == 0 { (e.len, e.len) } else { (e.len, e.len * 2) };
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend(20u16.to_le_bytes());
            out.extend(flags.to_le_bytes());
            out.extend(e.method.to_le_bytes());
            out.extend([0u8; 8]); // time, date, crc
            out.extend((clen as u32).to_le_bytes());
            out.extend((ulen as u32).to_le_bytes());
            out.extend((e.name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(e.name.as_bytes());
            offsets.push(out.len());
            out.extend((0..e.len).map(|i| (i * 31 + n) as u8));
            if e.data_descriptor {
                out.extend(0x0807_4b50u32.to_le_bytes());
                out.extend([0u8; 4]);
                out.extend((clen as u32).to_le_bytes());
                out.extend((ulen as u32).to_le_bytes());
            }
            cd.extend(0x0201_4b50u32.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(flags.to_le_bytes());
            cd.extend(e.method.to_le_bytes());
            cd.extend([0u8; 8]);
            cd.extend((clen as u32).to_le_bytes());
            cd.extend((ulen as u32).to_le_bytes());
            cd.extend((e.name.len() as u16).to_le_bytes());
            cd.extend([0u8; 12]); // extra, comment, disk, internal attrs, external attrs
            cd.extend((lfh as u32).to_le_bytes());
            cd.extend(e.name.as_bytes());
        }
        // APK Signing Block: size, payload, size, magic.
        let block_size = (signing_payload + 8 + 16) as u64;
        out.extend(block_size.to_le_bytes());
        out.extend(std::iter::repeat_n(0x5a, signing_payload));
        out.extend(block_size.to_le_bytes());
        out.extend(b"APK Sig Block 42");
        let cd_offset = out.len();
        out.extend(&cd);
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend((cd_offset as u32).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        (out, offsets)
    }

    pub(crate) fn sample_entries() -> Vec<Entry<'static>> {
        let e = |name, method, len, data_descriptor| Entry { name, method, len, data_descriptor };
        vec![
            e("AndroidManifest.xml", 0, 6000, false),
            e("res/raw/big.bin", 0, 40000, false),
            e("classes.dex", 0, 20000, false),
            e("lib/arm64-v8a/libfoo.so", 0, 9000, false),
            e("lib/readme.txt", 0, 100, false),
            e("resources.arsc", 8, 5000, true),
            e("classes2.dex", 0, 9000, false),
        ]
    }

    fn priority_of(name: &str, apk: &[u8]) -> Vec<usize> {
        let dir = std::env::temp_dir().join(format!("radb_prio_{}_{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, apk).unwrap();
        let f = std::fs::File::open(&p).unwrap();
        let r = priority_blocks_for_file(&p, &f, apk.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    /// The block list AOSP `PriorityBlocksForFile` computes for [`sample_entries`]:
    ///
    /// Layout (data offsets): AndroidManifest.xml 49 (6000 B), res/raw/big.bin 6094,
    /// classes.dex 46135 (20000 B), lib/arm64-v8a/libfoo.so 66188 (9000 B), lib/readme.txt
    /// 75232, resources.arsc 75376 (deflated, 5000 B + data descriptor), classes2.dex 80434
    /// (9000 B); the signing block starts at 89434 (block 21), file size 159918 (block 39).
    ///
    /// - `ZipPriorityBlocks`: 39 - 21 + 1 = 19 blocks > kNumBlocksInEocdSearch
    ///   (64 KiB / 4 KiB plus 1 = 17), so the last 17 (23..=39) come first, then the remaining 2 from the signer
    ///   block (21, 22), then block 0.
    /// - `InstallationPriorityBlocks`: AndroidManifest.xml 49..6049 -> 0, 1; classes.dex only
    ///   its head -> 11, 12; libfoo.so 66188..75188 -> 16, 17, 18; resources.arsc uses the
    ///   compressed length plus 16 -> 75376..80392 -> 18, 19. big.bin, lib/readme.txt (not
    ///   `.so`) and classes2.dex (not an exact match) are not included.
    /// - `unduplicate` drops the repeated 0 and 18.
    #[test]
    fn apk_priority_blocks_match_upstream_logic() {
        let (apk, offsets) = build_apk(&sample_entries(), 70000);
        assert_eq!(offsets, [49, 6094, 46135, 66188, 75232, 75376, 80434]);
        assert_eq!(apk.len(), 159918);
        let mut want: Vec<usize> = (23..=39).collect();
        want.extend([21, 22, 0, 1, 11, 12, 16, 17, 18, 19]);
        assert_eq!(priority_of("base.apk", &apk), want);
        // `EndsWithIgnoreCase(filepath, ".apk")`.
        assert_eq!(priority_of("BASE.APK", &apk), want);
    }

    /// With a central directory region of at most 17 blocks the zip blocks are sent in file
    /// order from the signing block, then block 0.
    #[test]
    fn small_signing_block_is_sent_in_order() {
        let e = |name, len| Entry { name, method: 0, len, data_descriptor: false };
        let (apk, offsets) = build_apk(&[e("classes.dex", 10000), e("AndroidManifest.xml", 3000)], 100);
        // classes.dex data at 41 -> blocks 0, 1; manifest at 10041 + 49 = 10090..13090 -> 2, 3;
        // the signing block starts at 13090 (block 3); size 13090 + 132 + 2 * 46 + 30 + 22.
        assert_eq!(offsets, [41, 10090]);
        assert_eq!(apk.len(), 13366);
        assert_eq!(priority_of("s.apk", &apk), [3, 0, 1, 2]);
    }

    #[test]
    fn no_priority_blocks_without_apk_name_or_signing_block() {
        let (apk, _) = build_apk(&sample_entries(), 70000);
        assert!(priority_of("base.zip", &apk).is_empty());
        assert!(priority_of("base.apk.idsig", &apk).is_empty());
        // Corrupt the signing block magic: "No signer block? not a valid APK".
        let mut bad = apk.clone();
        let magic = bad.windows(16).position(|w| w == b"APK Sig Block 42").unwrap();
        bad[magic] = b'X';
        assert!(priority_of("bad.apk", &bad).is_empty());
        assert!(priority_of("junk.apk", &[7u8; 20000]).is_empty());
    }

    #[test]
    fn zip_entries_reads_central_directory() {
        let (apk, offsets) = build_apk(&sample_entries(), 10);
        let dir = std::env::temp_dir().join(format!("radb_prio_cd_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.apk");
        std::fs::write(&p, &apk).unwrap();
        let f = std::fs::File::open(&p).unwrap();
        let entries = zip_entries(&f, apk.len() as u64).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.len(), 7);
        let arsc = &entries[5];
        assert_eq!(arsc.name, b"resources.arsc");
        assert_eq!(arsc.offset, offsets[5] as i64);
        assert_eq!((arsc.method, arsc.compressed_length, arsc.uncompressed_length), (8, 5000, 10000));
        assert!(arsc.has_data_descriptor);
        assert!(!entries[0].has_data_descriptor);
    }
}
