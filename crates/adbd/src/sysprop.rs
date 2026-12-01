//! Pure-Rust reader for the Android system property area (`/dev/__properties__`), so a statically
//! linked (musl, zero-NDK) `adbd` can read runtime properties exactly like Bionic's
//! `__system_property_read_callback`.
//!
//! Layout (bionic `libc/system_properties/`, `property_info_parser`):
//! * `/dev/__properties__/property_info` — serialized trie mapping a property name to an SELinux
//!   context; each context has its own area file `/dev/__properties__/<context>`.
//! * Pre-O devices: `/dev/__properties__` is a single area file.
//! * An area (`prop_area`) is a 128-byte header (`bytes_used, serial, magic "PROP", version`,
//!   28 reserved words) followed by a binary-search-tree-of-tries of `prop_bt` nodes (one level per
//!   `.`-separated segment) whose leaves point at `prop_info { serial, value[92], name[] }`.
//!
//! Files are `mmap(PROT_READ, MAP_SHARED)`'d and cached per process, trie walks are step-bounded
//! against corrupt cycles, and `prop_info` values are read using Bionic's atomic seqlock protocol
//! so concurrent `property_service` updates never produce torn reads.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};

const PROPERTIES_DIR: &str = "/dev/__properties__";
const PROP_AREA_MAGIC: u32 = 0x504f_5250; // bionic `PROP_AREA_MAGIC`
const PROP_AREA_HEADER_SIZE: usize = 128;
const PROP_VALUE_MAX: usize = 92;
const LONG_LEGACY_ERROR_BUFFER_SIZE: usize = 56;
const SERIAL_DIRTY: u32 = 1;
const LONG_FLAG: u32 = 1 << 16;
const NONE: u32 = u32::MAX;

/// Step cap on a single `prop_bt` binary-search-tree lookup (defeats corrupt/mutated cycles).
const MAX_BT_STEPS: usize = 256;
/// Step cap on `/dev/__properties__/property_info` trie descent.
const MAX_TRIE_DEPTH: usize = 128;
/// Bounded retries for Bionic's `prop_info.serial` seqlock read loop.
const MAX_SEQLOCK_RETRIES: usize = 64;
/// Upper bound on reading a NUL-terminated long property value.
const MAX_LONG_PROP_LEN: usize = 64 * 1024;
/// Upper bound on cached context area mappings.
const MAX_CACHED_AREAS: usize = 512;

// ---------------------------------------------------------------------------------------------
// Read-only MAP_SHARED mmap + atomic read view
// ---------------------------------------------------------------------------------------------

struct MappedFile {
    ptr: *const u8,
    len: usize,
}

// SAFETY: `MappedFile` owns an immutable `PROT_READ` `MAP_SHARED` mapping for `[ptr, ptr + len)`
// and only exposes atomic loads over it.
unsafe impl Send for MappedFile {}
unsafe impl Sync for MappedFile {}

impl MappedFile {
    fn open(path: &Path) -> Option<Arc<Self>> {
        let file = std::fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        let len = usize::try_from(meta.len()).ok()?;
        if len == 0 {
            return None;
        }
        // SAFETY: `fd` is open read-only, `len > 0`, `PROT_READ | MAP_SHARED` matches Bionic
        // `map_prop_area` so concurrent `property_service` updates remain visible in the cache.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return None;
        }
        Some(Arc::new(Self {
            ptr: ptr.cast::<u8>(),
            len,
        }))
    }

    fn region(&self) -> AtomicRegion<'_> {
        AtomicRegion {
            ptr: self.ptr,
            len: self.len,
            _marker: PhantomData,
        }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `ptr` and `len` came directly from `libc::mmap`.
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

/// Borrowed byte region accessed strictly through atomic loads so reading a `MAP_SHARED`
/// `prop_area` concurrently mutated by `property_service` has well-defined semantics.
#[derive(Clone, Copy)]
struct AtomicRegion<'a> {
    ptr: *const u8,
    len: usize,
    _marker: PhantomData<&'a [u8]>,
}

impl<'a> AtomicRegion<'a> {
    #[cfg(test)]
    fn from_slice(buf: &'a [u8]) -> Self {
        Self {
            ptr: buf.as_ptr(),
            len: buf.len(),
            _marker: PhantomData,
        }
    }

    fn subregion(self, start: usize) -> Option<Self> {
        if start > self.len {
            return None;
        }
        // SAFETY: `start <= self.len` keeps pointer within the allocated region.
        Some(Self {
            ptr: unsafe { self.ptr.add(start) },
            len: self.len - start,
            _marker: PhantomData,
        })
    }

    fn load_u8(self, off: usize, order: Ordering) -> Option<u8> {
        if off >= self.len {
            return None;
        }
        // SAFETY: `off < self.len`, alignment of `AtomicU8` is 1.
        let byte = unsafe { &*self.ptr.add(off).cast::<AtomicU8>() };
        Some(byte.load(order))
    }

    fn load_u32(self, off: usize, order: Ordering) -> Option<u32> {
        if off.checked_add(4)? > self.len {
            return None;
        }
        // SAFETY: `off + 4 <= self.len`.
        let p = unsafe { self.ptr.add(off) };
        if (p as usize).is_multiple_of(std::mem::align_of::<AtomicU32>()) {
            // SAFETY: pointer is properly aligned for `AtomicU32` and within `[ptr, ptr+len)`.
            let word = unsafe { &*p.cast::<AtomicU32>() };
            Some(u32::from_le(word.load(order)))
        } else {
            // Fallback for unaligned synthetic test slices.
            let b0 = self.load_u8(off, order)?;
            let b1 = self.load_u8(off + 1, Ordering::Relaxed)?;
            let b2 = self.load_u8(off + 2, Ordering::Relaxed)?;
            let b3 = self.load_u8(off + 3, Ordering::Relaxed)?;
            Some(u32::from_le_bytes([b0, b1, b2, b3]))
        }
    }

    fn read_bytes(self, off: usize, len: usize, out: &mut [u8]) -> Option<()> {
        if len > out.len() || off.checked_add(len)? > self.len {
            return None;
        }
        for (i, dst) in out[..len].iter_mut().enumerate() {
            *dst = self.load_u8(off + i, Ordering::Relaxed)?;
        }
        Some(())
    }

    fn cmp_bytes(self, off: usize, len: usize, needle: &[u8]) -> Option<std::cmp::Ordering> {
        if off.checked_add(len)? > self.len {
            return None;
        }
        match len.cmp(&needle.len()) {
            std::cmp::Ordering::Equal => {
                for (i, &nb) in needle.iter().enumerate() {
                    let b = self.load_u8(off + i, Ordering::Relaxed)?;
                    match b.cmp(&nb) {
                        std::cmp::Ordering::Equal => continue,
                        ord => return Some(ord),
                    }
                }
                Some(std::cmp::Ordering::Equal)
            }
            ord => Some(ord),
        }
    }

    fn read_cstr(self, off: usize, max_len: usize) -> Option<Vec<u8>> {
        if off >= self.len {
            return None;
        }
        let limit = (self.len - off).min(max_len);
        let mut out = Vec::new();
        for i in 0..limit {
            let b = self.load_u8(off + i, Ordering::Relaxed)?;
            if b == 0 {
                return Some(out);
            }
            out.push(b);
        }
        None
    }
}

static PROPERTY_INFO_CACHE: Mutex<Option<Arc<MappedFile>>> = Mutex::new(None);
static AREA_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<MappedFile>>>> = OnceLock::new();

fn cached_property_info(path: &Path) -> Option<Arc<MappedFile>> {
    {
        let guard = PROPERTY_INFO_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref mapped) = *guard {
            return Some(mapped.clone());
        }
    }
    let mapped = MappedFile::open(path)?;
    let mut guard = PROPERTY_INFO_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Some(guard.get_or_insert(mapped).clone())
}

fn cached_area(path: &Path) -> Option<Arc<MappedFile>> {
    let map_lock = AREA_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = map_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mapped) = guard.get(path) {
            return Some(mapped.clone());
        }
    }
    let mapped = MappedFile::open(path)?;
    let mut guard = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() < MAX_CACHED_AREAS {
        let entry = guard
            .entry(path.to_path_buf())
            .or_insert_with(|| mapped.clone());
        return Some(entry.clone());
    }
    Some(mapped)
}

// ---------------------------------------------------------------------------------------------
// property_info: name -> context
// ---------------------------------------------------------------------------------------------

struct PropertyInfo<'a> {
    buf: AtomicRegion<'a>,
}

impl<'a> PropertyInfo<'a> {
    fn u32_at(&self, off: usize) -> Option<u32> {
        self.buf.load_u32(off, Ordering::Relaxed)
    }

    fn entry_name_matches(&self, entry_off: u32, needle: &[u8]) -> Option<bool> {
        let base = entry_off as usize;
        let name_off = self.u32_at(base)? as usize;
        let namelen = self.u32_at(base.checked_add(4)?)? as usize;
        Some(self.buf.cmp_bytes(name_off, namelen, needle)? == std::cmp::Ordering::Equal)
    }

    fn entry_is_prefix_of(&self, entry_off: u32, remaining: &[u8]) -> Option<bool> {
        let base = entry_off as usize;
        let name_off = self.u32_at(base)? as usize;
        let namelen = self.u32_at(base.checked_add(4)?)? as usize;
        if namelen > remaining.len() {
            return Some(false);
        }
        Some(
            self.buf
                .cmp_bytes(name_off, namelen, &remaining[..namelen])?
                == std::cmp::Ordering::Equal,
        )
    }

    fn entry_context(&self, entry_off: u32) -> Option<u32> {
        self.u32_at((entry_off as usize).checked_add(8)?)
    }

    // TrieNodeInternal: property_entry, num_child_nodes, child_nodes, num_prefixes,
    // prefix_entries, num_exact_matches, exact_match_entries.
    fn node_field(&self, node: u32, idx: usize) -> Option<u32> {
        self.u32_at((node as usize).checked_add(idx * 4)?)
    }

    fn array_bounds_ok(&self, array_off: u32, n: u32) -> Option<()> {
        let bytes = (n as usize).checked_mul(4)?;
        let end = (array_off as usize).checked_add(bytes)?;
        (end <= self.buf.len).then_some(())
    }

    fn array_item(&self, array_off: u32, i: u32) -> Option<u32> {
        let off = (array_off as usize).checked_add((i as usize).checked_mul(4)?)?;
        self.u32_at(off)
    }

    fn node_context(&self, node: u32) -> Option<u32> {
        self.entry_context(self.node_field(node, 0)?)
    }

    fn check_prefix(&self, node: u32, remaining: &[u8], ctx: &mut u32) -> Option<()> {
        let n = self.node_field(node, 3)?;
        let arr = self.node_field(node, 4)?;
        self.array_bounds_ok(arr, n)?;
        for i in 0..n {
            let e = self.array_item(arr, i)?;
            if self.entry_is_prefix_of(e, remaining)? {
                let c = self.entry_context(e)?;
                if c != NONE {
                    *ctx = c;
                }
                return Some(());
            }
        }
        Some(())
    }

    fn find_child(&self, node: u32, seg: &[u8]) -> Option<u32> {
        let n = self.node_field(node, 1)?;
        let arr = self.node_field(node, 2)?;
        self.array_bounds_ok(arr, n)?;
        for i in 0..n {
            let child = self.array_item(arr, i)?;
            if self.entry_name_matches(self.node_field(child, 0)?, seg)? {
                return Some(child);
            }
        }
        None
    }

    /// `PropertyInfoArea::GetPropertyInfoIndexes` (context only).
    fn context_index(&self, name: &[u8]) -> Option<u32> {
        // header: current_version, minimum_supported_version, size, contexts_offset,
        // types_offset, root_offset
        let mut node = self.u32_at(20)?;
        let mut ctx = NONE;
        let mut remaining = name;
        for _ in 0..MAX_TRIE_DEPTH {
            let c = self.node_context(node)?;
            if c != NONE {
                ctx = c;
            }
            self.check_prefix(node, remaining, &mut ctx)?;
            let Some(dot) = remaining.iter().position(|&b| b == b'.') else {
                break;
            };
            match self.find_child(node, &remaining[..dot]) {
                Some(child) => {
                    node = child;
                    remaining = &remaining[dot + 1..];
                }
                None => break,
            }
        }
        let n = self.node_field(node, 5)?;
        let arr = self.node_field(node, 6)?;
        self.array_bounds_ok(arr, n)?;
        for i in 0..n {
            let e = self.array_item(arr, i)?;
            if self.entry_name_matches(e, remaining)? {
                let c = self.entry_context(e)?;
                return Some(if c != NONE { c } else { ctx });
            }
        }
        self.check_prefix(node, remaining, &mut ctx)?;
        (ctx != NONE).then_some(ctx)
    }

    fn context_name(&self, index: u32) -> Option<String> {
        let contexts = self.u32_at(12)? as usize;
        let count = self.u32_at(contexts)?;
        if index >= count {
            return None;
        }
        let off = self.u32_at(contexts.checked_add(4)?.checked_add((index as usize).checked_mul(4)?)?)?;
        let raw = self.buf.read_cstr(off as usize, 4096)?;
        Some(String::from_utf8_lossy(&raw).into_owned())
    }
}

// ---------------------------------------------------------------------------------------------
// prop_area lookup (step-bounded trie walk + Bionic atomic seqlock)
// ---------------------------------------------------------------------------------------------

/// `prop_bt { namelen, prop, left, right, children, name[] }`, offsets relative to the data area.
/// Bounded to [`MAX_BT_STEPS`] iterations so corrupt or cyclic tries cannot infinite-loop.
fn bt_find(data: AtomicRegion<'_>, mut node: u32, seg: &[u8]) -> Option<u32> {
    for _ in 0..MAX_BT_STEPS {
        let base = node as usize;
        let namelen = data.load_u32(base, Ordering::Acquire)? as usize;
        let name_off = base.checked_add(20)?;
        let ord = data.cmp_bytes(name_off, namelen, seg)?;
        let next = match ord {
            std::cmp::Ordering::Equal => return Some(node),
            // node > needle -> go left
            std::cmp::Ordering::Greater => data.load_u32(base.checked_add(8)?, Ordering::Acquire)?,
            std::cmp::Ordering::Less => data.load_u32(base.checked_add(12)?, Ordering::Acquire)?,
        };
        if next == 0 {
            return None;
        }
        node = next;
    }
    None
}

fn read_prop_info_seqlock(data: AtomicRegion<'_>, info: usize) -> Option<String> {
    let mut serial = data.load_u32(info, Ordering::Acquire)?;
    let mut val_buf = [0u8; PROP_VALUE_MAX];

    for attempt in 0..MAX_SEQLOCK_RETRIES {
        if (serial & SERIAL_DIRTY) != 0 {
            if attempt < 8 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
            serial = data.load_u32(info, Ordering::Acquire)?;
            continue;
        }

        let candidate = if (serial & LONG_FLAG) != 0 {
            let rel_off = info.checked_add(4 + LONG_LEGACY_ERROR_BUFFER_SIZE)?;
            let rel = data.load_u32(rel_off, Ordering::Acquire)? as usize;
            let str_off = info.checked_add(rel)?;
            let raw = data.read_cstr(str_off, MAX_LONG_PROP_LEN)?;
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            let len = ((serial >> 24) as usize).min(PROP_VALUE_MAX - 1);
            data.read_bytes(info.checked_add(4)?, len, &mut val_buf)?;
            String::from_utf8_lossy(&val_buf[..len]).into_owned()
        };

        // Bionic seqlock verification: order payload loads before the post-read serial check.
        fence(Ordering::Acquire);
        let serial_after = data.load_u32(info, Ordering::Acquire)?;
        if serial_after == serial {
            return Some(candidate);
        }
        serial = serial_after;
    }
    None
}

fn area_lookup_region(area: AtomicRegion<'_>, name: &str) -> Option<String> {
    if area.load_u32(8, Ordering::Acquire)? != PROP_AREA_MAGIC {
        return None;
    }
    let data = area.subregion(PROP_AREA_HEADER_SIZE)?;
    let mut node = 0u32; // root prop_bt
    for seg in name.as_bytes().split(|&b| b == b'.') {
        if seg.is_empty() {
            return None;
        }
        let children = data.load_u32((node as usize).checked_add(16)?, Ordering::Acquire)?;
        if children == 0 {
            return None;
        }
        node = bt_find(data, children, seg)?;
    }
    let info = data.load_u32((node as usize).checked_add(4)?, Ordering::Acquire)? as usize;
    if info == 0 {
        return None;
    }
    read_prop_info_seqlock(data, info)
}

#[cfg(test)]
fn area_lookup(area: &[u8], name: &str) -> Option<String> {
    area_lookup_region(AtomicRegion::from_slice(area), name)
}

/// Whether this system exposes a Bionic property area.
pub fn property_area_present() -> bool {
    Path::new(PROPERTIES_DIR).exists()
}

/// Read a property from `/dev/__properties__`. Returns `None` when unset/empty or unreadable.
pub fn read_property(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let root = Path::new(PROPERTIES_DIR);
    let area_path = if root.is_dir() {
        let info_map = cached_property_info(&root.join("property_info"))?;
        let pi = PropertyInfo {
            buf: info_map.region(),
        };
        let idx = pi.context_index(name.as_bytes())?;
        root.join(pi.context_name(idx)?)
    } else {
        root.to_path_buf()
    };
    let area = cached_area(&area_path)?;
    let val = area_lookup_region(area.region(), name)?;
    (!val.is_empty()).then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny prop_area with `a.b=hello` and `a.c=x`.
    fn build_area() -> Vec<u8> {
        let mut data = vec![0u8; 0];
        let push_bt = |data: &mut Vec<u8>, name: &[u8]| -> u32 {
            let off = data.len() as u32;
            data.extend_from_slice(&(name.len() as u32).to_le_bytes());
            data.extend_from_slice(&[0u8; 16]);
            data.extend_from_slice(name);
            data.push(0);
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            off
        };
        let set = |data: &mut Vec<u8>, at: usize, v: u32| {
            data[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        let root = push_bt(&mut data, b"");
        let a = push_bt(&mut data, b"a");
        let b = push_bt(&mut data, b"b");
        let c = push_bt(&mut data, b"c");
        set(&mut data, root as usize + 16, a);
        set(&mut data, a as usize + 16, b);
        set(&mut data, b as usize + 12, c); // c > b -> right
        for (node, val) in [(b, b"hello".as_slice()), (c, b"x".as_slice())] {
            let info = data.len() as u32;
            data.extend_from_slice(&((val.len() as u32) << 24).to_le_bytes());
            let mut v = [0u8; PROP_VALUE_MAX];
            v[..val.len()].copy_from_slice(val);
            data.extend_from_slice(&v);
            set(&mut data, node as usize + 4, info);
        }
        let mut area = vec![0u8; PROP_AREA_HEADER_SIZE];
        area[8..12].copy_from_slice(&PROP_AREA_MAGIC.to_le_bytes());
        area.extend_from_slice(&data);
        area
    }

    #[test]
    fn prop_area_lookup() {
        let area = build_area();
        assert_eq!(area_lookup(&area, "a.b").as_deref(), Some("hello"));
        assert_eq!(area_lookup(&area, "a.c").as_deref(), Some("x"));
        assert_eq!(area_lookup(&area, "a.d"), None);
        assert_eq!(area_lookup(&area, "a"), None);
        assert_eq!(area_lookup(&area[..64], "a.b"), None);
    }

    /// Regression for H-17: cyclic `prop_bt` pointers must terminate cleanly within MAX_BT_STEPS.
    #[test]
    fn bt_find_cycle_bound_terminates() {
        let mut area = build_area();
        // `b` is at data offset 48 (root=24, a=24 -> b=48, c=72). Point `c.right` back to `b`
        // so searching for "a.z" (z > c > b) cycles b -> c -> b forever without a bound.
        {
            let data = &mut area[PROP_AREA_HEADER_SIZE..];
            let a_off = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
            let b_off =
                u32::from_le_bytes(data[a_off + 16..a_off + 20].try_into().unwrap()) as usize;
            let c_off =
                u32::from_le_bytes(data[b_off + 12..b_off + 16].try_into().unwrap()) as usize;
            data[c_off + 12..c_off + 16].copy_from_slice(&(b_off as u32).to_le_bytes());
        }

        assert_eq!(area_lookup(&area, "a.z"), None);
        // Self-cycle on `b.left`
        {
            let data = &mut area[PROP_AREA_HEADER_SIZE..];
            let a_off = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
            let b_off =
                u32::from_le_bytes(data[a_off + 16..a_off + 20].try_into().unwrap()) as usize;
            data[b_off + 8..b_off + 12].copy_from_slice(&(b_off as u32).to_le_bytes());
        }
        assert_eq!(area_lookup(&area, "a.a"), None);
    }

    /// Regression for H-17: dirty seqlock serial must not yield torn data, and concurrent seqlock
    /// updates must always read a complete atomic snapshot.
    #[test]
    fn seqlock_dirty_bit_and_concurrent_updates_never_tear() {
        let mut area = build_area();
        let a_off = u32::from_le_bytes(area[PROP_AREA_HEADER_SIZE + 16..PROP_AREA_HEADER_SIZE + 20].try_into().unwrap()) as usize;
        let b_off = u32::from_le_bytes(area[PROP_AREA_HEADER_SIZE + a_off + 16..PROP_AREA_HEADER_SIZE + a_off + 20].try_into().unwrap()) as usize;
        let info_rel = u32::from_le_bytes(area[PROP_AREA_HEADER_SIZE + b_off + 4..PROP_AREA_HEADER_SIZE + b_off + 8].try_into().unwrap()) as usize;
        let info_abs = PROP_AREA_HEADER_SIZE + info_rel;

        // Mark serial dirty (`serial |= 1`): lookup must refuse to return potentially torn bytes.
        let orig_serial = u32::from_le_bytes(area[info_abs..info_abs + 4].try_into().unwrap());
        area[info_abs..info_abs + 4].copy_from_slice(&(orig_serial | SERIAL_DIRTY).to_le_bytes());
        assert_eq!(area_lookup(&area, "a.b"), None);

        // Restore clean serial and test concurrent seqlock writer in a 4-byte aligned Vec<u32>.
        area[info_abs..info_abs + 4].copy_from_slice(&orig_serial.to_le_bytes());
        let words_len = area.len().div_ceil(4);
        let aligned: Vec<AtomicU32> = (0..words_len)
            .map(|i| {
                let mut w = [0u8; 4];
                for j in 0..4 {
                    if i * 4 + j < area.len() {
                        w[j] = area[i * 4 + j];
                    }
                }
                AtomicU32::new(u32::from_le_bytes(w))
            })
            .collect();
        let raw_len = area.len();
        let shared = Arc::new(aligned);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let w_shared = shared.clone();
        let w_done = done.clone();
        let writer = std::thread::spawn(move || {
            let base_ptr = w_shared.as_ptr().cast::<AtomicU8>();
            let serial_word = &w_shared[info_abs / 4];
            let mut seq: u32 = 1;
            while !w_done.load(Ordering::Relaxed) {
                let payload = if seq.is_multiple_of(2) {
                    b"AAAAAAAAAAAA"
                } else {
                    b"BBBBBBBBBBBB"
                };
                // Bionic writer protocol: set dirty bit -> write value -> release even serial.
                let cur = serial_word.load(Ordering::Relaxed);
                serial_word.store(cur | SERIAL_DIRTY, Ordering::Relaxed);
                fence(Ordering::Release);
                for (i, &b) in payload.iter().enumerate() {
                    unsafe { (*base_ptr.add(info_abs + 4 + i)).store(b, Ordering::Relaxed) };
                }
                let next_serial = ((payload.len() as u32) << 24) | ((seq & 0x7fff) << 1);
                serial_word.store(next_serial, Ordering::Release);
                seq = seq.wrapping_add(1);
            }
        });

        let region = AtomicRegion {
            ptr: shared.as_ptr().cast::<u8>(),
            len: raw_len,
            _marker: PhantomData,
        };
        let mut observed = 0usize;
        for _ in 0..4000 {
            if let Some(v) = area_lookup_region(region, "a.b") {
                assert!(
                    v == "hello" || v == "AAAAAAAAAAAA" || v == "BBBBBBBBBBBB",
                    "observed torn read: {v:?}"
                );
                observed += 1;
            }
        }
        done.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert!(observed > 0);
    }

    #[test]
    fn long_property_and_mmap_roundtrip() {
        let mut area = build_area();
        let long_val = "google/panther/panther:15/AP3A.241105.007/12470370:userdebug/release-keys-extra-padding-past-92-bytes-0123456789abcdef";
        assert!(long_val.len() > PROP_VALUE_MAX);

        let data_start = PROP_AREA_HEADER_SIZE;
        let a_off = u32::from_le_bytes(area[data_start + 16..data_start + 20].try_into().unwrap()) as usize;
        let b_off = u32::from_le_bytes(area[data_start + a_off + 16..data_start + a_off + 20].try_into().unwrap()) as usize;
        let info_rel = u32::from_le_bytes(area[data_start + b_off + 4..data_start + b_off + 8].try_into().unwrap()) as usize;
        let long_abs = area.len();
        let rel_offset = (long_abs - (data_start + info_rel)) as u32;
        area.extend_from_slice(long_val.as_bytes());
        area.push(0);
        // Mark `a.b` as a LONG_FLAG property pointing to `long_val`.
        area[data_start + info_rel..data_start + info_rel + 4]
            .copy_from_slice(&LONG_FLAG.to_le_bytes());
        let off_field = data_start + info_rel + 4 + LONG_LEGACY_ERROR_BUFFER_SIZE;
        area[off_field..off_field + 4].copy_from_slice(&rel_offset.to_le_bytes());

        let tmp = std::env::temp_dir().join(format!(
            "radbd_sysprop_mmap_{}_{}.bin",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::write(&tmp, &area).unwrap();
        let mapped = MappedFile::open(&tmp).unwrap();
        assert_eq!(
            area_lookup_region(mapped.region(), "a.b").as_deref(),
            Some(long_val)
        );
        assert_eq!(area_lookup_region(mapped.region(), "a.c").as_deref(), Some("x"));
        drop(mapped);
        let _ = std::fs::remove_file(&tmp);
    }
}
