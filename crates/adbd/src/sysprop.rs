//! Pure-Rust reader for the Android system property area (`/dev/__properties__`), so a statically
//! linked (musl, zero-NDK) `adbd` can read runtime properties exactly like Bionic's
//! `__system_property_get`.
//!
//! Layout (bionic `libc/system_properties/`, `property_info_parser`):
//! * `/dev/__properties__/property_info` — serialized trie mapping a property name to an SELinux
//!   context; each context has its own area file `/dev/__properties__/<context>`.
//! * Pre-O devices: `/dev/__properties__` is a single area file.
//! * An area (`prop_area`) is a 128-byte header (`bytes_used, serial, magic "PROP", version`,
//!   28 reserved words) followed by a binary-search-tree-of-tries of `prop_bt` nodes (one level per
//!   `.`-separated segment) whose leaves point at `prop_info { serial, value[92], name[] }`.

use std::path::Path;

const PROPERTIES_DIR: &str = "/dev/__properties__";
const PROP_AREA_MAGIC: u32 = 0x504f_5250; // bionic `PROP_AREA_MAGIC`
const PROP_AREA_HEADER_SIZE: usize = 128;
const PROP_VALUE_MAX: usize = 92;
const LONG_LEGACY_ERROR_BUFFER_SIZE: usize = 56;
const LONG_FLAG: u32 = 1 << 16;
const NONE: u32 = u32::MAX;

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn cstr_at(buf: &[u8], off: usize) -> Option<&[u8]> {
    let rest = buf.get(off..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    Some(&rest[..end])
}

// ---------------------------------------------------------------------------------------------
// property_info: name -> context
// ---------------------------------------------------------------------------------------------

struct PropertyInfo<'a> {
    buf: &'a [u8],
}

impl<'a> PropertyInfo<'a> {
    fn entry_name(&self, entry_off: u32) -> Option<&'a [u8]> {
        let name_off = u32_at(self.buf, entry_off as usize)?;
        let namelen = u32_at(self.buf, entry_off as usize + 4)? as usize;
        self.buf.get(name_off as usize..(name_off as usize).checked_add(namelen)?)
    }
    fn entry_context(&self, entry_off: u32) -> Option<u32> {
        u32_at(self.buf, entry_off as usize + 8)
    }
    // TrieNodeInternal: property_entry, num_child_nodes, child_nodes, num_prefixes,
    // prefix_entries, num_exact_matches, exact_match_entries.
    fn node_field(&self, node: u32, idx: usize) -> Option<u32> {
        u32_at(self.buf, node as usize + idx * 4)
    }
    fn array_item(&self, array_off: u32, i: u32) -> Option<u32> {
        u32_at(self.buf, array_off as usize + i as usize * 4)
    }
    fn node_context(&self, node: u32) -> Option<u32> {
        self.entry_context(self.node_field(node, 0)?)
    }

    fn check_prefix(&self, node: u32, remaining: &[u8], ctx: &mut u32) -> Option<()> {
        let n = self.node_field(node, 3)?;
        let arr = self.node_field(node, 4)?;
        for i in 0..n {
            let e = self.array_item(arr, i)?;
            let prefix = self.entry_name(e)?;
            if prefix.len() <= remaining.len() && remaining.starts_with(prefix) {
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
        for i in 0..n {
            let child = self.array_item(arr, i)?;
            if self.entry_name(self.node_field(child, 0)?)? == seg {
                return Some(child);
            }
        }
        None
    }

    /// `PropertyInfoArea::GetPropertyInfoIndexes` (context only).
    fn context_index(&self, name: &[u8]) -> Option<u32> {
        // header: current_version, minimum_supported_version, size, contexts_offset,
        // types_offset, root_offset
        let mut node = u32_at(self.buf, 20)?;
        let mut ctx = NONE;
        let mut remaining = name;
        loop {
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
        for i in 0..n {
            let e = self.array_item(arr, i)?;
            if self.entry_name(e)? == remaining {
                let c = self.entry_context(e)?;
                return Some(if c != NONE { c } else { ctx });
            }
        }
        self.check_prefix(node, remaining, &mut ctx)?;
        (ctx != NONE).then_some(ctx)
    }

    fn context_name(&self, index: u32) -> Option<String> {
        let contexts = u32_at(self.buf, 12)? as usize;
        let count = u32_at(self.buf, contexts)?;
        if index >= count {
            return None;
        }
        let off = u32_at(self.buf, contexts + 4 + index as usize * 4)?;
        Some(String::from_utf8_lossy(cstr_at(self.buf, off as usize)?).into_owned())
    }
}

// ---------------------------------------------------------------------------------------------
// prop_area lookup
// ---------------------------------------------------------------------------------------------

/// `prop_bt { namelen, prop, left, right, children, name[] }`, offsets relative to the data area.
fn bt_find(data: &[u8], mut node: u32, seg: &[u8]) -> Option<u32> {
    loop {
        let base = node as usize;
        let namelen = u32_at(data, base)? as usize;
        let name = data.get(base + 20..base + 20 + namelen)?;
        let ord = namelen.cmp(&seg.len()).then_with(|| name.cmp(seg));
        let next = match ord {
            std::cmp::Ordering::Equal => return Some(node),
            // node > needle → go left
            std::cmp::Ordering::Greater => u32_at(data, base + 8)?,
            std::cmp::Ordering::Less => u32_at(data, base + 12)?,
        };
        if next == 0 {
            return None;
        }
        node = next;
    }
}

fn area_lookup(area: &[u8], name: &str) -> Option<String> {
    if u32_at(area, 8)? != PROP_AREA_MAGIC {
        return None;
    }
    let data = area.get(PROP_AREA_HEADER_SIZE..)?;
    let mut node = 0u32; // root prop_bt
    for seg in name.as_bytes().split(|&b| b == b'.') {
        if seg.is_empty() {
            return None;
        }
        let children = u32_at(data, node as usize + 16)?;
        if children == 0 {
            return None;
        }
        node = bt_find(data, children, seg)?;
    }
    let info = u32_at(data, node as usize + 4)? as usize;
    if info == 0 {
        return None;
    }
    let serial = u32_at(data, info)?;
    if serial & LONG_FLAG != 0 {
        let rel = u32_at(data, info + 4 + LONG_LEGACY_ERROR_BUFFER_SIZE)? as usize;
        let v = cstr_at(data, info.checked_add(rel)?)?;
        return Some(String::from_utf8_lossy(v).into_owned());
    }
    let len = ((serial >> 24) as usize).min(PROP_VALUE_MAX - 1);
    let v = data.get(info + 4..info + 4 + len)?;
    Some(String::from_utf8_lossy(v).into_owned())
}

/// Whether this system exposes a Bionic property area.
pub fn property_area_present() -> bool {
    Path::new(PROPERTIES_DIR).exists()
}

/// Read a property from `/dev/__properties__`. Returns `None` when unset/empty or unreadable.
pub fn read_property(name: &str) -> Option<String> {
    let root = Path::new(PROPERTIES_DIR);
    let area_path = if root.is_dir() {
        let info = std::fs::read(root.join("property_info")).ok()?;
        let pi = PropertyInfo { buf: &info };
        let idx = pi.context_index(name.as_bytes())?;
        root.join(pi.context_name(idx)?)
    } else {
        root.to_path_buf()
    };
    // A writer may be mid-update (dirty bit); a fresh read is consistent once it completes.
    for _ in 0..3 {
        let area = std::fs::read(&area_path).ok()?;
        if let Some(v) = area_lookup(&area, name) {
            return (!v.is_empty()).then_some(v);
        }
        if u32_at(&area, 8) == Some(PROP_AREA_MAGIC) {
            return None;
        }
    }
    None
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
        set(&mut data, b as usize + 12, c); // c > b → right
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
}
