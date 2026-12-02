use bytes::{BufMut, Bytes, BytesMut};

// AOSP ADB Sync Protocol Commands (4-byte ASCII Little Endian)
pub const ID_STAT_V1: [u8; 4] = *b"STAT";
pub const ID_STAT_V2: [u8; 4] = *b"STA2";
pub const ID_LSTAT_V1: [u8; 4] = *b"STAT";
pub const ID_LSTAT_V2: [u8; 4] = *b"LST2";
pub const ID_LIST_V1: [u8; 4] = *b"LIST";
pub const ID_LIST_V2: [u8; 4] = *b"LIS2";
pub const ID_DENT_V1: [u8; 4] = *b"DENT";
pub const ID_DENT_V2: [u8; 4] = *b"DNT2";
pub const ID_SEND_V1: [u8; 4] = *b"SEND";
pub const ID_SEND_V2: [u8; 4] = *b"SND2";
pub const ID_RECV_V1: [u8; 4] = *b"RECV";
pub const ID_RECV_V2: [u8; 4] = *b"RCV2";
pub const ID_DATA: [u8; 4] = *b"DATA";
pub const ID_DONE: [u8; 4] = *b"DONE";
pub const ID_OKAY: [u8; 4] = *b"OKAY";
pub const ID_FAIL: [u8; 4] = *b"FAIL";
pub const ID_QUIT: [u8; 4] = *b"QUIT";

/// Maximum chunk size inside `DATA` sync packets (64 KiB)
pub const SYNC_DATA_MAX: usize = 64 * 1024;

/// Compression and execution flags for `sync:` v2 (`SND2` and `RCV2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncFlags(pub u32);

impl SyncFlags {
    pub const NONE: u32 = 0;
    pub const BROTLI: u32 = 1;
    pub const LZ4: u32 = 2;
    pub const ZSTD: u32 = 4;
    pub const DRY_RUN: u32 = 0x8000_0000;

    pub fn is_zstd(&self) -> bool {
        (self.0 & Self::ZSTD) != 0
    }

    pub fn is_lz4(&self) -> bool {
        (self.0 & Self::LZ4) != 0
    }

    pub fn is_brotli(&self) -> bool {
        (self.0 & Self::BROTLI) != 0
    }

    pub fn is_dry_run(&self) -> bool {
        (self.0 & Self::DRY_RUN) != 0
    }
}

/// File metadata response in Sync Protocol v1 (`STAT` / `LSTAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncStatV1 {
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
}

impl SyncStatV1 {
    pub const ENCODED_SIZE: usize = 16;

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut buf = [0u8; Self::ENCODED_SIZE];
        buf[0..4].copy_from_slice(&ID_STAT_V1);
        buf[4..8].copy_from_slice(&self.mode.to_le_bytes());
        buf[8..12].copy_from_slice(&self.size.to_le_bytes());
        buf[12..16].copy_from_slice(&self.mtime.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::ENCODED_SIZE || buf[0..4] != ID_STAT_V1 {
            return None;
        }
        let mode = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        let size = u32::from_le_bytes(buf[8..12].try_into().ok()?);
        let mtime = u32::from_le_bytes(buf[12..16].try_into().ok()?);
        Some(Self { mode, size, mtime })
    }
}

/// 64-bit Extended File metadata in Sync Protocol v2 (`STA2` / `LST2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncStatV2 {
    pub id: [u8; 4],
    pub error: u32,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
}

impl Default for SyncStatV2 {
    fn default() -> Self {
        Self {
            id: ID_STAT_V2,
            error: 0,
            dev: 0,
            ino: 0,
            mode: 0,
            nlink: 0,
            uid: 0,
            gid: 0,
            size: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
        }
    }
}

impl SyncStatV2 {
    pub const ENCODED_SIZE: usize = 72;

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut buf = [0u8; Self::ENCODED_SIZE];
        buf[0..4].copy_from_slice(&self.id);
        buf[4..8].copy_from_slice(&self.error.to_le_bytes());
        buf[8..16].copy_from_slice(&self.dev.to_le_bytes());
        buf[16..24].copy_from_slice(&self.ino.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mode.to_le_bytes());
        buf[28..32].copy_from_slice(&self.nlink.to_le_bytes());
        buf[32..36].copy_from_slice(&self.uid.to_le_bytes());
        buf[36..40].copy_from_slice(&self.gid.to_le_bytes());
        buf[40..48].copy_from_slice(&self.size.to_le_bytes());
        buf[48..56].copy_from_slice(&self.atime.to_le_bytes());
        buf[56..64].copy_from_slice(&self.mtime.to_le_bytes());
        buf[64..72].copy_from_slice(&self.ctime.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::ENCODED_SIZE {
            return None;
        }
        let id: [u8; 4] = buf[0..4].try_into().ok()?;
        if id != ID_STAT_V2 && id != ID_LSTAT_V2 {
            return None;
        }
        let error = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        let dev = u64::from_le_bytes(buf[8..16].try_into().ok()?);
        let ino = u64::from_le_bytes(buf[16..24].try_into().ok()?);
        let mode = u32::from_le_bytes(buf[24..28].try_into().ok()?);
        let nlink = u32::from_le_bytes(buf[28..32].try_into().ok()?);
        let uid = u32::from_le_bytes(buf[32..36].try_into().ok()?);
        let gid = u32::from_le_bytes(buf[36..40].try_into().ok()?);
        let size = u64::from_le_bytes(buf[40..48].try_into().ok()?);
        let atime = i64::from_le_bytes(buf[48..56].try_into().ok()?);
        let mtime = i64::from_le_bytes(buf[56..64].try_into().ok()?);
        let ctime = i64::from_le_bytes(buf[64..72].try_into().ok()?);

        Some(Self {
            id,
            error,
            dev,
            ino,
            mode,
            nlink,
            uid,
            gid,
            size,
            atime,
            mtime,
            ctime,
        })
    }
}

/// Directory entry in Sync Protocol v1 (`DENT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDentV1 {
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
    /// Display form of the entry name (lossy UTF-8).
    pub name: String,
    /// Exact name bytes as sent by the device (file names need not be UTF-8). When empty,
    /// `name` is used for encoding.
    pub raw_name: Vec<u8>,
}

impl SyncDentV1 {
    pub const HEADER_SIZE: usize = 20;

    pub fn encode(&self) -> Bytes {
        let name_bytes = if self.raw_name.is_empty() {
            self.name.as_bytes()
        } else {
            &self.raw_name[..]
        };
        let mut buf = BytesMut::with_capacity(Self::HEADER_SIZE + name_bytes.len());
        buf.put_slice(&ID_DENT_V1);
        buf.put_u32_le(self.mode);
        buf.put_u32_le(self.size);
        buf.put_u32_le(self.mtime);
        buf.put_u32_le(name_bytes.len() as u32);
        buf.put_slice(name_bytes);
        buf.freeze()
    }

    /// Strictly validate magic (`DENT`) and `namelen == name_bytes.len()` before decoding.
    pub fn try_decode(header: &[u8; Self::HEADER_SIZE], name_bytes: &[u8]) -> Option<Self> {
        if header[0..4] != ID_DENT_V1 {
            return None;
        }
        let namelen = u32::from_le_bytes(header[16..20].try_into().ok()?) as usize;
        if namelen != name_bytes.len() {
            return None;
        }
        let mode = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(header[8..12].try_into().unwrap());
        let mtime = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let name = String::from_utf8_lossy(name_bytes).to_string();
        Some(Self {
            mode,
            size,
            mtime,
            name,
            raw_name: name_bytes.to_vec(),
        })
    }

    pub fn decode(header: &[u8; Self::HEADER_SIZE], name_bytes: &[u8]) -> Self {
        let mode = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(header[8..12].try_into().unwrap());
        let mtime = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let name = String::from_utf8_lossy(name_bytes).to_string();
        Self {
            mode,
            size,
            mtime,
            name,
            raw_name: name_bytes.to_vec(),
        }
    }
}

/// 64-bit Directory entry in Sync Protocol v2 (`DNT2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncDentV2 {
    pub error: u32,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    /// Display form of the entry name (lossy UTF-8).
    pub name: String,
    /// Exact name bytes as sent by the device (file names need not be UTF-8). When empty,
    /// `name` is used for encoding.
    pub raw_name: Vec<u8>,
}

impl SyncDentV2 {
    pub const HEADER_SIZE: usize = 76;

    pub fn encode(&self) -> Bytes {
        let name_bytes = if self.raw_name.is_empty() {
            self.name.as_bytes()
        } else {
            &self.raw_name[..]
        };
        let mut buf = BytesMut::with_capacity(Self::HEADER_SIZE + name_bytes.len());
        buf.put_slice(&ID_DENT_V2);
        buf.put_u32_le(self.error);
        buf.put_u64_le(self.dev);
        buf.put_u64_le(self.ino);
        buf.put_u32_le(self.mode);
        buf.put_u32_le(self.nlink);
        buf.put_u32_le(self.uid);
        buf.put_u32_le(self.gid);
        buf.put_u64_le(self.size);
        buf.put_i64_le(self.atime);
        buf.put_i64_le(self.mtime);
        buf.put_i64_le(self.ctime);
        buf.put_u32_le(name_bytes.len() as u32);
        buf.put_slice(name_bytes);
        buf.freeze()
    }

    /// Strictly validate magic (`DNT2`) and `namelen == name_bytes.len()` before decoding.
    pub fn try_decode(header: &[u8; Self::HEADER_SIZE], name_bytes: &[u8]) -> Option<Self> {
        if header[0..4] != ID_DENT_V2 {
            return None;
        }
        let namelen = u32::from_le_bytes(header[72..76].try_into().ok()?) as usize;
        if namelen != name_bytes.len() {
            return None;
        }
        Some(Self::decode(header, name_bytes))
    }

    pub fn decode(header: &[u8; Self::HEADER_SIZE], name_bytes: &[u8]) -> Self {
        let error = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let dev = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let ino = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let mode = u32::from_le_bytes(header[24..28].try_into().unwrap());
        let nlink = u32::from_le_bytes(header[28..32].try_into().unwrap());
        let uid = u32::from_le_bytes(header[32..36].try_into().unwrap());
        let gid = u32::from_le_bytes(header[36..40].try_into().unwrap());
        let size = u64::from_le_bytes(header[40..48].try_into().unwrap());
        let atime = i64::from_le_bytes(header[48..56].try_into().unwrap());
        let mtime = i64::from_le_bytes(header[56..64].try_into().unwrap());
        let ctime = i64::from_le_bytes(header[64..72].try_into().unwrap());
        let name = String::from_utf8_lossy(name_bytes).to_string();

        Self {
            error,
            dev,
            ino,
            mode,
            nlink,
            uid,
            gid,
            size,
            atime,
            mtime,
            ctime,
            name,
            raw_name: name_bytes.to_vec(),
        }
    }
}

/// Setup packet following `SND2` path name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncSendV2 {
    pub mode: u32,
    pub flags: SyncFlags,
}

impl SyncSendV2 {
    pub const ENCODED_SIZE: usize = 12;

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut buf = [0u8; Self::ENCODED_SIZE];
        buf[0..4].copy_from_slice(&ID_SEND_V2);
        buf[4..8].copy_from_slice(&self.mode.to_le_bytes());
        buf[8..12].copy_from_slice(&self.flags.0.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::ENCODED_SIZE || buf[0..4] != ID_SEND_V2 {
            return None;
        }
        let mode = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        let flags = u32::from_le_bytes(buf[8..12].try_into().ok()?);
        Some(Self {
            mode,
            flags: SyncFlags(flags),
        })
    }
}

/// Setup packet following `RCV2` path name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncRecvV2 {
    pub flags: SyncFlags,
}

impl SyncRecvV2 {
    pub const ENCODED_SIZE: usize = 8;

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut buf = [0u8; Self::ENCODED_SIZE];
        buf[0..4].copy_from_slice(&ID_RECV_V2);
        buf[4..8].copy_from_slice(&self.flags.0.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::ENCODED_SIZE || buf[0..4] != ID_RECV_V2 {
            return None;
        }
        let flags = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        Some(Self {
            flags: SyncFlags(flags),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_stat_v1_roundtrip() {
        let stat = SyncStatV1 {
            mode: 0o100644,
            size: 1048576,
            mtime: 1700000000,
        };
        let encoded = stat.encode();
        let decoded = SyncStatV1::decode(&encoded).unwrap();
        assert_eq!(stat, decoded);
    }

    #[test]
    fn test_sync_stat_v2_roundtrip() {
        let stat = SyncStatV2 {
            id: ID_STAT_V2,
            error: 0,
            dev: 1024,
            ino: 2048,
            mode: 0o100755,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            size: 5_000_000_000, // > 4 GiB!
            atime: 1700000001,
            mtime: 1700000002,
            ctime: 1700000003,
        };
        let encoded = stat.encode();
        assert_eq!(encoded.len(), 72);
        let decoded = SyncStatV2::decode(&encoded).unwrap();
        assert_eq!(stat, decoded);
    }

    #[test]
    fn test_sync_dent_v2_roundtrip() {
        let dent = SyncDentV2 {
            error: 0,
            dev: 100,
            ino: 200,
            mode: 0o040755,
            nlink: 2,
            uid: 0,
            gid: 0,
            size: 4096,
            atime: 1699999000,
            mtime: 1699999500,
            ctime: 1699999999,
            name: "test_dir_entry".into(),
            raw_name: b"test_dir_entry".to_vec(),
        };
        let encoded = dent.encode();
        assert_eq!(encoded.len(), 76 + 14);
        let header: &[u8; 76] = encoded[..76].try_into().unwrap();
        let decoded = SyncDentV2::decode(header, &encoded[76..]);
        assert_eq!(dent, decoded);
    }

    #[test]
    fn dent_names_keep_non_utf8_bytes() {
        let raw = b"bad\xff\xfename".to_vec();
        let dent = SyncDentV1 { mode: 0o100644, size: 1, mtime: 2, name: String::new(), raw_name: raw.clone() };
        let enc = dent.encode();
        let header: &[u8; 20] = enc[..20].try_into().unwrap();
        let d1 = SyncDentV1::try_decode(header, &enc[20..]).unwrap();
        assert_eq!(d1.raw_name, raw);
        assert_eq!(d1.name, String::from_utf8_lossy(&raw));
        let dent = SyncDentV2 { raw_name: raw.clone(), ..Default::default() };
        let enc = dent.encode();
        let header: &[u8; 76] = enc[..76].try_into().unwrap();
        assert_eq!(SyncDentV2::try_decode(header, &enc[76..]).unwrap().raw_name, raw);
    }

    #[test]
    fn test_sync_send_v2_and_recv_v2() {
        let send = SyncSendV2 {
            mode: 0o644,
            flags: SyncFlags(SyncFlags::ZSTD),
        };
        let enc = send.encode();
        let dec = SyncSendV2::decode(&enc).unwrap();
        assert_eq!(send, dec);
        assert!(dec.flags.is_zstd());

        let recv = SyncRecvV2 {
            flags: SyncFlags(SyncFlags::LZ4),
        };
        let renc = recv.encode();
        let rdec = SyncRecvV2::decode(&renc).unwrap();
        assert_eq!(recv, rdec);
        assert!(rdec.flags.is_lz4());
    }
}
