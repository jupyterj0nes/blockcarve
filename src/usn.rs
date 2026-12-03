//! Records of the NTFS change journal (`$Extend\$UsnJrnl:$J`), read from raw bytes.
//!
//! Each record says that a file was created, written, renamed or deleted, when, and under
//! which directory: its name, its `$MFT` reference and its parent's. The journal is the one
//! place where the time a file was deleted is written down, and it outlives the file: the
//! record of a deletion is still there when the `$MFT` record has been used again.
//!
//! A record carries no checksum, so it is accepted only when everything about it agrees:
//! a version this module knows (2 or 3), a length that is exactly what its name needs, the
//! name where the format puts it, a time in range and a name of printable characters.
//! [`parse_record`] reads one record; [`scan`] walks a buffer, the journal itself or bytes
//! that are no longer a file, and hands over every record it holds.

use crate::{FILETIME_2000, FILETIME_2040};

/// Longest record this module accepts: version 3 with a name of 255 characters.
pub const MAX_RECORD: usize = 592;
/// Shortest record: the fixed part of version 2 and a name of one character.
pub const MIN_RECORD: usize = 64;

/// Reason bits of a record (`USN_REASON_*`).
pub mod reason {
    pub const DATA_OVERWRITE: u32 = 0x0000_0001;
    pub const DATA_EXTEND: u32 = 0x0000_0002;
    pub const DATA_TRUNCATION: u32 = 0x0000_0004;
    pub const NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
    pub const NAMED_DATA_EXTEND: u32 = 0x0000_0020;
    pub const NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
    pub const FILE_CREATE: u32 = 0x0000_0100;
    pub const FILE_DELETE: u32 = 0x0000_0200;
    pub const EA_CHANGE: u32 = 0x0000_0400;
    pub const SECURITY_CHANGE: u32 = 0x0000_0800;
    pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
    pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
    pub const INDEXABLE_CHANGE: u32 = 0x0000_4000;
    pub const BASIC_INFO_CHANGE: u32 = 0x0000_8000;
    pub const HARD_LINK_CHANGE: u32 = 0x0001_0000;
    pub const COMPRESSION_CHANGE: u32 = 0x0002_0000;
    pub const ENCRYPTION_CHANGE: u32 = 0x0004_0000;
    pub const OBJECT_ID_CHANGE: u32 = 0x0008_0000;
    pub const REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
    pub const STREAM_CHANGE: u32 = 0x0020_0000;
    pub const TRANSACTED_CHANGE: u32 = 0x0040_0000;
    pub const INTEGRITY_CHANGE: u32 = 0x0080_0000;
    pub const DESIRED_STORAGE_CLASS_CHANGE: u32 = 0x0100_0000;
    pub const CLOSE: u32 = 0x8000_0000;

    /// Every bit with its name, in the order they are printed.
    pub const NAMES: [(u32, &str); 24] = [
        (FILE_CREATE, "FILE_CREATE"),
        (FILE_DELETE, "FILE_DELETE"),
        (RENAME_OLD_NAME, "RENAME_OLD_NAME"),
        (RENAME_NEW_NAME, "RENAME_NEW_NAME"),
        (DATA_OVERWRITE, "DATA_OVERWRITE"),
        (DATA_EXTEND, "DATA_EXTEND"),
        (DATA_TRUNCATION, "DATA_TRUNCATION"),
        (NAMED_DATA_OVERWRITE, "NAMED_DATA_OVERWRITE"),
        (NAMED_DATA_EXTEND, "NAMED_DATA_EXTEND"),
        (NAMED_DATA_TRUNCATION, "NAMED_DATA_TRUNCATION"),
        (BASIC_INFO_CHANGE, "BASIC_INFO_CHANGE"),
        (SECURITY_CHANGE, "SECURITY_CHANGE"),
        (EA_CHANGE, "EA_CHANGE"),
        (INDEXABLE_CHANGE, "INDEXABLE_CHANGE"),
        (HARD_LINK_CHANGE, "HARD_LINK_CHANGE"),
        (COMPRESSION_CHANGE, "COMPRESSION_CHANGE"),
        (ENCRYPTION_CHANGE, "ENCRYPTION_CHANGE"),
        (OBJECT_ID_CHANGE, "OBJECT_ID_CHANGE"),
        (REPARSE_POINT_CHANGE, "REPARSE_POINT_CHANGE"),
        (STREAM_CHANGE, "STREAM_CHANGE"),
        (TRANSACTED_CHANGE, "TRANSACTED_CHANGE"),
        (INTEGRITY_CHANGE, "INTEGRITY_CHANGE"),
        (DESIRED_STORAGE_CLASS_CHANGE, "DESIRED_STORAGE_CLASS_CHANGE"),
        (CLOSE, "CLOSE"),
    ];
    /// Bits no version of Windows sets.
    pub const UNKNOWN: u32 = !0x81FF_FF77;
}

/// `FILE_ATTRIBUTE_DIRECTORY`.
pub const ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// One record of the change journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    /// Length of the record in the journal, padding included.
    pub len: usize,
    /// 2 or 3.
    pub version: u16,
    /// Reference of the file in the `$MFT`: record number in the low 48 bits, sequence
    /// number above (the low 64 bits of the 128-bit reference of version 3).
    pub file_ref: u64,
    /// Reference of the directory the name is in.
    pub parent_ref: u64,
    /// The record's own number: its offset in `$J`.
    pub usn: u64,
    /// When the change was made (FILETIME).
    pub timestamp_filetime: u64,
    /// What changed ([`reason`] bits).
    pub reason: u32,
    pub source_info: u32,
    /// File attributes at the time ([`ATTRIBUTE_DIRECTORY`] for a directory).
    pub attributes: u32,
    pub name: String,
}

impl UsnRecord {
    /// Record number of the file.
    pub fn entry(&self) -> u64 {
        self.file_ref & 0x0000_FFFF_FFFF_FFFF
    }

    /// Sequence number of the file's record when the change was made.
    pub fn sequence(&self) -> u16 {
        (self.file_ref >> 48) as u16
    }

    /// Record number of the parent directory.
    pub fn parent_entry(&self) -> u64 {
        self.parent_ref & 0x0000_FFFF_FFFF_FFFF
    }

    /// Sequence number of the parent directory.
    pub fn parent_sequence(&self) -> u16 {
        (self.parent_ref >> 48) as u16
    }

    pub fn is_dir(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    }

    /// Does the record say any of `bits`?
    pub fn has(&self, bits: u32) -> bool {
        self.reason & bits != 0
    }

    /// The reasons by name, joined with `|`.
    pub fn reason_names(&self) -> String {
        reason_names(self.reason)
    }
}

/// The names of the reason bits set, joined with `|` (`FILE_CREATE|CLOSE`).
pub fn reason_names(bits: u32) -> String {
    let mut out = String::new();
    for (bit, name) in reason::NAMES {
        if bits & bit != 0 {
            if !out.is_empty() {
                out.push('|');
            }
            out.push_str(name);
        }
    }
    out
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// The record at the start of `buf`, when everything about it agrees; `None` otherwise.
pub fn parse_record(buf: &[u8]) -> Option<UsnRecord> {
    if buf.len() < MIN_RECORD {
        return None;
    }
    let len = u32_at(buf, 0) as usize;
    if !(MIN_RECORD..=MAX_RECORD).contains(&len) || !len.is_multiple_of(8) || len > buf.len() {
        return None;
    }
    let version = u16_at(buf, 4);
    if u16_at(buf, 6) != 0 {
        return None;
    }
    // where the fields after the references are, and where the name must start
    let (file_ref, parent_ref, at, name_at) = match version {
        2 => (u64_at(buf, 8), u64_at(buf, 16), 24, 60),
        3 if len >= 80 => {
            // a 128-bit reference of NTFS has nothing in its high half
            if u64_at(buf, 16) != 0 || u64_at(buf, 32) != 0 {
                return None;
            }
            (u64_at(buf, 8), u64_at(buf, 24), 40, 76)
        }
        _ => return None,
    };
    let usn = u64_at(buf, at);
    let timestamp_filetime = u64_at(buf, at + 8);
    let reason = u32_at(buf, at + 16);
    let source_info = u32_at(buf, at + 20);
    let attributes = u32_at(buf, at + 28);
    let name_len = u16_at(buf, at + 32) as usize;
    let name_off = u16_at(buf, at + 34) as usize;
    if name_off != name_at || name_len == 0 || !name_len.is_multiple_of(2) || name_len > 510 {
        return None;
    }
    if len != (name_at + name_len).next_multiple_of(8) {
        return None;
    }
    if !(FILETIME_2000..FILETIME_2040).contains(&timestamp_filetime) || reason == 0 || reason & reason::UNKNOWN != 0 || usn > i64::MAX as u64 {
        return None;
    }
    if file_ref & 0x0000_FFFF_FFFF_FFFF == 0 && parent_ref == 0 {
        return None;
    }
    let units: Vec<u16> = buf[name_at..name_at + name_len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let name = String::from_utf16(&units).ok()?;
    if name.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
        return None;
    }
    // what pads the record is zeros
    if buf[name_at + name_len..len].iter().any(|&b| b != 0) {
        return None;
    }
    Some(UsnRecord { len, version, file_ref, parent_ref, usn, timestamp_filetime, reason, source_info, attributes, name })
}

/// Walks `buf` at each 8-byte step and hands every record to `visit` with its offset in
/// the buffer. Returns the offset the walk stopped at: the end of the buffer when `last`
/// is set, otherwise the first place a record might be cut by the end of the buffer (the
/// caller keeps the bytes from there and puts the next read after them).
pub fn scan(buf: &[u8], last: bool, visit: &mut dyn FnMut(usize, UsnRecord)) -> usize {
    let mut p = 0usize;
    while p + 8 <= buf.len() {
        // the journal is zeros for most of its length: they are passed a word at a time
        if buf[p..p + 8] == [0u8; 8] {
            p += 8;
            continue;
        }
        if !last && p + MAX_RECORD > buf.len() {
            return p;
        }
        match parse_record(&buf[p..]) {
            Some(r) => {
                let len = r.len;
                visit(p, r);
                p += len;
            }
            None => p += 8,
        }
    }
    if last {
        buf.len()
    } else {
        p
    }
}

/// Builds a version 2 record, for tests and demos.
pub fn synthetic_record(file_ref: u64, parent_ref: u64, usn: u64, timestamp_filetime: u64, reason: u32, attributes: u32, name: &str) -> Vec<u8> {
    let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let len = (60 + units.len()).next_multiple_of(8);
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    r[4..6].copy_from_slice(&2u16.to_le_bytes());
    r[8..16].copy_from_slice(&file_ref.to_le_bytes());
    r[16..24].copy_from_slice(&parent_ref.to_le_bytes());
    r[24..32].copy_from_slice(&usn.to_le_bytes());
    r[32..40].copy_from_slice(&timestamp_filetime.to_le_bytes());
    r[40..44].copy_from_slice(&reason.to_le_bytes());
    r[52..56].copy_from_slice(&attributes.to_le_bytes());
    r[56..58].copy_from_slice(&(units.len() as u16).to_le_bytes());
    r[58..60].copy_from_slice(&60u16.to_le_bytes());
    r[60..60 + units.len()].copy_from_slice(&units);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 133_552_399_310_000_000;

    fn v3(name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let len = (76 + units.len()).next_multiple_of(8);
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        r[8..16].copy_from_slice(&(0x0003_0000_0000_0050u64).to_le_bytes());
        r[24..32].copy_from_slice(&(0x0001_0000_0000_0005u64).to_le_bytes());
        r[40..48].copy_from_slice(&4096u64.to_le_bytes());
        r[48..56].copy_from_slice(&T.to_le_bytes());
        r[56..60].copy_from_slice(&(reason::FILE_DELETE | reason::CLOSE).to_le_bytes());
        r[72..74].copy_from_slice(&(units.len() as u16).to_le_bytes());
        r[74..76].copy_from_slice(&76u16.to_le_bytes());
        r[76..76 + units.len()].copy_from_slice(&units);
        r
    }

    #[test]
    fn a_record_of_each_version_is_read() {
        let raw = synthetic_record(0x0002_0000_0000_002A, 0x0005_0000_0000_0010, 800, T, reason::FILE_CREATE | reason::CLOSE, 0x20, "evil.job");
        let r = parse_record(&raw).unwrap();
        assert_eq!((r.len, r.version, r.entry(), r.sequence(), r.parent_entry(), r.parent_sequence()), (raw.len(), 2, 42, 2, 16, 5));
        assert_eq!((r.usn, r.timestamp_filetime, r.name.as_str(), r.is_dir()), (800, T, "evil.job", false));
        assert_eq!(r.reason_names(), "FILE_CREATE|CLOSE");
        assert!(r.has(reason::FILE_CREATE) && !r.has(reason::FILE_DELETE));
        let raw = v3("Tâche.xml");
        let r = parse_record(&raw).unwrap();
        assert_eq!((r.version, r.entry(), r.sequence(), r.parent_entry(), r.usn, r.name.as_str()), (3, 0x50, 3, 5, 4096, "Tâche.xml"));
        assert_eq!(r.reason_names(), "FILE_DELETE|CLOSE");
    }

    #[test]
    fn what_does_not_agree_is_not_a_record() {
        let good = synthetic_record(42, 5, 0, T, reason::FILE_CREATE, 0, "a.txt");
        assert!(parse_record(&good).is_some());
        let broken = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut r = good.clone();
            f(&mut r);
            parse_record(&r)
        };
        assert!(broken(&|r| r[4] = 4).is_none(), "a version with no name");
        assert!(broken(&|r| r[6] = 1).is_none(), "a minor version");
        assert!(broken(&|r| r[0] += 8).is_none(), "a length the name does not need");
        assert!(broken(&|r| r[58] = 62).is_none(), "a name somewhere else");
        assert!(broken(&|r| r[32..40].copy_from_slice(&0u64.to_le_bytes())).is_none(), "no time");
        assert!(broken(&|r| r[40..44].copy_from_slice(&0u32.to_le_bytes())).is_none(), "no reason");
        assert!(broken(&|r| r[40..44].copy_from_slice(&0x0000_0008u32.to_le_bytes())).is_none(), "a reason no Windows gives");
        assert!(broken(&|r| r[60] = b'\\').is_none(), "a name with a separator");
        assert!(broken(&|r| r[60] = 1).is_none(), "a name with a control character");
        assert!(broken(&|r| *r.last_mut().unwrap() = 7).is_none(), "padding that is not zeros");
        assert!(parse_record(&good[..good.len() - 1]).is_none(), "cut short");
        assert!(parse_record(&[0u8; 64]).is_none());
        // a version 3 reference with a high half is of another file system
        let mut r = v3("x");
        r[16] = 1;
        assert!(parse_record(&r).is_none());
    }

    #[test]
    fn a_buffer_is_walked_past_zeros_and_garbage() {
        let a = synthetic_record(42, 5, 4096, T, reason::FILE_CREATE, 0, "first.bat");
        let b = synthetic_record(43, 5, 4096 + a.len() as u64, T + 1, reason::FILE_DELETE | reason::CLOSE, 0, "second.ps1");
        let c = v3("third.lnk");
        let mut buf = vec![0u8; 4096];
        buf.extend(&a);
        buf.extend(&b);
        buf.extend([0xAAu8; 40]);
        buf.extend(&c);
        buf.extend(vec![0u8; 24]);
        let mut seen = Vec::new();
        let end = scan(&buf, true, &mut |at, r| seen.push((at, r.name)));
        assert_eq!(end, buf.len());
        assert_eq!(seen, vec![(4096, "first.bat".to_string()), (4096 + a.len(), "second.ps1".to_string()), (4096 + a.len() + b.len() + 40, "third.lnk".to_string())]);
    }

    #[test]
    fn a_record_cut_by_the_end_of_a_read_is_left_for_the_next() {
        let a = synthetic_record(42, 5, 0, T, reason::FILE_CREATE, 0, "whole.exe");
        let b = synthetic_record(43, 5, 0, T, reason::FILE_CREATE, 0, "cut.exe");
        let mut journal = vec![0u8; 1024];
        journal.extend(&a);
        journal.extend(&b);
        journal.extend(vec![0u8; 2048]);
        // read in two parts, the first ending inside the second record
        let cut = 1024 + a.len() + 20;
        let mut seen = Vec::new();
        let kept = scan(&journal[..cut], false, &mut |_, r| seen.push(r.name));
        assert!(kept <= 1024, "nothing within a record's length of the end is decided yet");
        let mut rest = journal[kept..].to_vec();
        let end = scan(&rest, true, &mut |_, r| seen.push(r.name));
        assert_eq!(end, rest.len());
        rest.clear();
        assert_eq!(seen, vec!["whole.exe".to_string(), "cut.exe".to_string()]);
    }
}
