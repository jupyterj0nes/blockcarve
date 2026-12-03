//! What a hive held before: the values and keys its transaction logs still carry and the
//! hive no longer has.
//!
//! A new-format log (`HvLE`, Windows 8.1 and later) is a file Windows writes from its
//! start again and again: each entry carries the pages of the hive that changed, and when
//! the log is started over, the entries of the round before stay where the new round has
//! not reached yet. Every one of them is authenticated by its two Marvin32 hashes, so an
//! entry that verifies is a page of the hive exactly as it was written once, whatever its
//! age. [`crate::hive_logs::log_entries`] finds them all.
//!
//! [`history`] puts them in order and reads them against the hive as it is now. The pages
//! of each entry are laid over a copy of the hive, oldest first, and the key and value
//! cells in those pages are compared with what the hive has at the same place today: a
//! value whose data was another, a value or a key that is gone and whose cell holds
//! something else. Each comes back with the sequence number of the last entry that had it.
//!
//! The copy is only as old as the pages the logs have: a page no entry carries is the page
//! of today. And the logs do not have every entry: between two that are there, others are
//! missing, and a page written in one of those is not known. So nothing is tied together
//! across a page that is not known as it was at that moment, which means a page carried by
//! an entry of the same unbroken run of sequence numbers. The data of a value is given
//! only when it is in the value cell itself or in such a page; the key a value belonged to
//! is named only when the list that ties them is in such a page, or when the hive of today
//! still gives that value to that same key. (Seen on a real SYSTEM hive before this rule:
//! a value read with the bytes its data cell came to hold many writes later.)

use std::collections::{HashMap, HashSet};

use crate::hive::{BASE_BLOCK_SIZE, HBIN_HEADER, HBIN_MAGIC};
use crate::hive_cells::{HiveImage, RawKey, RawValue, MAX_VALUES_PER_KEY};
use crate::hive_logs::{log_entries, LogEntry};

/// Entries read at most, the newest ones (each costs a walk of the whole hive).
pub const MAX_ENTRIES: usize = 256;
/// Values and keys returned at most.
pub const MAX_ITEMS: usize = 100_000;

/// What became of a value the logs still carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// The same value is in the hive today with other data.
    Changed,
    /// The cell holds something else today, or nothing: the value is gone.
    Gone,
}

/// A value as a log entry had it, which the hive of today does not have that way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastValue {
    /// Sequence number of the last entry that carried it.
    pub sequence: u32,
    pub fate: Fate,
    /// The value then (`data` is `None` when its data cell is in no page of the logs).
    pub value: RawValue,
    /// Path of the key it belonged to, when that is known (see the module's notes).
    pub key_path: Option<String>,
    /// Last write of that key, as the logs or the hive have it (FILETIME).
    pub key_timestamp: Option<u64>,
    /// The data the same value has today, for [`Fate::Changed`].
    pub now: Option<Vec<u8>>,
}

/// A key as a log entry had it, whose cell holds something else today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastKey {
    /// Sequence number of the last entry that carried it.
    pub sequence: u32,
    pub key: RawKey,
    /// Root-relative path, or [`crate::hive_cells::BROKEN_CHAIN_PREFIX`] and the reachable tail.
    pub path: String,
}

/// What [`history`] found.
#[derive(Debug, Clone, Default)]
pub struct History {
    /// Verified entries found in the logs, each sequence number once.
    pub entries: usize,
    /// Of those, the ones read (the newest [`MAX_ENTRIES`]).
    pub read: usize,
    /// Lowest and highest sequence number read.
    pub from_seq: u32,
    pub to_seq: u32,
    /// Sorted by key path, then name, then sequence.
    pub values: Vec<PastValue>,
    /// Sorted by path, then sequence.
    pub keys: Vec<PastKey>,
    /// More than [`MAX_ITEMS`] were found; the lists were cut.
    pub truncated: bool,
}

/// What a past value is known by: its cell, its name, its type and its data.
type ValueId = (u32, String, u32, Option<Vec<u8>>);

/// Pages known as they were, as sorted ranges of the hive bins.
#[derive(Default)]
struct Known {
    ranges: Vec<(usize, usize)>,
}

impl Known {
    fn add(&mut self, start: usize, end: usize) {
        self.ranges.push((start, end));
    }

    fn settle(&mut self) {
        self.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for &(s, e) in &self.ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.ranges = merged;
    }

    /// Is the whole of `start..end` in pages known as they were?
    fn covers(&self, start: usize, end: usize) -> bool {
        let i = self.ranges.partition_point(|&(s, _)| s <= start);
        i > 0 && end <= self.ranges[i - 1].1
    }
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Offsets of every cell of the hive bins of `bytes` that starts in one of `pages`
/// (sorted ranges), with the keys in use by offset and the key each value in use belongs
/// to (with the offset of the list that says so).
struct Walk {
    in_pages: Vec<u32>,
    keys: HashMap<u32, RawKey>,
    owner: HashMap<u32, (u32, u32)>,
}

fn walk(image: &HiveImage<'_>, pages: &[(usize, usize)]) -> Walk {
    let r = image.region();
    let mut out = Walk { in_pages: Vec::new(), keys: HashMap::new(), owner: HashMap::new() };
    let mut pos = 0usize;
    while pos + HBIN_HEADER <= r.len() {
        if &r[pos..pos + 4] != HBIN_MAGIC {
            pos += 4096;
            continue;
        }
        let size = u32_at(r, pos + 8) as usize;
        if size == 0 || !size.is_multiple_of(4096) || pos + size > r.len() {
            pos += 4096;
            continue;
        }
        let end = pos + size;
        let mut c = pos + HBIN_HEADER;
        while c + 8 <= end {
            let raw = i32::from_le_bytes([r[c], r[c + 1], r[c + 2], r[c + 3]]);
            let csize = raw.unsigned_abs() as usize;
            if csize < 8 || !csize.is_multiple_of(8) || c + csize > end {
                break;
            }
            let off = c as u32;
            let i = pages.partition_point(|&(s, _)| s <= c);
            if i > 0 && c < pages[i - 1].1 {
                out.in_pages.push(off);
            }
            if raw < 0 && &r[c + 4..c + 6] == b"nk" {
                if let Some(k) = image.parse_nk(off) {
                    out.keys.insert(off, k);
                }
            }
            c += csize;
        }
        pos = end;
    }
    for (off, k) in &out.keys {
        if k.values_count == 0 || k.values_count > MAX_VALUES_PER_KEY || k.values_list == 0xffff_ffff {
            continue;
        }
        let Some((true, list)) = image.cell(k.values_list) else { continue };
        for i in 0..k.values_count as usize {
            if (i + 1) * 4 > list.len() {
                break;
            }
            out.owner.insert(u32_at(list, i * 4), (*off, k.values_list));
        }
    }
    out
}

/// Where the data of the value cell at `off` is: `None` when it is in the cell itself,
/// else the range of the data cell in the hive bins.
fn data_range(image: &HiveImage<'_>, off: u32) -> Option<(usize, usize)> {
    let (_, p) = image.cell(off)?;
    if p.len() < 12 {
        return None;
    }
    let size = u32_at(p, 4);
    if size & 0x8000_0000 != 0 {
        return None;
    }
    let at = u32_at(p, 8) as usize;
    Some((at, at + 4 + (size & 0x7fff_ffff) as usize))
}

/// Reads the verified entries of `logs` against `current` (the hive as it is now, its
/// logs applied): the values and keys they carry that the hive no longer has that way.
/// `None` when `current` is not a hive. A panic inside the walk is caught and reported as
/// an empty history.
pub fn history(current: &[u8], logs: &[&[u8]]) -> Option<History> {
    HiveImage::new(current)?;
    Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| history_of(current, logs))).unwrap_or_default())
}

fn history_of(current: &[u8], logs: &[&[u8]]) -> History {
    let mut out = History::default();
    // every entry once, by its sequence number (the same entry may be in both logs)
    let mut by_seq: HashMap<u32, LogEntry> = HashMap::new();
    for log in logs {
        for e in log_entries(log) {
            by_seq.entry(e.sequence).or_insert(e);
        }
    }
    let mut entries: Vec<LogEntry> = by_seq.into_values().collect();
    entries.sort_by_key(|e| e.sequence);
    out.entries = entries.len();
    if entries.len() > MAX_ENTRIES {
        entries.drain(..entries.len() - MAX_ENTRIES);
    }
    out.read = entries.len();
    let (Some(first), Some(last)) = (entries.first(), entries.last()) else { return out };
    out.from_seq = first.sequence;
    out.to_seq = last.sequence;

    let now = HiveImage::new(current).expect("checked by the caller");
    let now_walk = walk(&now, &[]);
    let mut view = current.to_vec();
    let mut known = Known::default();
    // what was seen, by the cell and what it held: the last entry that had it is kept
    let mut values: HashMap<ValueId, PastValue> = HashMap::new();
    let mut keys: HashMap<(u32, String, u32), PastKey> = HashMap::new();

    let mut previous: Option<u32> = None;
    for entry in &entries {
        // an entry is missing before this one: what was known is no longer known to be so
        if previous.is_some_and(|p| p.wrapping_add(1) != entry.sequence) {
            known = Known::default();
        }
        previous = Some(entry.sequence);
        let mut pages: Vec<(usize, usize)> = Vec::with_capacity(entry.pages.len());
        for p in &entry.pages {
            let at = BASE_BLOCK_SIZE + p.offset_in_bins;
            let end = at + p.data.len();
            // (a page past the end of the hive of today is of a hive that was larger)
            if end > view.len() {
                continue;
            }
            view[at..end].copy_from_slice(&p.data);
            pages.push((p.offset_in_bins, p.offset_in_bins + p.data.len()));
            known.add(p.offset_in_bins, p.offset_in_bins + p.data.len());
        }
        pages.sort_unstable();
        known.settle();
        let Some(then) = HiveImage::new(&view) else { continue };
        let w = walk(&then, &pages);
        let mut seen: HashSet<u32> = HashSet::new();
        for &off in &w.in_pages {
            if !seen.insert(off) || values.len() + keys.len() >= MAX_ITEMS {
                out.truncated |= values.len() + keys.len() >= MAX_ITEMS;
                continue;
            }
            let Some((true, payload)) = then.cell(off) else { continue };
            if payload.len() < 2 {
                continue;
            }
            if &payload[..2] == b"nk" {
                let Some(k) = w.keys.get(&off) else { continue };
                // (the root of the hive is not a key that came and went)
                if k.is_root {
                    continue;
                }
                // still that key today: nothing to say
                if now_walk.keys.get(&off).is_some_and(|c| c.name == k.name && c.parent == k.parent) {
                    continue;
                }
                let path = then.resolve_path(k, &w.keys);
                keys.insert((off, k.name.clone(), k.parent), PastKey { sequence: entry.sequence, key: k.clone(), path });
            } else if &payload[..2] == b"vk" {
                let Some(mut v) = then.parse_vk(off) else { continue };
                // data in a cell of its own is believed only from a page known as it was
                if let Some((s, e)) = data_range(&then, off) {
                    if !known.covers(s, e) {
                        v.data = None;
                    }
                }
                let today = now.parse_vk(off).filter(|c| c.allocated && c.name == v.name);
                let fate = match &today {
                    Some(c) if c.data_type == v.data_type && c.data == v.data => continue,
                    // (the same value today, and what it held then is not in the logs)
                    Some(_) if v.data.is_none() => continue,
                    Some(_) => Fate::Changed,
                    None => Fate::Gone,
                };
                // the key it belonged to: said by a list known as it was, or by the hive of today
                let owner = w.owner.get(&off).filter(|(key, list)| known.covers(*list as usize, *list as usize + 8) || now_walk.owner.get(&off).is_some_and(|(k, _)| k == key)).and_then(|(key, _)| w.keys.get(key));
                let past = PastValue {
                    sequence: entry.sequence,
                    fate,
                    key_path: owner.map(|k| then.resolve_path(k, &w.keys)),
                    key_timestamp: owner.map(|k| k.timestamp_filetime),
                    now: today.and_then(|c| c.data),
                    value: v,
                };
                values.insert((off, past.value.name.clone(), past.value.data_type, past.value.data.clone()), past);
            }
        }
    }

    out.values = values.into_values().collect();
    out.values.sort_by(|a, b| a.key_path.cmp(&b.key_path).then(a.value.name.cmp(&b.value.name)).then(a.sequence.cmp(&b.sequence)).then(a.value.offset.cmp(&b.value.offset)));
    out.keys = keys.into_values().collect();
    out.keys.sort_by(|a, b| a.path.cmp(&b.path).then(a.sequence.cmp(&b.sequence)).then(a.key.offset.cmp(&b.key.offset)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive_cells::{REG_DWORD, REG_SZ};
    use crate::hive_logs::synthetic_log;

    const TS: u64 = 133_552_399_310_000_000;

    fn size_at(h: &mut [u8], off: usize, size: i32) {
        h[4096 + off..4096 + off + 4].copy_from_slice(&size.to_le_bytes());
    }

    fn nk_at(h: &mut [u8], off: usize, name: &str, parent: u32, vcount: u32, vlist: u32, root: bool) {
        size_at(h, off, -0x60);
        let p = 4096 + off + 4;
        h[p..p + 2].copy_from_slice(b"nk");
        let flags: u16 = 0x20 | if root { 0x04 } else { 0 };
        h[p + 2..p + 4].copy_from_slice(&flags.to_le_bytes());
        h[p + 4..p + 12].copy_from_slice(&TS.to_le_bytes());
        h[p + 0x10..p + 0x14].copy_from_slice(&parent.to_le_bytes());
        h[p + 0x24..p + 0x28].copy_from_slice(&vcount.to_le_bytes());
        h[p + 0x28..p + 0x2c].copy_from_slice(&vlist.to_le_bytes());
        h[p + 0x48..p + 0x4a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        h[p + 0x4c..p + 0x4c + name.len()].copy_from_slice(name.as_bytes());
    }

    fn vk_at(h: &mut [u8], off: usize, name: &str, dtype: u32, data_size: u32, data_field: u32) {
        size_at(h, off, -0x28);
        let p = 4096 + off + 4;
        h[p..p + 0x24].fill(0);
        h[p..p + 2].copy_from_slice(b"vk");
        h[p + 2..p + 4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        h[p + 4..p + 8].copy_from_slice(&data_size.to_le_bytes());
        h[p + 8..p + 12].copy_from_slice(&data_field.to_le_bytes());
        h[p + 12..p + 16].copy_from_slice(&dtype.to_le_bytes());
        h[p + 16..p + 18].copy_from_slice(&1u16.to_le_bytes());
        h[p + 0x14..p + 0x14 + name.len()].copy_from_slice(name.as_bytes());
    }

    fn sz(h: &mut [u8], off: usize, text: &str) -> u32 {
        let data: Vec<u8> = text.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
        size_at(h, off, -0x40);
        h[4096 + off + 4..4096 + off + 0x40].fill(0);
        h[4096 + off + 4..4096 + off + 4 + data.len()].copy_from_slice(&data);
        data.len() as u32
    }

    /// A hive of two bins of 4 KB. The first: ROOT\Run with its list of two values at
    /// 0x100 (`Updater` at 0x110 with its data at 0x140, `Count` at 0x180). The second
    /// bin holds a key of its own, `Other`.
    fn hive(updater: &str, count: u32, second: &dyn Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut h = vec![0u8; 4096 + 8192];
        h[0..4].copy_from_slice(b"regf");
        h[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        h[0x28..0x2c].copy_from_slice(&8192u32.to_le_bytes());
        for bin in [0usize, 4096] {
            h[4096 + bin..4096 + bin + 4].copy_from_slice(b"hbin");
            h[4096 + bin + 4..4096 + bin + 8].copy_from_slice(&(bin as u32).to_le_bytes());
            h[4096 + bin + 8..4096 + bin + 12].copy_from_slice(&4096u32.to_le_bytes());
        }
        nk_at(&mut h, 0x20, "ROOT", 0, 0, 0xffff_ffff, true);
        nk_at(&mut h, 0x80, "Run", 0x20, 2, 0x100, false);
        size_at(&mut h, 0xE0, 0x20);
        size_at(&mut h, 0x138, 8);
        size_at(&mut h, 0x100, -0x10);
        h[4096 + 0x104..4096 + 0x108].copy_from_slice(&0x110u32.to_le_bytes());
        h[4096 + 0x108..4096 + 0x10c].copy_from_slice(&0x180u32.to_le_bytes());
        let len = sz(&mut h, 0x140, updater);
        vk_at(&mut h, 0x110, "Updater", REG_SZ, len, 0x140);
        vk_at(&mut h, 0x180, "Count", REG_DWORD, 0x8000_0004, count);
        size_at(&mut h, 0x1a8, 4096 - 0x1a8);
        nk_at(&mut h, 0x1020, "Other", 0x20, 0, 0xffff_ffff, false);
        size_at(&mut h, 0x1080, 4096 - 0x80);
        second(&mut h);
        h
    }

    fn page(h: &[u8], bin: usize) -> (usize, Vec<u8>) {
        (bin, h[4096 + bin..4096 + bin + 4096].to_vec())
    }

    #[test]
    fn a_value_that_was_another_and_a_key_that_is_gone_come_back() {
        // then: Updater ran evil.exe, Count was 1, and the second bin had the key `Dropper`
        let then = hive(r"C:\evil.exe", 1, &|h| nk_at(h, 0x1020, "Dropper", 0x80, 0, 0xffff_ffff, false));
        let middle = hive(r"C:\good.exe", 2, &|_| {});
        let now = hive(r"C:\good.exe", 3, &|_| {});
        let log = synthetic_log(&[(7, vec![page(&then, 0), page(&then, 4096)]), (8, vec![page(&middle, 0)])]);
        let h = history(&now, &[&log]).unwrap();
        assert_eq!((h.entries, h.read, h.from_seq, h.to_seq), (2, 2, 7, 8));
        type Said = (String, Option<String>, Option<u64>, u32, Fate);
        let said: Vec<Said> = h.values.iter().map(|v| (v.value.name.clone(), v.value.text(), v.value.number(), v.sequence, v.fate)).collect();
        assert_eq!(
            said,
            vec![
                ("Count".into(), None, Some(1), 7, Fate::Changed),
                ("Count".into(), None, Some(2), 8, Fate::Changed),
                ("Updater".into(), Some(r"C:\evil.exe".into()), None, 7, Fate::Changed),
            ]
        );
        assert!(h.values.iter().all(|v| v.key_path.as_deref() == Some("Run") && v.key_timestamp == Some(TS)));
        let evil = &h.values[2];
        let today: Vec<u16> = evil.now.as_ref().unwrap().chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
        assert_eq!(String::from_utf16_lossy(&today), r"C:\good.exe");
        assert_eq!(h.keys.len(), 1);
        assert_eq!((h.keys[0].path.as_str(), h.keys[0].sequence), ("Run\\Dropper", 7));
        assert!(!h.truncated);
    }

    #[test]
    fn nothing_is_said_of_what_is_the_same_today() {
        let now = hive(r"C:\good.exe", 3, &|_| {});
        let log = synthetic_log(&[(4, vec![page(&now, 0), page(&now, 4096)])]);
        let h = history(&now, &[&log, &log]).unwrap();
        assert_eq!((h.entries, h.read), (1, 1), "the same entry in two logs is one");
        assert!(h.values.is_empty() && h.keys.is_empty());
        assert!(history(&[0u8; 64], &[&log]).is_none(), "not a hive");
        let h = history(&now, &[]).unwrap();
        assert_eq!((h.entries, h.values.len()), (0, 0));
        let h = history(&now, &[&[0u8; 2048][..]]).unwrap();
        assert_eq!(h.entries, 0, "a log with no entry that verifies");
    }

    /// The value cell is in a page of the log and its data cell is not: the data of then
    /// is not known, and what the cell holds today is not given in its place.
    #[test]
    fn data_in_a_page_the_logs_do_not_have_is_not_believed() {
        // `Far` lives in the second bin and keeps its data in the first
        let build = |text: &str, bin2: bool| {
            hive(r"C:\good.exe", 3, &|h| {
                size_at(h, 0x1a8, 0x58);
                let len = sz(h, 0x200, text);
                size_at(h, 0x240, 4096 - 0x240);
                if bin2 {
                    vk_at(h, 0x1080, "Far", REG_SZ, len, 0x200);
                    size_at(h, 0x10a8, 4096 - 0xa8);
                }
            })
        };
        let then = build(r"C:\then.exe", true);
        // today the value is gone and its data cell holds another text
        let now = build(r"C:\other.exe", false);
        let log = synthetic_log(&[(5, vec![page(&then, 4096)])]);
        let h = history(&now, &[&log]).unwrap();
        assert_eq!(h.values.len(), 1);
        let far = &h.values[0];
        assert_eq!((far.value.name.as_str(), far.fate, far.sequence), ("Far", Fate::Gone, 5));
        assert_eq!(far.value.data, None, "its data page is not in the log");
        assert_eq!(far.key_path, None, "no list says whose it was");
        // with the page of the data in the same entry, the data is the one of then
        let log = synthetic_log(&[(5, vec![page(&then, 0), page(&then, 4096)])]);
        let h = history(&now, &[&log]).unwrap();
        let far = h.values.iter().find(|v| v.value.name == "Far").unwrap();
        assert_eq!(far.value.text().as_deref(), Some(r"C:\then.exe"));
    }

    /// The page of the data is in an entry, the page of the value in a later one, and the
    /// entries between them are not in the log: the data is not believed.
    #[test]
    fn an_entry_missing_in_between_breaks_what_is_known() {
        let build = |text: &str, bin2: bool| {
            hive(r"C:\good.exe", 3, &|h| {
                size_at(h, 0x1a8, 0x58);
                let len = sz(h, 0x200, text);
                size_at(h, 0x240, 4096 - 0x240);
                if bin2 {
                    vk_at(h, 0x1080, "Far", REG_SZ, len, 0x200);
                    size_at(h, 0x10a8, 4096 - 0xa8);
                }
            })
        };
        let then = build(r"C:\then.exe", true);
        let now = build(r"C:\other.exe", false);
        let far = |log: &[u8]| history(&now, &[log]).unwrap().values.into_iter().find(|v| v.value.name == "Far").unwrap();
        // one after the other: the data page is known as it was when the value was written
        let together = synthetic_log(&[(5, vec![page(&then, 0)]), (6, vec![page(&then, 4096)])]);
        assert_eq!(far(&together).value.text().as_deref(), Some(r"C:\then.exe"));
        // three writes apart: it may have been written in between
        let apart = synthetic_log(&[(5, vec![page(&then, 0)]), (9, vec![page(&then, 4096)])]);
        let v = far(&apart);
        assert_eq!((v.value.data.clone(), v.fate, v.sequence), (None, Fate::Gone, 9));
    }

    #[test]
    fn only_the_newest_entries_are_read_and_pages_past_the_hive_are_passed_over() {
        let now = hive(r"C:\good.exe", 3, &|_| {});
        let entries: Vec<crate::hive_logs::SyntheticEntry> = (0..MAX_ENTRIES as u32 + 10).map(|i| (100 + i, vec![(8192usize, vec![0u8; 4096])])).collect();
        let log = synthetic_log(&entries);
        let h = history(&now, &[&log]).unwrap();
        assert_eq!((h.entries, h.read), (MAX_ENTRIES + 10, MAX_ENTRIES));
        assert_eq!((h.from_seq, h.to_seq), (110, 100 + MAX_ENTRIES as u32 + 9));
        assert!(h.values.is_empty() && h.keys.is_empty());
    }
}
