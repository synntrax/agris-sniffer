//! Gathering results (lumbering, sap, mining, foraging, butchering, …). The server sends one
//! message per gather listing everything picked up, minigame multiplier included. Unlike combat
//! loot it never carries the `85 fa 57 45` marker, so it's parsed by its message instead.
//!
//! Layout seen on 2026-12-03 (Fir/Ash/Maple/Birch Sap, timber, apples, Bear Meat, Pork):
//! `len: u16 LE`, `0x00`, type `d6 0b`, `01 00 fc ff ff`, record count `n: u8` (byte 10),
//! `00 01 01 ..`, then `n` records 224 bytes apart from byte 16, each opening with
//! `item_id: u32 LE, qty: u64 LE`; `len == 14 + 224 * n`.
//!
//! Like `LootOffsetTracker`, the layout isn't trusted blindly: the count position, first
//! record and record size are re-learned from the data if a game update moves them (see
//! `GatherTracker`). The message type itself stays fixed: the same item record is used by
//! inventory and storage listings, and counting those would turn opening the warehouse into loot.

use crate::parser::LootHit;
use crate::tracker::LootOffsetTracker;

/// Message type; the header starts `TYPE_AT` bytes before it (`len u16`, `0x00`).
pub const GATHER_TYPE: [u8; 2] = [0xd6, 0x0b];
pub const TYPE_AT: usize = 3;
/// Constant bytes after the type in every capture; a hint, not required.
const HINT: [u8; 5] = [0x01, 0x00, 0xfc, 0xff, 0xff];
/// More records than one gather ever gives (a capture had 8).
pub const MAX_RECORDS: usize = 64;
/// Record sizes and header sizes considered when re-learning the layout.
const STRIDES: std::ops::RangeInclusive<usize> = 64..=1024;
const COUNT_SEARCH: std::ops::Range<usize> = 5..32;
const FIRST_SEARCH: std::ops::Range<usize> = 5..96;
/// Bytes of a record that are read: item id and quantity.
const RECORD_HEAD: usize = 12;
/// Largest message waited for: anything claiming more isn't a gather.
pub const MAX_LEN: usize = 64 * 1024 - 1;
/// Item ids and quantities a real record can hold (`Unknown` items are still bounded).
const MAX_ITEM_ID: u32 = 10_000_000;
const MAX_QTY: u64 = 100_000;
/// Agreeing messages needed before a re-learned layout replaces the current one.
const ADOPT_AFTER: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatherLayout {
    pub count_at: usize,
    pub first: usize,
    pub stride: usize,
}

impl GatherLayout {
    pub const SEEN: Self = Self { count_at: 10, first: 16, stride: 224 };

    fn record(&self, m: &[u8], r: usize) -> Option<(u32, u64)> {
        let o = self.first + self.stride * r;
        let item = u32::from_le_bytes(m.get(o..o + 4)?.try_into().ok()?);
        let qty = u64::from_le_bytes(m.get(o + 4..o + RECORD_HEAD)?.try_into().ok()?);
        Some((item, qty))
    }

    /// The record count if `m` (one whole message) is built this way: the length fits the
    /// count (the last record may be cut short), and every record holds a plausible item.
    fn fits(&self, m: &[u8]) -> Option<usize> {
        let n = *m.get(self.count_at)? as usize;
        if n == 0 || n > MAX_RECORDS || self.first <= self.count_at {
            return None;
        }
        let last = self.first + self.stride * (n - 1);
        if m.len() < last + RECORD_HEAD || m.len() > self.first + self.stride * n {
            return None;
        }
        (0..n)
            .all(|r| self.record(m, r).is_some_and(|(id, q)| (1..=MAX_ITEM_ID).contains(&id) && (1..=MAX_QTY).contains(&q)))
            .then_some(n)
    }

    fn known(&self, m: &[u8], n: usize, tracker: &LootOffsetTracker) -> usize {
        (0..n).filter(|&r| self.record(m, r).is_some_and(|(id, q)| u32::try_from(q).is_ok_and(|q| tracker.is_known(id, q)))).count()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gather {
    /// The header looks right but the message hasn't fully arrived yet.
    NeedMore,
    /// Not a gather message (the type bytes occurred by chance, or it can't be read).
    Invalid,
    /// Every record (known items and new ones alike), and the message length to skip past it.
    Hits(Vec<LootHit>, usize),
}

/// The gather layout in use, re-learned from the data when messages stop fitting it.
pub struct GatherTracker {
    pub layout: GatherLayout,
    /// The layout was learned from this game's data (not just the built-in default), so a
    /// well-formed message is read even with no known item and no usual constant bytes.
    learned: bool,
    candidate: Option<(GatherLayout, u32)>,
    /// Times the layout was replaced (diagnostics).
    pub relearned: u32,
}

impl Default for GatherTracker {
    fn default() -> Self {
        Self { layout: GatherLayout::SEEN, learned: false, candidate: None, relearned: 0 }
    }
}

impl GatherTracker {
    /// Parse a gather message whose header starts at `buf[0]` (the type at `TYPE_AT`).
    pub fn parse(&mut self, buf: &[u8], tracker: &LootOffsetTracker) -> Gather {
        if buf.len() < TYPE_AT + GATHER_TYPE.len() + 1 {
            return Gather::NeedMore;
        }
        if buf[2] != 0 || buf[TYPE_AT..TYPE_AT + 2] != GATHER_TYPE {
            return Gather::Invalid;
        }
        let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if !(TYPE_AT + 2 + RECORD_HEAD..=MAX_LEN).contains(&len) {
            return Gather::Invalid;
        }
        if buf.len() < len {
            return Gather::NeedMore;
        }
        let m = &buf[..len];
        let hinted = m.get(TYPE_AT + 2..TYPE_AT + 2 + HINT.len()) == Some(&HINT[..]);

        // The current layout: fine if a record is a known item, or the message has the usual
        // constant bytes (a gather of only new items, e.g. Birch Sap before it was listed).
        if let Some(n) = self.layout.fits(m)
            && (hinted || self.learned || self.layout.known(m, n, tracker) > 0)
        {
            self.candidate = None;
            return Gather::Hits(self.hits(self.layout, m, n), len);
        }
        // Otherwise look for the layout that explains it, using the known items in it.
        let Some((layout, n)) = Self::learn(m, tracker) else {
            return Gather::Invalid;
        };
        let seen = match self.candidate {
            Some((c, k)) if c == layout => k + 1,
            _ => 1,
        };
        if seen >= ADOPT_AFTER {
            self.layout = layout;
            self.learned = true;
            self.candidate = None;
            self.relearned += 1;
        } else {
            self.candidate = Some((layout, seen));
        }
        Gather::Hits(self.hits(layout, m, n), len)
    }

    fn hits(&self, layout: GatherLayout, m: &[u8], n: usize) -> Vec<LootHit> {
        (0..n)
            .filter_map(|r| layout.record(m, r))
            .map(|(item_id, qty)| LootHit { item_id, qty: qty as u32 })
            .collect()
    }

    /// The layout under which `m` is a well-formed list with the most known items (at least one).
    fn learn(m: &[u8], tracker: &LootOffsetTracker) -> Option<(GatherLayout, usize)> {
        // Where known items sit: the first record and the record size follow from these.
        let known: Vec<usize> = (FIRST_SEARCH.start..m.len().saturating_sub(RECORD_HEAD - 1))
            .filter(|&o| {
                let id = u32::from_le_bytes(m[o..o + 4].try_into().unwrap());
                let q = u64::from_le_bytes(m[o + 4..o + 12].try_into().unwrap());
                u32::try_from(q).is_ok_and(|q| tracker.is_known(id, q))
            })
            .collect();
        let mut best: Option<(usize, GatherLayout, usize)> = None;
        for count_at in COUNT_SEARCH {
            let Some(&n) = m.get(count_at) else { break };
            let n = n as usize;
            if n == 0 || n > MAX_RECORDS {
                continue;
            }
            for &p in &known {
                // p is record k for some k < n: try each, with the record sizes the length allows.
                for k in 0..n {
                    for stride in Self::strides(m.len(), n) {
                        let Some(first) = p.checked_sub(stride * k) else { continue };
                        if !FIRST_SEARCH.contains(&first) {
                            continue;
                        }
                        let layout = GatherLayout { count_at, first, stride };
                        if layout.fits(m) == Some(n) {
                            let score = layout.known(m, n, tracker);
                            if score > 0 && best.is_none_or(|(s, _, _)| score > s) {
                                best = Some((score, layout, n));
                            }
                        }
                    }
                }
            }
        }
        best.map(|(_, layout, n)| (layout, n))
    }

    /// Record sizes for which `n` records fit a message of `len` bytes.
    fn strides(len: usize, n: usize) -> Vec<usize> {
        if n == 1 {
            return vec![GatherLayout::SEEN.stride]; // any size fits one record
        }
        STRIDES.filter(|s| len <= FIRST_SEARCH.end + s * n && len >= s * (n - 1) + RECORD_HEAD).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIR_SAP: u32 = 5009;
    const FAIRY_POWDER: u32 = 5651;

    /// A real message: Fir Sap 200 from the sap minigame, plus Fairy Powder 20 and an item
    /// that isn't in the list (821371, 80).
    pub(crate) fn fir_sap_message() -> Vec<u8> {
        let hex = include_str!("testdata_gather_fir_sap.hex").trim();
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn tracker() -> LootOffsetTracker {
        LootOffsetTracker::new([FIR_SAP, FAIRY_POWDER].into_iter().collect())
    }

    fn hit(item_id: u32, qty: u32) -> LootHit {
        LootHit { item_id, qty }
    }

    /// `n` records of `stride` bytes from `first`, count at `count_at`, framed as a gather.
    fn build(count_at: usize, first: usize, stride: usize, recs: &[(u32, u64)], hint: bool) -> Vec<u8> {
        let len = first + stride * recs.len() - 2;
        let mut m = vec![0u8; len];
        m[..2].copy_from_slice(&(len as u16).to_le_bytes());
        m[TYPE_AT..TYPE_AT + 2].copy_from_slice(&GATHER_TYPE);
        if hint {
            m[5..10].copy_from_slice(&HINT);
        }
        m[count_at] = recs.len() as u8;
        for (r, &(id, q)) in recs.iter().enumerate() {
            let o = first + stride * r;
            m[o..o + 4].copy_from_slice(&id.to_le_bytes());
            m[o + 4..o + 12].copy_from_slice(&q.to_le_bytes());
            m[o + 12..o + 20].fill(0xff); // the record's other fields
        }
        m
    }

    #[test]
    fn reads_every_record_of_a_real_message() {
        let m = fir_sap_message();
        assert_eq!(m.len(), 686);
        let want = vec![hit(FIR_SAP, 200), hit(FAIRY_POWDER, 20), hit(821371, 80)];
        assert_eq!(GatherTracker::default().parse(&m, &tracker()), Gather::Hits(want, 686));
    }

    #[test]
    fn new_items_are_reported_too() {
        // Birch Sap (5004) wasn't on the item list; its gathers came with a known side drop.
        let m = build(10, 16, 224, &[(5004, 15), (FAIRY_POWDER, 2), (5004, 3)], false);
        let want = vec![hit(5004, 15), hit(FAIRY_POWDER, 2), hit(5004, 3)];
        assert_eq!(GatherTracker::default().parse(&m, &tracker()).hits(), want);
        // Only new items, but with the usual constant bytes: still a gather.
        let m = build(10, 16, 224, &[(5004, 20)], true);
        assert_eq!(GatherTracker::default().parse(&m, &tracker()).hits(), vec![hit(5004, 20)]);
    }

    #[test]
    fn waits_for_the_whole_message() {
        let m = fir_sap_message();
        for cut in [3, 6, 100, 685] {
            assert_eq!(GatherTracker::default().parse(&m[..cut], &tracker()), Gather::NeedMore, "cut at {cut}");
        }
    }

    #[test]
    fn rejects_lookalikes() {
        let mut g = GatherTracker::default();
        let mut m = fir_sap_message();
        m[2] = 1; // not a message header
        assert_eq!(g.parse(&m, &tracker()), Gather::Invalid);
        // The type bytes inside random data: no plausible records, no known items.
        let mut junk = vec![0xabu8; 300];
        junk[..2].copy_from_slice(&300u16.to_le_bytes());
        junk[2] = 0;
        junk[3..5].copy_from_slice(&GATHER_TYPE);
        assert_eq!(g.parse(&junk, &tracker()), Gather::Invalid);
        assert_eq!(g.layout, GatherLayout::SEEN, "junk doesn't move the layout");
    }

    #[test]
    fn a_moved_layout_is_learned_and_adopted() {
        // A game update adds 8 header bytes and 32 bytes to each record.
        let recs = [(FIR_SAP, 25), (FAIRY_POWDER, 2), (5004, 4)];
        let m = build(18, 24, 256, &recs, false);
        let mut g = GatherTracker::default();
        let want = vec![hit(FIR_SAP, 25), hit(FAIRY_POWDER, 2), hit(5004, 4)];
        assert_eq!(g.parse(&m, &tracker()).hits(), want, "read right away");
        assert_eq!(g.layout, GatherLayout::SEEN, "not adopted after one message");
        assert_eq!(g.parse(&m, &tracker()).hits(), want);
        assert_eq!(g.layout, GatherLayout { count_at: 18, first: 24, stride: 256 });
        // From then on, a gather of only a new item (no known record, no hint) is still read.
        let m = build(18, 24, 256, &[(5004, 20)], false);
        assert_eq!(g.parse(&m, &tracker()).hits(), vec![hit(5004, 20)]);
    }

    #[test]
    fn a_shifted_header_still_reads() {
        for (count_at, first) in [(6, 12), (14, 20), (20, 40), (10, 80)] {
            let m = build(count_at, first, 224, &[(FAIRY_POWDER, 3), (FIR_SAP, 12)], false);
            let got = GatherTracker::default().parse(&m, &tracker()).hits();
            assert_eq!(got, vec![hit(FAIRY_POWDER, 3), hit(FIR_SAP, 12)], "count at {count_at}, first at {first}");
        }
    }

    impl Gather {
        fn hits(self) -> Vec<LootHit> {
            match self {
                Gather::Hits(h, _) => h,
                other => panic!("expected hits, got {other:?}"),
            }
        }
    }
}
