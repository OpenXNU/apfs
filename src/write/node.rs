use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block::{put_u16, put_u32, put_u64, u32_at, u64_at, zeroed};
use crate::tree::{DATA, INFO, NO_OFFSET, NODE_FIXED, NODE_LEAF, NODE_ROOT, Shape};
use crate::volume::RecordKey;
use crate::{Error, Result};

const TABLE_STEP: usize = 64;
const HASH: u32 = !0x3ff;

pub(super) type Record<'a> = (&'a [u8], &'a [u8]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    Pairs,
    Snapshots,
    Records { hashed: bool },
}

impl Order {
    pub fn compare(self, left: &[u8], right: &[u8]) -> Result<Ordering> {
        let head = (u64_at(left, 0)?, u64_at(right, 0)?);
        if self == Self::Snapshots {
            return Ok(head.0.cmp(&head.1));
        }
        if self == Self::Pairs {
            return Ok((head.0, u64_at(left, 8)?).cmp(&(head.1, u64_at(right, 8)?)));
        }
        // The kind sits above the number, which has to be compared first.

        let order = (head.0 << 4).cmp(&(head.1 << 4)).then(head.0.cmp(&head.1));
        if order != Ordering::Equal {
            return Ok(order);
        }

        Ok(match (head.0 >> 60) as u8 {
            RecordKey::EXTENT | RecordKey::SIBLING | RecordKey::FILE_INFO => {
                u64_at(left, 8)?.cmp(&u64_at(right, 8)?)
            }
            RecordKey::DIR_ENTRY if self == (Self::Records { hashed: true }) => {
                let hashes = (u32_at(left, 8)? & HASH, u32_at(right, 8)? & HASH);
                hashes
                    .0
                    .cmp(&hashes.1)
                    .then_with(|| left.get(12..).cmp(&right.get(12..)))
            }
            RecordKey::DIR_ENTRY | RecordKey::XATTR | RecordKey::SNAPSHOT_NAME => {
                left.get(10..).cmp(&right.get(10..))
            }
            _ => Ordering::Equal,
        })
    }
}

pub(super) struct Layout {
    pub block: usize,
    pub shape: Shape,
    pub level: u16,
    pub root: bool,
}

impl Layout {
    fn fixed(&self) -> bool {
        self.shape.key_size != 0 && (self.level > 0 || self.shape.val_size != 0)
    }

    fn area(&self) -> usize {
        self.block - DATA - if self.root { INFO } else { 0 }
    }

    fn table(&self, count: usize) -> usize {
        if self.fixed() {
            let val = if self.level > 0 {
                8
            } else {
                self.shape.val_size
            };
            let most = self.area() / (self.shape.key_size + val + 4);
            (most * 4).next_multiple_of(TABLE_STEP)
        } else {
            (count.max(1) * 8).next_multiple_of(TABLE_STEP)
        }
    }

    pub fn fits(&self, records: &[Record<'_>]) -> bool {
        let used: usize = records.iter().map(|(key, val)| key.len() + val.len()).sum();
        let table = self.table(records.len());
        used + table <= self.area() && (!self.fixed() || records.len() * 4 <= table)
    }

    /// Number of leading records for the next node when they do not all fit in one.
    pub fn split(&self, records: &[Record<'_>], appended: bool) -> Result<usize> {
        let head = |count: usize| records.get(..count).unwrap_or_default();
        let size = |(key, val): &Record<'_>| key.len() + val.len() + 8;
        let total: usize = records.iter().map(size).sum();
        let mut count = if appended {
            records.len() - 1
        } else {
            let mut sum = 0;
            records
                .iter()
                .take_while(|record| {
                    sum += size(record);
                    sum <= total / 2
                })
                .count()
                .max(1)
        };
        while count > 0 && !self.fits(head(count)) {
            count -= 1;
        }
        if count == 0 {
            return Err(Error::Corrupt("record is too large"));
        }
        Ok(count)
    }

    /// Everything but the object header and the tree information of a root.
    pub fn encode(&self, records: &[Record<'_>]) -> Result<Vec<u8>> {
        const FULL: Error = Error::Corrupt("tree node overflow");
        let mut data = zeroed(self.block)?;
        let table = self.table(records.len());
        let keys = DATA + table;
        let end = DATA + self.area();
        let (mut key_at, mut val_at) = (keys, end);
        for (index, (key, val)) in records.iter().enumerate() {
            let val_start = val_at.checked_sub(val.len()).ok_or(FULL)?;
            if key_at + key.len() > val_start {
                return Err(FULL);
            }
            let slot = data.get_mut(key_at..key_at + key.len()).ok_or(FULL)?;
            slot.copy_from_slice(key);
            let slot = data.get_mut(val_start..val_at).ok_or(FULL)?;
            slot.copy_from_slice(val);
            let (key_off, val_off) = ((key_at - keys) as u16, (end - val_start) as u16);
            if self.fixed() {
                let val_off = if val.is_empty() { NO_OFFSET } else { val_off };
                put_u16(&mut data, DATA + index * 4, key_off)?;
                put_u16(&mut data, DATA + index * 4 + 2, val_off)?;
            } else {
                put_u16(&mut data, DATA + index * 8, key_off)?;
                put_u16(&mut data, DATA + index * 8 + 2, key.len() as u16)?;
                put_u16(&mut data, DATA + index * 8 + 4, val_off)?;
                put_u16(&mut data, DATA + index * 8 + 6, val.len() as u16)?;
            }
            key_at += key.len();
            val_at = val_start;
        }
        let flags = if self.root { NODE_ROOT } else { 0 }
            | if self.level == 0 { NODE_LEAF } else { 0 }
            | if self.fixed() { NODE_FIXED } else { 0 };
        put_u16(&mut data, 32, flags)?;
        put_u16(&mut data, 34, self.level)?;
        put_u32(&mut data, 36, records.len() as u32)?;
        put_u16(&mut data, 42, table as u16)?;
        put_u16(&mut data, 44, (key_at - keys) as u16)?;
        put_u16(&mut data, 46, (val_at - key_at) as u16)?;
        put_u16(&mut data, 48, NO_OFFSET)?;
        put_u16(&mut data, 52, NO_OFFSET)?;
        Ok(data)
    }
}

#[derive(Default)]
pub(super) struct Change {
    pub keys: i64,
    pub nodes: i64,
    pub longest_key: u32,
    pub longest_val: u32,
}

/// Copies the tree information of the old root and applies the change.
pub(super) fn put_info(data: &mut [u8], old: &[u8], change: &Change) -> Result<()> {
    let at = data.len().saturating_sub(INFO);
    let info = old
        .get(old.len().saturating_sub(INFO)..)
        .unwrap_or_default();
    data.get_mut(at..)
        .ok_or(Error::Corrupt("tree information"))?
        .copy_from_slice(info);
    let longest = (u32_at(data, at + 16)?, u32_at(data, at + 20)?);
    put_u32(data, at + 16, longest.0.max(change.longest_key))?;
    put_u32(data, at + 20, longest.1.max(change.longest_val))?;
    let counts = (u64_at(data, at + 24)?, u64_at(data, at + 32)?);
    put_u64(data, at + 24, counts.0.wrapping_add_signed(change.keys))?;
    put_u64(data, at + 32, counts.1.wrapping_add_signed(change.nodes))
}

pub(super) fn new_info(block: usize, flags: u32, key: u32, val: u32) -> Result<Vec<u8>> {
    let mut info = zeroed(INFO)?;
    for (at, value) in [flags, block as u32, key, val, key, val]
        .into_iter()
        .enumerate()
    {
        put_u32(&mut info, at * 4, value)?;
    }
    put_u64(&mut info, 32, 1)?;
    Ok(info)
}
