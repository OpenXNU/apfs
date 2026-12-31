use alloc::string::String;
use alloc::vec::Vec;

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadError;

impl From<ReadError> for Error {
    fn from(_: ReadError) -> Self {
        Self::Read
    }
}

pub trait Device {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ReadError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteError;

impl From<WriteError> for Error {
    fn from(_: WriteError) -> Self {
        Self::Write
    }
}

pub trait DeviceMut: Device {
    fn write_at(&self, offset: u64, data: &[u8]) -> core::result::Result<(), WriteError>;
    fn flush(&self) -> core::result::Result<(), WriteError>;

    fn write_runs(&self, runs: &[(u64, &[u8])]) -> core::result::Result<(), WriteError> {
        for &(offset, data) in runs {
            self.write_at(offset, data)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectType {
    Container = 0x01,
    TreeRoot = 0x02,
    TreeNode = 0x03,
    Space = 0x05,
    ChunkInfo = 0x07,
    FreeQueue = 0x09,
    Omap = 0x0b,
    CheckpointMap = 0x0c,
    Volume = 0x0d,
    Records = 0x0e,
    ExtentRefs = 0x0f,
    SnapshotMeta = 0x10,
    OmapSnapshot = 0x13,
    Integrity = 0x1e,
}

pub(crate) const PHYSICAL: u32 = 0x4000_0000;
pub(crate) const EPHEMERAL: u32 = 0x8000_0000;
pub(crate) const ENCRYPTED: u32 = 0x1000_0000;
const STORAGE_MASK: u32 = 0xc000_0000;

pub(crate) fn is_physical(object_type: u32) -> bool {
    object_type & STORAGE_MASK == PHYSICAL
}

pub(crate) fn array_at<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N]> {
    data.get(at..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or(Error::Corrupt("truncated record"))
}

pub(crate) fn u16_at(data: &[u8], at: usize) -> Result<u16> {
    array_at(data, at).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    array_at(data, at).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(data: &[u8], at: usize) -> Result<u64> {
    array_at(data, at).map(u64::from_le_bytes)
}

pub(crate) fn zeroed(len: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| Error::OutOfMemory)?;
    buf.resize(len, 0);
    Ok(buf)
}

pub(crate) fn owned_str(bytes: &[u8]) -> Result<String> {
    let text = core::str::from_utf8(bytes).map_err(|_| Error::Corrupt("name is not UTF-8"))?;
    let mut out = String::new();
    out.try_reserve_exact(text.len())
        .map_err(|_| Error::OutOfMemory)?;
    out.push_str(text);
    Ok(out)
}

pub(crate) fn terminated(bytes: &[u8]) -> Result<&[u8]> {
    match bytes.split_last() {
        Some((0, name)) if !name.is_empty() && !name.contains(&0) => Ok(name),
        _ => Err(Error::Corrupt("bad name")),
    }
}

pub(crate) fn put<const N: usize>(data: &mut [u8], at: usize, value: [u8; N]) -> Result<()> {
    let place = data.get_mut(at..).and_then(|tail| tail.first_chunk_mut());
    *place.ok_or(Error::Corrupt("truncated record"))? = value;
    Ok(())
}

pub(crate) fn put_u16(data: &mut [u8], at: usize, value: u16) -> Result<()> {
    put(data, at, value.to_le_bytes())
}

pub(crate) fn put_u32(data: &mut [u8], at: usize, value: u32) -> Result<()> {
    put(data, at, value.to_le_bytes())
}

pub(crate) fn put_u64(data: &mut [u8], at: usize, value: u64) -> Result<()> {
    put(data, at, value.to_le_bytes())
}

pub(crate) fn finish(data: &mut [u8], oid: u64, xid: u64, kind: u32, subtype: u32) -> Result<()> {
    put_header(data, oid, xid, kind, subtype)?;
    seal(data)
}

pub(crate) fn put_header(
    data: &mut [u8],
    oid: u64,
    xid: u64,
    kind: u32,
    subtype: u32,
) -> Result<()> {
    put_u64(data, 8, oid)?;
    put_u64(data, 16, xid)?;
    put_u32(data, 24, kind)?;
    put_u32(data, 28, subtype)
}

pub(crate) fn seal(data: &mut [u8]) -> Result<()> {
    let sum = checksum(data.get(8..).unwrap_or_default());
    put_u64(data, 0, sum)
}

fn checksum(body: &[u8]) -> u64 {
    const MOD: u64 = 0xffff_ffff;
    let (lo, hi) = body.chunks(1 << 16).fold((0, 0), |(lo, hi), part| {
        let (lo, hi) = part
            .as_chunks::<4>()
            .0
            .iter()
            .fold((lo, hi), |(lo, hi), word| {
                let lo = lo + u64::from(u32::from_le_bytes(*word));
                (lo, hi + lo)
            });
        (lo % MOD, hi % MOD)
    });
    let first = MOD - (lo + hi) % MOD;
    let second = MOD - (lo + first) % MOD;
    second << 32 | first
}

pub(crate) fn checksum_valid(block: &[u8]) -> bool {
    block
        .split_first_chunk::<8>()
        .is_some_and(|(stored, body)| u64::from_le_bytes(*stored) == checksum(body))
}

pub(crate) fn has_type(block: &[u8], want: ObjectType) -> bool {
    u32_at(block, 24).is_ok_and(|raw| raw & 0xffff == want as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_detects_changes() {
        let mut block = [0u8; 4096];
        block[100] = 7;
        block[4095] = 9;
        assert!(!checksum_valid(&block));
        let words = |b: &[u8]| -> Vec<u64> {
            b[8..]
                .chunks(4)
                .map(|w| u64::from(u32::from_le_bytes(w.try_into().unwrap())))
                .collect()
        };
        let m = 0xffff_ffffu64;
        let w = words(&block);
        let lo = w.iter().sum::<u64>() % m;
        let hi = w
            .iter()
            .rev()
            .enumerate()
            .map(|(i, v)| (i as u64 + 1) * v)
            .sum::<u64>()
            % m;
        let first = m - (lo + hi) % m;
        let second = m - (lo + first) % m;
        block[..8].copy_from_slice(&(second << 32 | first).to_le_bytes());
        assert!(checksum_valid(&block));
        block[2000] ^= 1;
        assert!(!checksum_valid(&block));
    }

    #[test]
    fn reads_past_the_end_fail() {
        assert!(u64_at(&[0; 8], 0).is_ok());
        assert!(u64_at(&[0; 8], 1).is_err());
        assert!(u16_at(&[0; 8], usize::MAX).is_err());
    }

    #[test]
    fn names_need_a_terminator() {
        assert_eq!(terminated(b"a\0"), Ok(&b"a"[..]));
        assert!(terminated(b"a").is_err());
        assert!(terminated(b"\0").is_err());
        assert!(terminated(b"a\0b\0").is_err());
    }
}
