use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::block::{ObjectType, array_at, u16_at, u32_at, u64_at, zeroed};
use crate::tree::Key;
use crate::volume::RecordKey;
use crate::{Device, Error, Result, Volume, omap};

const BROKEN: u32 = 0x1;
const SHA256: u32 = 1;
const DATA_HASH: u8 = 1;

pub(crate) type Hash = [u8; 32];

pub(crate) fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealReport {
    pub nodes: u64,
    pub segments: u64,
    /// Inodes whose data does not match, in ascending order.
    pub damaged: Vec<u64>,
}

struct Segment {
    id: u64,
    offset: u64,
    blocks: u16,
    hash: Hash,
}

fn segment(key: &[u8], val: &[u8]) -> Result<Option<Segment>> {
    let RecordKey { id, kind, .. } = RecordKey::parse(key)?;
    if kind != RecordKey::FILE_INFO {
        return Ok(None);
    }
    let info = u64_at(key, 8)?;
    if (info >> 56) as u8 != DATA_HASH || val.get(2) != Some(&32) {
        return Err(Error::Unsupported("file hash"));
    }
    Ok(Some(Segment {
        id,
        offset: info & (u64::MAX >> 8),
        blocks: u16_at(val, 0)?,
        hash: array_at(val, 3)?,
    }))
}

impl<D: Device> Volume<'_, D> {
    pub(crate) fn root_hash(&self) -> Result<Hash> {
        if !self.is_sealed() {
            return Err(Error::Unsupported("volume is not sealed"));
        }
        let found = omap::lookup(self.container, self.omap_root, self.integrity, self.xid)?
            .ok_or(Error::Corrupt("integrity object is not mapped"))?;
        let data = self
            .container
            .read_object(found.block, ObjectType::Integrity)?;
        if u32_at(&data, 36)? & BROKEN != 0 {
            return Err(Error::Corrupt("broken seal"));
        }
        if u32_at(&data, 40)? != SHA256 {
            return Err(Error::Unsupported("seal hash"));
        }
        array_at(&data, u32_at(&data, 44)? as usize)
    }

    /// Checks every tree node and all file data against the seal.
    pub fn check_seal(&self) -> Result<SealReport> {
        let mut report = SealReport::default();
        let mut segments = 0;
        let mut damaged = Vec::new();
        let mut buf = Vec::new();
        report.nodes = self.records()?.verify(&self.root_hash()?, |key, val| {
            let Some(segment) = segment(key, val)? else {
                return Ok(());
            };
            segments += 1;
            let len = usize::from(segment.blocks) * self.container.block_size() as usize;
            if buf.len() != len {
                buf = zeroed(len)?;
            }
            self.read_stream(segment.id, u64::MAX, segment.offset, &mut buf)?;
            if hash(&buf) != segment.hash && damaged.last() != Some(&segment.id) {
                damaged.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
                damaged.push(segment.id);
            }
            Ok(())
        })?;
        report.segments = segments;
        report.damaged = damaged;
        Ok(report)
    }
}
