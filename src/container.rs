use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::block::{ObjectType, array_at, checksum_valid, has_type, u32_at, u64_at, zeroed};
use crate::crypto::Xts;
use crate::{Device, Error, Result, Volume, keybag, omap};

const MAGIC: [u8; 4] = *b"NXSB";
const INCOMPAT_V2: u64 = 0x2;
const MAX_CHECKPOINTS: u32 = 1 << 16;
const MAX_VOLUMES: usize = 100;
const NOT_CONTIGUOUS: u32 = 0x8000_0000;

pub struct Container<D> {
    pub(crate) device: D,
    pub(crate) block_size: u32,
    pub(crate) block_count: u64,
    pub(crate) xid: u64,
    pub(crate) omap_root: u64,
    pub(crate) volumes: Vec<u64>,
    pub(crate) keys: BTreeMap<u64, Xts>,
    pub(crate) keybag: (u64, u64),
    uuid: [u8; 16],
}

impl<D: Device> Container<D> {
    pub fn open(device: D) -> Result<Self> {
        let mut head = [0; 64];
        device.read_at(0, &mut head)?;
        if array_at(&head, 32)? != MAGIC {
            return Err(Error::NotApfs);
        }
        let block_size = u32_at(&head, 36)?;
        let block_count = u64_at(&head, 40)?;
        if !block_size.is_power_of_two() || !(4096..=65536).contains(&block_size) {
            return Err(Error::Corrupt("block size"));
        }
        if block_count == 0 || block_count > i64::MAX as u64 / u64::from(block_size) {
            return Err(Error::Corrupt("block count"));
        }
        let mut container = Self {
            device,
            block_size,
            block_count,
            xid: 0,
            omap_root: 0,
            volumes: Vec::new(),
            keys: BTreeMap::new(),
            keybag: (0, 0),
            uuid: [0; 16],
        };
        let block = container.latest_superblock()?;
        if u64_at(&block, 64)? != INCOMPAT_V2 {
            return Err(Error::Unsupported("container features"));
        }
        container.xid = u64_at(&block, 16)?;
        container.uuid = array_at(&block, 72)?;
        container.keybag = (u64_at(&block, 1296)?, u64_at(&block, 1304)?);
        let slots = u32_at(&block, 180)? as usize;
        if slots > MAX_VOLUMES {
            return Err(Error::Corrupt("volume count"));
        }
        container
            .volumes
            .try_reserve_exact(slots)
            .map_err(|_| Error::OutOfMemory)?;
        for slot in 0..slots {
            let oid = u64_at(&block, 184 + slot * 8)?;
            if oid != 0 {
                container.volumes.push(oid);
            }
        }
        container.omap_root = omap::root(&container, u64_at(&block, 160)?)?;
        Ok(container)
    }

    fn superblock_valid(&self, block: &[u8]) -> bool {
        array_at(block, 32) == Ok(MAGIC)
            && u32_at(block, 36) == Ok(self.block_size)
            && u64_at(block, 40) == Ok(self.block_count)
            && has_type(block, ObjectType::Container)
            && checksum_valid(block)
    }

    pub(crate) fn latest_superblock(&self) -> Result<Vec<u8>> {
        // A power loss can leave this copy half written. It is only needed for the place of the
        // checkpoints, which never changes and which the checkpoint has to confirm.
        let first = self.read_block(0)?;
        let blocks = u32_at(&first, 104)?;
        let base = u64_at(&first, 112)?;
        if blocks & NOT_CONTIGUOUS != 0 {
            return Err(Error::Unsupported("scattered checkpoint area"));
        }
        let end = base
            .checked_add(u64::from(blocks))
            .filter(|end| *end <= self.block_count && blocks <= MAX_CHECKPOINTS)
            .ok_or(Error::Corrupt("checkpoint area"))?;
        let mut best: Option<(u64, Vec<u8>)> = None;
        for index in base..end {
            let block = self.read_block(index)?;
            if !self.superblock_valid(&block) || block.get(104..120) != first.get(104..120) {
                continue;
            }
            let xid = u64_at(&block, 16)?;
            if best.as_ref().is_none_or(|(newest, _)| xid > *newest) {
                best = Some((xid, block));
            }
        }
        best.map(|(_, block)| block)
            .ok_or(Error::Corrupt("no valid checkpoint"))
    }

    pub fn volume(&self, index: usize) -> Result<Volume<'_, D>> {
        let oid = *self.volumes.get(index).ok_or(Error::NotFound)?;
        let found = omap::lookup(self, self.omap_root, oid, self.xid)?
            .ok_or(Error::Corrupt("volume is not mapped"))?;
        Volume::load(self, found.block, self.xid, None, self.keys.get(&oid))
    }

    /// Makes an encrypted volume readable with a user's password or the recovery key.
    pub fn unlock(&mut self, index: usize, secret: &[u8]) -> Result<()> {
        let volume = self.volume(index)?;
        if !volume.is_encrypted() {
            return Ok(());
        }
        volume.check_features()?;
        let key = keybag::unlock(self, volume.uuid(), None, secret)?;
        let oid = *self.volumes.get(index).ok_or(Error::NotFound)?;
        self.keys.insert(oid, key);
        Ok(())
    }

    pub(crate) fn read_block(&self, block: u64) -> Result<Vec<u8>> {
        let mut buf = zeroed(self.block_size as usize)?;
        self.read_bytes(block, 0, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn read_object(&self, block: u64, want: ObjectType) -> Result<Vec<u8>> {
        let data = self.read_block(block)?;
        if !checksum_valid(&data) || !has_type(&data, want) {
            return Err(Error::Corrupt("object checksum or type"));
        }
        Ok(data)
    }

    pub(crate) fn read_bytes(&self, block: u64, skip: u64, buf: &mut [u8]) -> Result<()> {
        let size = u64::from(self.block_size);
        let start = block.checked_mul(size).and_then(|at| at.checked_add(skip));
        let end = start.and_then(|at| at.checked_add(buf.len() as u64));
        match (start, end) {
            (Some(start), Some(end)) if end <= self.block_count * size => {
                Ok(self.device.read_at(start, buf)?)
            }
            _ => Err(Error::Corrupt("block out of range")),
        }
    }
}

impl<D> Container<D> {
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    pub fn transaction(&self) -> u64 {
        self.xid
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }
}
