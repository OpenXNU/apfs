use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::{Device, DeviceMut, Error, ReadError, Result};

const OUTSIDE: Error = Error::Corrupt("block address");

pub struct Overlay<D> {
    device: D,
    block_size: u64,
    block_count: u64,
    dirty: BTreeMap<u64, Vec<u8>>,
}

impl<D> Overlay<D> {
    pub(super) fn new(device: D) -> Self {
        Self {
            device,
            block_size: 0,
            block_count: 0,
            dirty: BTreeMap::new(),
        }
    }

    pub(super) fn set_size(&mut self, block_size: u32, block_count: u64) {
        self.block_size = u64::from(block_size);
        self.block_count = block_count;
    }

    pub(super) fn put(&mut self, block: u64, data: Vec<u8>) {
        self.dirty.insert(block, data);
    }

    pub(super) fn forget(&mut self, block: u64) {
        self.dirty.remove(&block);
    }

    pub(super) fn dirty_blocks(&self) -> usize {
        self.dirty.len()
    }
}

impl<D: DeviceMut> Overlay<D> {
    pub(super) fn write_through(&self, block: u64, data: &[u8]) -> Result<()> {
        let blocks = (data.len() as u64).div_ceil(self.block_size);
        let end = block.checked_add(blocks);
        if end.is_none_or(|end| end > self.block_count) {
            return Err(OUTSIDE);
        }
        Ok(self.device.write_at(block * self.block_size, data)?)
    }

    pub(super) fn flush(&self) -> Result<()> {
        Ok(self.device.flush()?)
    }

    pub(super) fn write_back(&mut self) -> Result<()> {
        const MAX_RUN_BYTES: usize = 256 * 1024;
        match self.dirty.last_key_value() {
            None => return Ok(()),
            Some((last, _)) if *last >= self.block_count => return Err(OUTSIDE),
            Some(_) => {}
        }
        let mut coalesced: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cur_start: u64 = 0;
        let mut cur_next: u64 = 0;
        let mut cur_buf: Vec<u8> = Vec::new();
        for (&block, data) in &self.dirty {
            if !cur_buf.is_empty()
                && block == cur_next
                && cur_buf.len() + data.len() <= MAX_RUN_BYTES
            {
                cur_buf.extend_from_slice(data);
                cur_next += 1;
            } else {
                if !cur_buf.is_empty() {
                    coalesced.push((cur_start * self.block_size, cur_buf));
                }
                cur_start = block;
                cur_next = block + 1;
                cur_buf = data.clone();
            }
        }
        if !cur_buf.is_empty() {
            coalesced.push((cur_start * self.block_size, cur_buf));
        }
        let slices: Vec<(u64, &[u8])> = coalesced
            .iter()
            .map(|(off, buf)| (*off, buf.as_slice()))
            .collect();
        self.device.write_runs(&slices)?;
        self.dirty.clear();
        Ok(())
    }
}

impl<D: Device> Device for Overlay<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ReadError> {
        let dirty = &self.dirty;
        if dirty.is_empty() {
            return self.device.read_at(offset, buf);
        }
        let size = self.block_size;
        let mut at = offset;
        let mut rest = buf;
        while !rest.is_empty() {
            let skip = at % size;
            let found = dirty.range(at / size..).next();
            let (len, source) = match found {
                Some((block, data)) if *block == at / size => (size - skip, Some(data)),
                Some((block, _)) => (block * size - at, None),
                None => (u64::MAX, None),
            };
            let len = usize::try_from(len).unwrap_or(usize::MAX).min(rest.len());
            let (part, tail) = rest.split_at_mut_checked(len).ok_or(ReadError)?;
            match source {
                Some(data) => part.copy_from_slice(
                    data.get(skip as usize..)
                        .and_then(|data| data.get(..len))
                        .ok_or(ReadError)?,
                ),
                None => self.device.read_at(at, part)?,
            }
            at += len as u64;
            rest = tail;
        }
        Ok(())
    }
}
