use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::{Device, DeviceMut, ReadError, Result};

/// Keeps changed blocks in memory until the transaction is committed.
pub struct Overlay<D> {
    device: D,
    block_size: u64,
    dirty: RefCell<BTreeMap<u64, Vec<u8>>>,
}

impl<D> Overlay<D> {
    pub(super) fn new(device: D) -> Self {
        Self {
            device,
            block_size: 0,
            dirty: RefCell::default(),
        }
    }

    pub(super) fn set_block_size(&mut self, size: u32) {
        self.block_size = u64::from(size);
    }

    pub(super) fn put(&self, block: u64, data: Vec<u8>) {
        self.dirty.borrow_mut().insert(block, data);
    }

    pub(super) fn forget(&self, block: u64) {
        self.dirty.borrow_mut().remove(&block);
    }

    pub(super) fn dirty_blocks(&self) -> usize {
        self.dirty.borrow().len()
    }
}

impl<D: DeviceMut> Overlay<D> {
    pub(super) fn device(&self) -> &D {
        &self.device
    }

    pub(super) fn write_back(&self) -> Result<()> {
        let mut dirty = self.dirty.borrow_mut();
        for (block, data) in dirty.iter() {
            self.device.write_at(block * self.block_size, data)?;
        }
        dirty.clear();
        Ok(())
    }
}

impl<D: Device> Device for Overlay<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ReadError> {
        let dirty = self.dirty.borrow();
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
