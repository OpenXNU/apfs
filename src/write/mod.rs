mod delete;
mod edit;
mod files;
mod node;
mod overlay;
mod records;
mod secrets;
mod snapshots;
mod space;
mod streams;
mod volumes;

use alloc::vec::Vec;

use crate::block::{ObjectType, PHYSICAL, finish, put_u64, seal, u32_at, u64_at};
use crate::crypto::{Xts, first_unit};
use crate::{Container, DeviceMut, Error, Result, Volume, omap};
use node::Order;
use space::{Run, Space};

pub use files::{Attributes, NewFile};
pub use overlay::Overlay;
pub use volumes::{NewSecret, NewVolume};

const RESERVED_BLOCKS: u64 = 64;
const KEPT_SHARE: u64 = 128;
const KEPT_BLOCKS: core::ops::RangeInclusive<u64> = 32..=512;
const MAX_DIRTY_BLOCKS: usize = 4096;
const WRITER: &[u8] = b"OpenXNU apfs 0.1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Container,
    Volume(usize),
}

struct VolumeState {
    oid: u64,
    data: Vec<u8>,
    map: Vec<u8>,
    dirty: bool,
}

const MAX_VOLUME_NAME: usize = 255;

pub struct Filesystem<D> {
    container: Container<Overlay<D>>,
    superblock: Vec<u8>,
    map: Vec<u8>,
    volumes: Vec<VolumeState>,
    space: Space,
    read_only: Option<Error>,
    xid: u64,
    now: u64,
    dirty: bool,
    failure: Option<Error>,
    stale: Vec<Run>,
}

fn load_space<D: DeviceMut>(container: &Container<Overlay<D>>, superblock: &[u8]) -> Result<Space> {
    if u64_at(superblock, 56)? != 0 {
        return Err(Error::ReadOnly);
    }
    if u64_at(superblock, 1248)? != 0 {
        return Err(Error::Unsupported("container that is being resized"));
    }
    Space::load(container, superblock)
}

impl<D: DeviceMut> Filesystem<D> {
    pub fn open(device: D) -> Result<Self> {
        let mut container = Container::open(Overlay::new(device))?;
        container
            .device
            .set_size(container.block_size, container.block_count);
        let superblock = container.latest_superblock()?;
        let map = container.read_object(u64_at(&superblock, 160)?, ObjectType::Omap)?;
        let mut volumes = Vec::new();
        for oid in container.volumes.iter().copied() {
            let found = omap::lookup(&container, container.omap_root, oid, container.xid)?;
            let found = found.ok_or(Error::Corrupt("volume is not mapped"))?;
            let data = container.read_object(found.block, ObjectType::Volume)?;
            let map = container.read_object(u64_at(&data, 128)?, ObjectType::Omap)?;
            volumes.push(VolumeState {
                oid,
                data,
                map,
                dirty: false,
            });
        }
        let (space, read_only) = match load_space(&container, &superblock) {
            Ok(space) => (space, None),
            Err(error) => (Space::default(), Some(error)),
        };
        let xid = u64_at(&superblock, 96)?;
        container.xid = xid;
        Ok(Self {
            container,
            superblock,
            map,
            volumes,
            space,
            read_only,
            xid,
            now: 0,
            dirty: false,
            failure: None,
            stale: Vec::new(),
        })
    }

    pub fn container(&self) -> &Container<Overlay<D>> {
        &self.container
    }

    pub fn volume(&self, index: usize) -> Result<Volume<'_, Overlay<D>>> {
        let state = self.state(index)?;
        let map_root = u64_at(&state.map, 48)?;
        Volume::parse(
            &self.container,
            &state.data,
            self.xid,
            Some(map_root),
            self.container.keys.get(&state.oid),
        )
    }

    fn key(&self, owner: Owner) -> Result<Option<&Xts>> {
        match owner {
            Owner::Container => Ok(None),
            Owner::Volume(index) => Ok(self.volume(index)?.key()),
        }
    }

    pub fn read_only(&self) -> Option<Error> {
        self.read_only
    }

    pub fn set_read_only(&mut self) {
        self.read_only = Some(Error::ReadOnly);
    }

    pub fn free_blocks(&self) -> u64 {
        let kept = RESERVED_BLOCKS + self.kept_blocks();
        self.space.available().saturating_sub(kept)
    }

    fn kept_blocks(&self) -> u64 {
        let share = self.container.block_count / KEPT_SHARE;
        share.clamp(*KEPT_BLOCKS.start(), *KEPT_BLOCKS.end())
    }

    pub fn failure(&self) -> Option<Error> {
        self.failure
    }

    pub fn has_changes(&self) -> bool {
        self.dirty
    }

    pub fn is_full(&self) -> bool {
        let dirty = self.container.device.dirty_blocks() + self.container.nodes.pending();
        self.space.is_crowded() || dirty > MAX_DIRTY_BLOCKS
    }

    fn begin_container(&mut self, now: u64, blocks: u64) -> Result<()> {
        if self.failure.is_some() {
            return Err(Error::Failed);
        }
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let need = blocks + RESERVED_BLOCKS;
        if self.space.available() < need {
            return Err(Error::NoSpace);
        }
        if self.is_full() || self.space.ready() < need {
            self.commit()?;
        }
        if self.space.ready() < need {
            return Err(Error::NoSpace);
        }
        self.now = now;
        Ok(())
    }

    fn begin(&mut self, volume: usize, now: u64, blocks: u64) -> Result<()> {
        self.check_writable(volume)?;
        self.begin_container(now, blocks + self.kept_blocks())
    }

    fn begin_small(&mut self, volume: usize, now: u64) -> Result<()> {
        self.check_writable(volume)?;
        self.begin_container(now, 0)
    }

    fn run<T>(&mut self, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.dirty = true;
        let result = change(self);
        self.failure = result.as_ref().err().copied();
        result
    }

    fn state(&self, volume: usize) -> Result<&VolumeState> {
        let state = self.volumes.get(volume);
        state.filter(|state| state.oid != 0).ok_or(Error::NotFound)
    }

    fn state_mut(&mut self, volume: usize) -> Result<&mut VolumeState> {
        let state = self.volumes.get_mut(volume).ok_or(Error::NotFound)?;
        state.dirty = true;
        Ok(state)
    }

    pub fn check_writable(&self, volume: usize) -> Result<()> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let volume = self.volume(volume)?;
        volume.check_supported()?;
        if volume.is_sealed() || !volume.is_write_supported() {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn allocate(&mut self, owner: Owner, want: u64) -> Result<Run> {
        let run = self.space.allocate(&self.container, self.xid, want)?;
        for block in run.0..run.0 + run.1 {
            self.container.nodes.forget(block);
        }
        self.count_blocks(owner, run.1, true)?;
        Ok(run)
    }

    fn free(&mut self, owner: Owner, run: Run) -> Result<()> {
        for block in run.0..run.0 + run.1 {
            self.container.device.forget(block);
            self.container.nodes.forget(block);
        }
        self.space.free(&self.container, self.xid, run)?;
        self.count_blocks(owner, run.1, false)
    }

    fn count_blocks(&mut self, owner: Owner, count: u64, added: bool) -> Result<()> {
        let Owner::Volume(index) = owner else {
            return Ok(());
        };
        let data = &mut self.state_mut(index)?.data;
        let (used, total) = (u64_at(data, 88)?, if added { 224 } else { 232 });
        let used = if added {
            used.checked_add(count)
        } else {
            used.checked_sub(count)
        };
        put_u64(data, 88, used.ok_or(Error::Corrupt("volume block count"))?)?;
        let sum = u64_at(data, total)?.wrapping_add(count);
        put_u64(data, total, sum)
    }

    fn put_object(
        &mut self,
        owner: Owner,
        old: u64,
        mut data: Vec<u8>,
        kind: ObjectType,
    ) -> Result<u64> {
        let block = if self.space.is_fresh(old) {
            old
        } else {
            let (block, _) = self.allocate(owner, 1)?;
            if old != 0 {
                self.free(owner, (old, 1))?;
            }
            block
        };
        finish(&mut data, block, self.xid, PHYSICAL | kind as u32, 0)?;
        self.container.device.put(block, data);
        Ok(block)
    }

    fn write_volume(&mut self, index: usize) -> Result<()> {
        let xid = self.xid;
        let now = self.now;
        let owner = Owner::Volume(index);
        let state = self.state(index)?;
        let (oid, map) = (state.oid, state.map.clone());
        let map_block = self.put_object(owner, u64_at(&state.data, 128)?, map, ObjectType::Omap)?;
        let state = self.state_mut(index)?;
        state.dirty = false;
        let data = &mut state.data;
        put_u64(data, 128, map_block)?;
        put_u64(data, 256, now)?;
        if u64_at(data, 312)? != xid {
            let clones = u64_at(data, 992)?;
            if clones != 0 && clones == u64_at(data, 360)? {
                put_u64(data, 992, xid)?;
            }
            if data.get(320..320 + WRITER.len()) != Some(WRITER) {
                data.copy_within(320..656, 368);
                data.get_mut(320..368).unwrap_or_default().fill(0);
                data.get_mut(320..320 + WRITER.len())
                    .ok_or(Error::Corrupt("volume superblock"))?
                    .copy_from_slice(WRITER);
            }
            put_u64(data, 352, now)?;
            put_u64(data, 360, xid)?;
        }
        finish(data, oid, xid, ObjectType::Volume as u32, 0)?;
        let copy = data.clone();
        let (block, _) = self.allocate(Owner::Container, 1)?;
        self.container.device.put(block, copy);
        self.assign(Owner::Container, oid, block)
    }

    pub fn commit(&mut self) -> Result<()> {
        if self.failure.is_some() {
            return Err(Error::Failed);
        }
        if !self.dirty {
            return Ok(());
        }
        let result = self.write_transaction().and_then(|()| self.wipe_stale());
        self.failure = result.as_ref().err().copied();
        result
    }

    fn write_transaction(&mut self) -> Result<()> {
        let xid = self.xid;
        for index in 0..self.volumes.len() {
            if self.volumes.get(index).is_some_and(|state| state.dirty) {
                self.write_volume(index)?;
            }
        }
        let map = self.map.clone();
        let old = u64_at(&self.superblock, 160)?;
        let block = self.put_object(Owner::Container, old, map, ObjectType::Omap)?;
        self.seal_nodes()?;
        let data = &mut self.superblock;
        put_u64(data, 160, block)?;
        put_u64(data, 96, xid + 1)?;
        self.space.commit(&mut self.container, data, xid)?;
        self.container.device.write_back()?;
        let device = &self.container.device;
        device.flush()?;
        finish(
            data,
            1,
            xid,
            crate::block::EPHEMERAL | ObjectType::Container as u32,
            0,
        )?;
        let (base, count) = (u64_at(data, 112)?, u32_at(data, 104)?);
        let slot = (u32_at(data, 136)? + u32_at(data, 140)? - 1) % count;
        device.write_through(base + u64::from(slot), data)?;
        device.flush()?;
        self.xid = xid + 1;
        self.container.xid = self.xid;
        self.dirty = false;
        Ok(())
    }

    fn seal_nodes(&mut self) -> Result<()> {
        for (block, pending) in self.container.nodes.take_pending() {
            let mut data = pending.node.data.clone();
            seal(&mut data)?;
            if let Some(oid) = pending.key {
                let key = self.container.keys.get(&oid).ok_or(Error::Locked)?;
                key.encrypt(first_unit(block, self.container.block_size), &mut data)?;
            }
            self.container.device.put(block, data);
        }
        Ok(())
    }

    pub fn close(&mut self) -> Result<()> {
        if self.read_only.is_some() {
            return Ok(());
        }
        self.commit()?;
        let device = &self.container.device;
        device.write_through(0, &self.superblock)?;
        device.flush()
    }

    fn next_oid(&mut self) -> Result<u64> {
        let oid = u64_at(&self.superblock, 88)?;
        put_u64(&mut self.superblock, 88, oid + 1)?;
        Ok(oid)
    }

    fn next_id(&mut self, volume: usize) -> Result<u64> {
        let data = &mut self.state_mut(volume)?.data;
        let id = u64_at(data, 176)?;
        put_u64(data, 176, id + 1)?;
        Ok(id)
    }

    fn add(&mut self, volume: usize, at: usize, delta: i64) -> Result<()> {
        let data = &mut self.state_mut(volume)?.data;
        let value = u64_at(data, at)?.checked_add_signed(delta);
        put_u64(data, at, value.ok_or(Error::Corrupt("volume counters"))?)
    }

    fn record_order(&self, volume: usize) -> Result<Order> {
        Ok(Order::Records {
            hashed: self.volume(volume)?.has_hashed_names(),
        })
    }
}
