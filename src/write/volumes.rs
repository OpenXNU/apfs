use alloc::vec::Vec;

use super::edit::{Edit, Target};
use super::node::Order;
use super::records::{EntryRecord, InodeRecord, entry_key, key, named_key};
use super::{Filesystem, Owner, VolumeState, WRITER};
use crate::block::{
    ObjectType, PHYSICAL, finish, put, put_u16, put_u32, put_u64, u32_at, u64_at, zeroed,
};
use crate::volume::RecordKey;
use crate::{DeviceMut, Error, ROOT_INODE, Result};

const PRIVATE_DIR: u64 = 3;
const FIRST_FREE_ID: u64 = 16;
const TREE: u32 = ObjectType::TreeRoot as u32;
const HARDLINK_MAP: u64 = 0x2;
const VOLUME_GROUP: u64 = 0x10;
const MAX_VOLUME_NAME: usize = 255;
const SNAPSHOT_NAMES: u64 = u64::MAX >> 4;

pub struct NewVolume<'a> {
    pub name: &'a str,
    pub role: u16,
    pub uuid: [u8; 16],
    pub group: [u8; 16],
    pub case_sensitive: bool,
}

impl<D: DeviceMut> Filesystem<D> {
    /// Adds a volume and returns its index.
    pub fn create_volume(&mut self, new: &NewVolume<'_>, now: u64) -> Result<usize> {
        self.begin_container(now, 16)?;
        if new.name.is_empty() || new.name.len() > MAX_VOLUME_NAME || new.name.contains('\0') {
            return Err(Error::InvalidName);
        }
        let slots = u32_at(&self.superblock, 180)? as usize;
        let taken = |slot: &usize| u64_at(&self.superblock, 184 + slot * 8) == Ok(0);
        let slot = (0..slots).find(taken).ok_or(Error::NoSpace)?;
        self.run(|fs| fs.build_volume(new, slot, now))
    }

    fn build_volume(&mut self, new: &NewVolume<'_>, slot: usize, now: u64) -> Result<usize> {
        let block = self.container.block_size as usize;
        let mut map = zeroed(block)?;
        put_u32(&mut map, 40, PHYSICAL | TREE)?;
        put_u32(&mut map, 44, PHYSICAL | TREE)?;
        let mut data = zeroed(block)?;
        put(&mut data, 32, *b"APSB")?;
        put_u32(&mut data, 36, slot as u32)?;
        let grouped = new.group != [0; 16];
        let features = HARDLINK_MAP | if grouped { VOLUME_GROUP } else { 0 };
        put_u64(&mut data, 40, features)?;
        put_u64(&mut data, 56, if new.case_sensitive { 8 } else { 1 })?;
        for (at, value) in [(96, 5), (104, 6), (112, 1)] {
            put_u16(&mut data, at, value)?;
        }
        put_u32(&mut data, 116, TREE)?;
        put_u32(&mut data, 120, PHYSICAL | TREE)?;
        put_u32(&mut data, 124, PHYSICAL | TREE)?;
        put_u64(&mut data, 176, FIRST_FREE_ID)?;
        put(&mut data, 240, new.uuid)?;
        put_u64(&mut data, 264, 1)?;
        data.get_mut(272..272 + WRITER.len())
            .ok_or(Error::Failed)?
            .copy_from_slice(WRITER);
        put_u64(&mut data, 304, now)?;
        put_u64(&mut data, 312, self.xid)?;
        data.get_mut(704..704 + new.name.len())
            .ok_or(Error::Failed)?
            .copy_from_slice(new.name.as_bytes());
        put_u32(&mut data, 960, 3)?;
        put_u16(&mut data, 964, new.role)?;
        put(&mut data, 1008, new.group)?;

        let oid = self.next_oid()?;
        let index = self.volumes.len();
        self.volumes.push(VolumeState {
            oid,
            data,
            map,
            dirty: true,
        });
        let owner = Owner::Volume(index);
        let mut target = Target {
            root: 0,
            physical: true,
            owner,
            order: Order::Pairs,
            subtype: ObjectType::Omap,
        };
        let root = self.new_tree(&target)?;
        put_u64(&mut self.state_mut(index)?.map, 48, root)?;
        for (at, subtype) in [
            (136, ObjectType::Records),
            (144, ObjectType::ExtentRefs),
            (152, ObjectType::SnapshotMeta),
        ] {
            target.subtype = subtype;
            target.physical = subtype != ObjectType::Records;
            let root = self.new_tree(&target)?;
            put_u64(&mut self.state_mut(index)?.data, at, root)?;
        }
        for (id, name) in [(ROOT_INODE, "root"), (PRIVATE_DIR, "private-dir")] {
            let inode = InodeRecord::new(id, 1, name, 0o40755, now)?;
            let entry = entry_key(1, name, true, !new.case_sensitive)?;
            self.edit_records(
                index,
                &key(id, RecordKey::INODE),
                Edit::Insert(&inode.encode()),
            )?;
            let val = EntryRecord::new(id, now, 0o40755).encode();
            self.edit_records(index, &entry, Edit::Insert(&val))?;
        }
        put_u64(&mut self.superblock, 184 + slot * 8, oid)?;
        self.container.volumes.push(oid);
        Ok(index)
    }

    /// Keeps the current state of a volume under a name. Commits at once.
    pub fn create_snapshot(&mut self, volume: usize, name: &str, now: u64) -> Result<u64> {
        self.begin(volume, now, 16)?;
        if name.is_empty() || name.len() > MAX_VOLUME_NAME || name.contains('\0') {
            return Err(Error::InvalidName);
        }
        let name_key = named_key(SNAPSHOT_NAMES, RecordKey::SNAPSHOT_NAME, name);
        if self
            .find(&self.snapshot_tree(volume)?, &name_key)?
            .is_some()
        {
            return Err(Error::Exists);
        }
        self.run(|fs| fs.build_snapshot(volume, name, &name_key))?;
        let xid = self.xid;
        self.commit()?;
        Ok(xid)
    }

    fn snapshot_tree(&self, volume: usize) -> Result<Target> {
        Ok(Target {
            root: u64_at(&self.state(volume)?.data, 152)?,
            physical: true,
            owner: Owner::Volume(volume),
            order: Order::Records { hashed: false },
            subtype: ObjectType::SnapshotMeta,
        })
    }

    fn edit_snapshots(&mut self, volume: usize, key: &[u8], edit: Edit<'_>) -> Result<()> {
        let target = self.snapshot_tree(volume)?;
        let root = self.edit(&target, key, edit)?;
        put_u64(&mut self.state_mut(volume)?.data, 152, root)
    }

    fn build_snapshot(&mut self, volume: usize, name: &str, name_key: &[u8]) -> Result<()> {
        let (xid, now) = (self.xid, self.now);
        let owner = Owner::Volume(volume);
        let inode = self.next_id(volume)?;
        let state = self.state(volume)?;
        let references = u64_at(&state.data, 144)?;
        let mut copy = state.data.clone();
        for at in [128, 144, 152] {
            put_u64(&mut copy, at, 0)?;
        }
        let (block, _) = self.allocate(Owner::Container, 1)?;
        let mut val: Vec<u8> = [references, block, now, now, inode]
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        val.extend((PHYSICAL | TREE).to_le_bytes());
        val.extend(0u32.to_le_bytes());
        val.extend((name.len() as u16 + 1).to_le_bytes());
        val.extend(name.as_bytes());
        val.push(0);
        let info = key(xid, RecordKey::SNAPSHOT);
        self.edit_snapshots(volume, &info, Edit::Insert(&val))?;
        self.edit_snapshots(volume, name_key, Edit::Insert(&xid.to_le_bytes()))?;

        let mut target = self.references(volume)?;
        target.root = self.new_tree(&target)?;
        put_u64(&mut self.state_mut(volume)?.data, 144, target.root)?;

        let map = &self.state(volume)?.map;
        let count = u32_at(map, 36)?;
        let mut target = Target {
            root: u64_at(map, 56)?,
            physical: true,
            owner,
            order: Order::Snapshots,
            subtype: ObjectType::OmapSnapshot,
        };
        if target.root == 0 {
            target.root = self.new_tree(&target)?;
        }
        let root = self.edit(&target, &xid.to_le_bytes(), Edit::Insert(&[0; 16]))?;
        let map = &mut self.state_mut(volume)?.map;
        put_u64(map, 56, root)?;
        put_u32(map, 36, count + 1)?;
        put_u64(map, 64, xid)?;
        self.add(volume, 216, 1)?;
        finish(
            &mut copy,
            block,
            xid,
            PHYSICAL | ObjectType::Volume as u32,
            0,
        )?;
        self.container.device.put(block, copy);
        Ok(())
    }
}
