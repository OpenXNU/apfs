use alloc::vec::Vec;

use super::edit::{Edit, Target, pair};
use super::node::Order;
use super::records::{key, named_key};
use super::streams::Reference;
use super::{Filesystem, MAX_VOLUME_NAME, Owner};
use crate::block::{ObjectType, PHYSICAL, finish, put_u32, put_u64, u32_at, u64_at};
use crate::omap::{DELETED, OmapKey};
use crate::tree::{Key, MAX_DEPTH};
use crate::volume::RecordKey;
use crate::{DeviceMut, Error, Result};

const TREE: u32 = ObjectType::TreeRoot as u32;
const NAMES: u64 = u64::MAX >> 4;

/// A version of an object that only the deleted snapshot used.
struct Unused {
    key: OmapKey,
    block: Option<u64>,
}

struct Version {
    xid: u64,
    block: u64,
    deleted: bool,
}

/// Versions of one object that no snapshot in `kept` and not the current state can see.
fn unused_versions(oid: u64, versions: &[Version], kept: &[u64], unused: &mut Vec<Unused>) {
    let mut older = false;
    for (index, version) in versions.iter().enumerate() {
        let next = versions.get(index + 1).map(|next| next.xid);
        let seen = next.is_none_or(|next| {
            let first = kept.partition_point(|xid| *xid < version.xid);
            kept.get(first).is_some_and(|xid| *xid < next)
        });
        if seen && (older || !version.deleted) {
            older = !version.deleted;
            continue;
        }
        unused.push(Unused {
            key: OmapKey {
                oid,
                xid: version.xid,
            },
            block: (!version.deleted).then_some(version.block),
        });
    }
}

impl<D: DeviceMut> Filesystem<D> {
    /// Keeps the current state of a volume under a name. Commits at once.
    pub fn create_snapshot(&mut self, volume: usize, name: &str, now: u64) -> Result<u64> {
        self.begin(volume, now, 16)?;
        if name.is_empty() || name.len() > MAX_VOLUME_NAME || name.contains('\0') {
            return Err(Error::InvalidName);
        }
        let name_key = named_key(NAMES, RecordKey::SNAPSHOT_NAME, name);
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

    fn snapshot_versions(&self, volume: usize) -> Result<Target> {
        Ok(Target {
            root: u64_at(&self.state(volume)?.map, 56)?,
            physical: true,
            owner: Owner::Volume(volume),
            order: Order::Snapshots,
            subtype: ObjectType::OmapSnapshot,
        })
    }

    fn edit_snapshots(&mut self, volume: usize, key: &[u8], edit: Edit<'_>) -> Result<()> {
        let target = self.snapshot_tree(volume)?;
        let root = self.edit(&target, key, edit)?;
        put_u64(&mut self.state_mut(volume)?.data, 152, root)
    }

    fn build_snapshot(&mut self, volume: usize, name: &str, name_key: &[u8]) -> Result<()> {
        let (xid, now) = (self.xid, self.now);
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
        let mut target = self.snapshot_versions(volume)?;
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

    /// Deletes a snapshot and frees what only it was using.
    pub fn delete_snapshot(&mut self, volume: usize, name: &str, now: u64) -> Result<()> {
        self.begin(volume, now, 16)?;
        let name_key = named_key(NAMES, RecordKey::SNAPSHOT_NAME, name);
        let xid = self.find(&self.snapshot_tree(volume)?, &name_key)?;
        let xid = u64_at(&xid.ok_or(Error::NotFound)?, 0)?;
        let mut kept = Vec::new();
        for snapshot in self.volume(volume)?.snapshots()? {
            kept.push(snapshot?.transaction);
        }
        kept.retain(|other| *other != xid);
        self.run(|fs| {
            fs.merge_references(volume, xid, &kept)?;
            fs.drop_versions(volume, &kept)?;
            fs.drop_snapshot_records(volume, xid, &name_key, &kept)
        })
    }

    fn drop_versions(&mut self, volume: usize, kept: &[u64]) -> Result<()> {
        let owner = Owner::Volume(volume);
        let tree = self.object_map(owner)?;
        let mut unused = Vec::new();
        let mut versions: Vec<Version> = Vec::new();
        let mut current = 0;
        let mut cursor = self.tree(&tree)?.ceil(&OmapKey { oid: 0, xid: 0 })?;
        while let Some(at) = &mut cursor {
            let (key, val) = at.record()?;
            let key = OmapKey::parse(key)?;
            if key.oid != current {
                unused_versions(current, &versions, kept, &mut unused);
                versions.clear();
                current = key.oid;
            }
            versions.push(Version {
                xid: key.xid,
                block: u64_at(val, 8)?,
                deleted: u32_at(val, 0)? & DELETED != 0,
            });
            if !at.advance::<OmapKey>()? {
                break;
            }
        }
        unused_versions(current, &versions, kept, &mut unused);
        for version in unused {
            let key = pair(version.key.oid, version.key.xid);
            self.edit_map(owner, &key, Edit::Remove)?;
            if let Some(block) = version.block {
                self.free(owner, (block, 1))?;
            }
        }
        Ok(())
    }

    fn snapshot_references(&self, volume: usize, xid: u64) -> Result<(Target, Vec<u8>)> {
        let info = self.find(&self.snapshot_tree(volume)?, &key(xid, RecordKey::SNAPSHOT))?;
        let info = info.ok_or(Error::Corrupt("snapshot"))?;
        let target = Target {
            root: u64_at(&info, 0)?,
            ..self.references(volume)?
        };
        Ok((target, info))
    }

    /// Moves the extent records of a snapshot to the next snapshot or to the current state.
    fn merge_references(&mut self, volume: usize, xid: u64, kept: &[u64]) -> Result<()> {
        let (old, _) = self.snapshot_references(volume, xid)?;
        let next = kept.iter().find(|other| **other > xid).copied();
        let mut target = match next {
            Some(next) => self.snapshot_references(volume, next)?.0,
            None => self.references(volume)?,
        };
        let mut moved = Vec::new();
        let mut cursor = self.tree(&old)?.ceil(&RecordKey::first(0, 0))?;
        while let Some(at) = &mut cursor {
            let (key, val) = at.record()?;
            moved.push(Reference::parse(key, val)?);
            if !at.advance::<RecordKey>()? {
                break;
            }
        }
        for reference in &moved {
            self.merge_reference(volume, &mut target, reference)?;
        }
        for block in self.tree_blocks(&old)? {
            self.free(Owner::Volume(volume), (block, 1))?;
        }
        match next {
            Some(next) => {
                let (_, mut info) = self.snapshot_references(volume, next)?;
                put_u64(&mut info, 0, target.root)?;
                self.edit_snapshots(volume, &key(next, RecordKey::SNAPSHOT), Edit::Put(&info))
            }
            None => put_u64(&mut self.state_mut(volume)?.data, 144, target.root),
        }
    }

    fn tree_blocks(&self, target: &Target) -> Result<Vec<u64>> {
        let tree = self.tree(target)?;
        let root = tree.load(target.root, None)?;
        let mut blocks = alloc::vec![target.root];
        let mut level = Vec::new();
        for index in 0..if root.level > 0 { root.count } else { 0 } {
            level.push(root.child(index)?);
        }
        for _ in 0..MAX_DEPTH {
            blocks.extend(&level);
            let mut below = Vec::new();
            for block in level {
                let node = tree.load(block, Some(&root))?;
                for index in 0..if node.level > 0 { node.count } else { 0 } {
                    below.push(node.child(index)?);
                }
            }
            level = below;
        }
        Ok(blocks)
    }

    fn drop_snapshot_records(
        &mut self,
        volume: usize,
        xid: u64,
        name_key: &[u8],
        kept: &[u64],
    ) -> Result<()> {
        let (_, info) = self.snapshot_references(volume, xid)?;
        self.free(Owner::Container, (u64_at(&info, 8)?, 1))?;
        self.edit_snapshots(volume, &key(xid, RecordKey::SNAPSHOT), Edit::Remove)?;
        self.edit_snapshots(volume, name_key, Edit::Remove)?;
        let target = self.snapshot_versions(volume)?;
        let root = self.edit(&target, &xid.to_le_bytes(), Edit::Remove)?;
        let map = &mut self.state_mut(volume)?.map;
        put_u64(map, 56, root)?;
        let count = u32_at(map, 36)?.checked_sub(1);
        put_u32(map, 36, count.ok_or(Error::Corrupt("snapshot count"))?)?;
        put_u64(map, 64, kept.last().copied().unwrap_or(0))?;
        self.add(volume, 216, -1)
    }
}
