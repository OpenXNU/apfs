use alloc::vec::Vec;

use super::edit::{Edit, Target, pair};
use super::space::Run;
use super::streams::Reference;
use super::{Filesystem, Owner};
use crate::block::{ObjectType, put_u64, u32_at, u64_at};
use crate::omap::{DELETED, OmapKey};
use crate::volume::RecordKey;
use crate::{DeviceMut, Error, Result};

const SLOTS: usize = 184;

/// Sorts the runs and joins neighbors.
fn join(mut runs: Vec<Run>) -> Result<Vec<Run>> {
    runs.sort_unstable();
    let mut joined: Vec<Run> = Vec::new();
    for (start, len) in runs {
        match joined.last_mut() {
            Some((first, count)) if *first + *count == start => *count += len,
            Some((first, count)) if *first + *count > start => {
                return Err(Error::Corrupt("block with two uses"));
            }
            _ => joined.push((start, len)),
        }
    }
    Ok(joined)
}

impl<D: DeviceMut> Filesystem<D> {
    /// Removes a volume with its snapshots, which works without its password too.
    /// The other volumes keep their indexes until the container is opened again.
    pub fn delete_volume(&mut self, volume: usize, now: u64) -> Result<()> {
        self.begin_container(now, 16)?;
        let view = self.volume(volume)?;
        if view.is_sealed() {
            return Err(Error::Unsupported("deleting a sealed volume"));
        }
        let uuid = *view.uuid();
        let encrypted = view.is_encrypted();
        let (own, shared) = self.volume_blocks(volume)?;
        let total: u64 = own.iter().map(|(_, len)| len).sum();
        if total != u64_at(&self.state(volume)?.data, 88)? {
            return Err(Error::Corrupt("volume block count"));
        }
        let runs = join([own, shared].concat())?;
        self.run(|fs| {
            fs.detach_volume(volume)?;
            if encrypted {
                fs.drop_key(&uuid)?;
            }
            Ok(())
        })?;
        // A crash after the first round can only leave blocks that nobody uses.
        for run in runs {
            if self.space.is_crowded() {
                self.commit()?;
                self.space.drain(&self.container, self.xid)?;
                self.dirty = true;
            }
            self.run(|fs| fs.free(Owner::Container, run))?;
        }
        self.commit()
    }

    fn detach_volume(&mut self, volume: usize) -> Result<()> {
        let state = self.state_mut(volume)?;
        let oid = core::mem::take(&mut state.oid);
        state.dirty = false;
        state.data.clear();
        state.map.clear();
        self.container.keys.remove(&oid);
        if let Some(place) = self.container.volumes.get_mut(volume) {
            *place = 0;
        }
        let count = u32_at(&self.superblock, 180)? as usize;
        let slot = (0..count)
            .map(|slot| SLOTS + slot * 8)
            .find(|at| u64_at(&self.superblock, *at) == Ok(oid));
        put_u64(
            &mut self.superblock,
            slot.ok_or(Error::Corrupt("volume list"))?,
            0,
        )?;
        let old = self.current_mapping(Owner::Container, oid)?;
        let old = old.ok_or(Error::Corrupt("volume is not mapped"))?;
        self.edit_map(Owner::Container, &pair(oid, old.xid), Edit::Remove)?;
        self.free(Owner::Container, (old.block, 1))
    }

    /// What the volume counts as its own, and the superblocks of its snapshots.
    fn volume_blocks(&self, volume: usize) -> Result<(Vec<Run>, Vec<Run>)> {
        let owner = Owner::Volume(volume);
        let mut own = Vec::new();
        let mut shared = Vec::new();
        let map = self.object_map(owner)?;
        let mut trees = Vec::from([self.references(volume)?, self.snapshot_tree(volume)?]);
        let versions = self.snapshot_versions(volume)?;
        if versions.root != 0 {
            for snapshot in self.volume(volume)?.snapshots()? {
                let xid = snapshot?.transaction;
                let (references, info) = self.snapshot_references(volume, xid)?;
                trees.push(references);
                shared.push((u64_at(&info, 8)?, 1));
            }
            trees.push(versions);
        }
        for tree in &trees {
            if tree.subtype == ObjectType::ExtentRefs {
                self.reference_runs(tree, &mut own)?;
            }
            own.extend(self.tree_blocks(tree)?.into_iter().map(|block| (block, 1)));
        }
        let mut cursor = self.tree(&map)?.ceil(&OmapKey { oid: 0, xid: 0 })?;
        while let Some(at) = &mut cursor {
            let (_, val) = at.record()?;
            if u32_at(val, 0)? & DELETED == 0 {
                own.push((u64_at(val, 8)?, 1));
            }
            if !at.advance::<OmapKey>()? {
                break;
            }
        }
        own.extend(self.tree_blocks(&map)?.into_iter().map(|block| (block, 1)));
        own.push((u64_at(&self.state(volume)?.data, 128)?, 1));
        Ok((own, shared))
    }

    fn reference_runs(&self, tree: &Target, runs: &mut Vec<Run>) -> Result<()> {
        let mut cursor = self.tree(tree)?.ceil(&RecordKey::first(0, 0))?;
        while let Some(at) = &mut cursor {
            let (key, val) = at.record()?;
            runs.extend(Reference::parse(key, val)?.new_blocks());
            if !at.advance::<RecordKey>()? {
                break;
            }
        }
        Ok(())
    }
}
