use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering;

use super::node::{Change, Layout, Order, Record, new_info, put_info};
use super::{Filesystem, Owner};
use crate::block::{self, ObjectType, PHYSICAL, put_header, put_u32, put_u64, u64_at};
use crate::nodes::Pending;
use crate::omap::{self, DELETED, ENCRYPTED, Mapping};
use crate::tree::{MAX_DEPTH, Node, Shape, Space, Tree};
use crate::{DeviceMut, Error, Result};

const PHYSICAL_TREE: u32 = 0x10;
const UNALIGNED: u32 = 0x40;

#[derive(Clone, Copy)]
pub(super) struct Target {
    pub root: u64,
    pub physical: bool,
    pub owner: Owner,
    pub order: Order,
    pub subtype: ObjectType,
}

pub(super) enum Edit<'a> {
    Insert(&'a [u8]),
    Put(&'a [u8]),
    Rekey(&'a [u8], &'a [u8]),
    Remove,
}

enum Outcome {
    Kept,
    Replaced(Vec<(Vec<u8>, u64)>),
}

struct Splice<'a> {
    at: usize,
    remove: usize,
    insert: Vec<Record<'a>>,
}

fn rank(node: &Node, order: Order, key: &[u8]) -> Result<(usize, bool)> {
    let (mut lo, mut hi) = (0, node.count);
    let mut exact = false;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match order.compare(node.record(mid)?.0, key)? {
            Ordering::Greater => hi = mid,
            other => {
                exact |= other == Ordering::Equal;
                lo = mid + 1;
            }
        }
    }
    Ok((lo, exact))
}

impl<D: DeviceMut> Filesystem<D> {
    pub(super) fn records(&self, volume: usize) -> Result<Target> {
        Ok(Target {
            root: u64_at(&self.state(volume)?.data, 136)?,
            physical: false,
            owner: Owner::Volume(volume),
            order: self.record_order(volume)?,
            subtype: ObjectType::Records,
        })
    }

    pub(super) fn object_map(&self, owner: Owner) -> Result<Target> {
        let map = match owner {
            Owner::Container => &self.map,
            Owner::Volume(index) => &self.state(index)?.map,
        };
        Ok(Target {
            root: u64_at(map, 48)?,
            physical: true,
            owner,
            order: Order::Pairs,
            subtype: ObjectType::Omap,
        })
    }

    pub(super) fn last_snapshot(&self, owner: Owner) -> Result<u64> {
        match owner {
            Owner::Container => Ok(0),
            Owner::Volume(index) => u64_at(&self.state(index)?.map, 64),
        }
    }

    pub(super) fn tree(&self, target: &Target) -> Result<Tree<'_, super::Overlay<D>>> {
        let space = if target.physical {
            Space::Physical
        } else {
            Space::Virtual {
                omap_root: self.object_map(target.owner)?.root,
                xid: self.xid,
                key: self.key(target.owner)?,
            }
        };
        Ok(Tree {
            container: &self.container,
            root: target.root,
            space,
        })
    }

    pub(super) fn floor(&self, target: &Target, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let tree = self.tree(target)?;
        let mut node = tree.load(target.root, None)?;
        for _ in 0..=MAX_DEPTH {
            let (rank, _) = rank(&node, target.order, key)?;
            if rank == 0 {
                return Ok(None);
            }
            if node.level == 0 {
                let (key, val) = node.record(rank - 1)?;
                return Ok(Some((key.to_vec(), val.unwrap_or_default().to_vec())));
            }
            node = tree.load(node.child(rank - 1)?, Some(&node))?;
        }
        Err(Error::Corrupt("tree depth"))
    }

    pub(super) fn find(&self, target: &Target, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let found = self.floor(target, key)?;
        let Some((at, val)) = found else {
            return Ok(None);
        };
        Ok((target.order.compare(&at, key)? == Ordering::Equal).then_some(val))
    }

    pub(super) fn edit(&mut self, target: &Target, key: &[u8], edit: Edit<'_>) -> Result<u64> {
        let mut change = Change::default();
        match self.edit_node(target, target.root, None, key, &edit, &mut change)? {
            Outcome::Kept => Ok(target.root),
            Outcome::Replaced(list) => match list.first() {
                Some((_, root)) => Ok(*root),
                None => Err(Error::Corrupt("tree root")),
            },
        }
    }

    pub(super) fn edit_records(&mut self, volume: usize, key: &[u8], edit: Edit<'_>) -> Result<()> {
        let target = self.records(volume)?;
        self.edit(&target, key, edit)?;
        Ok(())
    }

    fn edit_node(
        &mut self,
        target: &Target,
        id: u64,
        parent: Option<&Node>,
        key: &[u8],
        edit: &Edit<'_>,
        change: &mut Change,
    ) -> Result<Outcome> {
        let tree = self.tree(target)?;
        let at = tree.locate(id)?;
        let node = tree.load_at(&at, parent)?;
        if node.shape.hashed || at.no_header {
            return Err(Error::ReadOnly);
        }
        let (rank, exact) = rank(&node, target.order, key)?;
        let slot = rank.saturating_sub(1);
        if node.level == 0 {
            let mut note = |key: &[u8], val: &[u8]| {
                change.longest_key = change.longest_key.max(key.len() as u32);
                change.longest_val = change.longest_val.max(val.len() as u32);
            };
            let splice = match *edit {
                Edit::Insert(_) if exact => return Err(Error::Exists),
                Edit::Remove | Edit::Rekey(..) if !exact => return Err(Error::NotFound),
                Edit::Insert(val) | Edit::Put(val) if !exact => {
                    note(key, val);
                    change.keys += 1;
                    Splice {
                        at: rank,
                        remove: 0,
                        insert: alloc::vec![(key, val)],
                    }
                }
                Edit::Insert(val) | Edit::Put(val) => {
                    note(key, val);
                    Splice {
                        at: slot,
                        remove: 1,
                        insert: alloc::vec![(key, val)],
                    }
                }
                Edit::Rekey(key, val) => {
                    note(key, val);
                    Splice {
                        at: slot,
                        remove: 1,
                        insert: alloc::vec![(key, val)],
                    }
                }
                Edit::Remove => {
                    change.keys -= 1;
                    Splice {
                        at: slot,
                        remove: 1,
                        insert: Vec::new(),
                    }
                }
            };
            return self.store(target, id, &at, &node, splice, change, parent.is_none());
        }
        let child = node.child(slot)?;
        let outcome = self.edit_node(target, child, Some(&node), key, edit, change)?;
        let list = match outcome {
            Outcome::Kept if parent.is_some() => return Ok(Outcome::Kept),
            Outcome::Kept if change.keys == 0 && change.nodes == 0 && change.longest_key == 0 => {
                return Ok(Outcome::Kept);
            }
            Outcome::Kept => {
                let splice = Splice {
                    at: 0,
                    remove: 0,
                    insert: Vec::new(),
                };
                return self.store(target, id, &at, &node, splice, change, true);
            }
            Outcome::Replaced(list) => list,
        };
        let ids: Vec<[u8; 8]> = list.iter().map(|(_, id)| id.to_le_bytes()).collect();
        let insert = list
            .iter()
            .zip(&ids)
            .map(|((key, _), id)| (&key[..], &id[..]));
        let splice = Splice {
            at: slot,
            remove: 1,
            insert: insert.collect(),
        };
        self.store(target, id, &at, &node, splice, change, parent.is_none())
    }

    #[allow(clippy::too_many_arguments)]
    fn store(
        &mut self,
        target: &Target,
        id: u64,
        at: &Mapping,
        node: &Node,
        splice: Splice<'_>,
        change: &mut Change,
        root: bool,
    ) -> Result<Outcome> {
        if let Some(outcome) = self.store_same_size(target, id, at, node, &splice, change)? {
            return Ok(outcome);
        }
        let mut records: Vec<Record<'_>> = Vec::with_capacity(node.count + splice.insert.len());
        for index in 0..node.count {
            if index == splice.at {
                records.extend(&splice.insert);
            }
            if index < splice.at || index >= splice.at + splice.remove {
                let (key, val) = node.record(index)?;
                records.push((key, val.unwrap_or_default()));
            }
        }
        if splice.at >= node.count {
            records.extend(&splice.insert);
        }
        let mut layout = Layout {
            block: node.data.len(),
            shape: node.shape,
            level: node.level,
            root,
        };
        if root {
            return self.store_root(target, id, at, node, &records, layout, change);
        }
        if records.is_empty() {
            self.drop_node(target, id, at.block)?;
            change.nodes -= 1;
            return Ok(Outcome::Replaced(Vec::new()));
        }
        let appended = splice.at + splice.remove >= node.count;
        layout.root = false;
        let pieces =
            self.store_pieces(target, Some((id, at)), &records, &layout, appended, change)?;
        let same = match &pieces[..] {
            [(key, new)] => *new == id && node.record(0)?.0 == &key[..],
            _ => false,
        };
        Ok(if same {
            Outcome::Kept
        } else {
            Outcome::Replaced(pieces)
        })
    }

    fn store_same_size(
        &mut self,
        target: &Target,
        id: u64,
        at: &Mapping,
        node: &Node,
        splice: &Splice<'_>,
        change: &Change,
    ) -> Result<Option<Outcome>> {
        let (1, [(key, val)]) = (splice.remove, &splice.insert[..]) else {
            return Ok(None);
        };
        if node.is_root() && node.level > 0 && node.count == 1 {
            return Ok(None);
        }
        let Some(mut data) = node.with_record(splice.at, key, val)? else {
            return Ok(None);
        };
        if node.is_root() {
            put_info(&mut data, &node.data, change)?;
            let root = self.put_node(target, Some((id, at)), Node::parse_root(data)?)?;
            return Ok(Some(Outcome::Replaced(alloc::vec![(Vec::new(), root)])));
        }
        let first = match splice.at {
            0 => key,
            _ => node.record(0)?.0,
        };
        let data = Node::parse(data, node.shape, false)?;
        let new = self.put_node(target, Some((id, at)), data)?;
        Ok(Some(if new == id && first == node.record(0)?.0 {
            Outcome::Kept
        } else {
            Outcome::Replaced(alloc::vec![(first.to_vec(), new)])
        }))
    }

    fn store_pieces(
        &mut self,
        target: &Target,
        mut old: Option<(u64, &Mapping)>,
        records: &[Record<'_>],
        layout: &Layout,
        appended: bool,
        change: &mut Change,
    ) -> Result<Vec<(Vec<u8>, u64)>> {
        let mut pieces = Vec::new();
        let mut rest = records;
        while let Some((first, _)) = rest.first() {
            let count = if layout.fits(rest) {
                rest.len()
            } else {
                layout.split(rest, appended)?
            };
            let (part, tail) = rest.split_at_checked(count).unwrap_or((rest, &[]));
            if old.is_none() {
                change.nodes += 1;
            }
            let node = Node::parse(layout.encode(part)?, layout.shape, false)?;
            let id = self.put_node(target, old.take(), node)?;
            pieces.push((first.to_vec(), id));
            rest = tail;
        }
        Ok(pieces)
    }

    #[allow(clippy::too_many_arguments)]
    fn store_root(
        &mut self,
        target: &Target,
        id: u64,
        at: &Mapping,
        node: &Node,
        records: &[Record<'_>],
        mut layout: Layout,
        change: &mut Change,
    ) -> Result<Outcome> {
        let mut data;
        if records.is_empty() {
            layout.level = 0;
        }
        if layout.fits(records) {
            data = layout.encode(records)?;
            if let ([(_, child)], 1..) = (records, layout.level) {
                let child = u64_at(child, 0)?;
                if let Some(pulled) = self.pull_up(target, node, child, change)? {
                    data = pulled;
                }
            }
        } else {
            layout.root = false;
            let pieces = self.store_pieces(target, None, records, &layout, false, change)?;
            layout.root = true;
            layout.level += 1;
            let ids: Vec<[u8; 8]> = pieces.iter().map(|(_, id)| id.to_le_bytes()).collect();
            let parents = pieces
                .iter()
                .zip(&ids)
                .map(|((key, _), id)| (&key[..], &id[..]));
            data = layout.encode(&parents.collect::<Vec<_>>())?;
        }
        put_info(&mut data, &node.data, change)?;
        let root = self.put_node(target, Some((id, at)), Node::parse_root(data)?)?;
        Ok(Outcome::Replaced(alloc::vec![(Vec::new(), root)]))
    }

    fn pull_up(
        &mut self,
        target: &Target,
        root: &Node,
        id: u64,
        change: &mut Change,
    ) -> Result<Option<Vec<u8>>> {
        let tree = self.tree(target)?;
        let at = tree.locate(id)?;
        let child = tree.load_at(&at, Some(root))?;
        let mut records: Vec<Record<'_>> = Vec::with_capacity(child.count);
        for index in 0..child.count {
            let (key, val) = child.record(index)?;
            records.push((key, val.unwrap_or_default()));
        }
        let layout = Layout {
            block: child.data.len(),
            shape: child.shape,
            level: child.level,
            root: true,
        };
        if !layout.fits(&records) {
            return Ok(None);
        }
        let data = layout.encode(&records)?;
        self.drop_node(target, id, at.block)?;
        change.nodes -= 1;
        Ok(Some(data))
    }

    fn put_node(
        &mut self,
        target: &Target,
        old: Option<(u64, &Mapping)>,
        mut node: Node,
    ) -> Result<u64> {
        let kind = if node.is_root() {
            ObjectType::TreeRoot
        } else {
            ObjectType::TreeNode
        } as u32;
        let subtype = target.subtype as u32;
        if target.physical {
            let block = match old {
                Some((id, _)) if self.space.is_fresh(id) => id,
                _ => {
                    let (block, _) = self.allocate(target.owner, 1)?;
                    if let Some((id, _)) = old {
                        self.free(target.owner, (id, 1))?;
                    }
                    block
                }
            };
            put_header(&mut node.data, block, self.xid, PHYSICAL | kind, subtype)?;
            self.keep_node(block, node, None);
            return Ok(block);
        }
        let id = match old {
            Some((id, _)) => id,
            None => self.next_oid()?,
        };
        let key = match target.owner {
            Owner::Volume(index) if self.key(target.owner)?.is_some() => {
                Some(self.state(index)?.oid)
            }
            _ => None,
        };
        let encrypted = key.map_or(0, |_| block::ENCRYPTED);
        put_header(&mut node.data, id, self.xid, kind | encrypted, subtype)?;
        let place = old.filter(|(_, at)| at.xid == self.xid);
        let at = match place {
            Some((_, old)) => old.block,
            None => self.allocate(target.owner, 1)?.0,
        };
        self.keep_node(at, node, key);
        if place.is_none() {
            self.assign(target.owner, id, at)?;
        }
        Ok(id)
    }

    fn keep_node(&mut self, block: u64, node: Node, key: Option<u64>) {
        let node = Arc::new(node);
        self.container.nodes.put(block, Pending { node, key });
    }

    fn drop_node(&mut self, target: &Target, id: u64, block: u64) -> Result<()> {
        if target.physical {
            return self.free(target.owner, (block, 1));
        }
        self.unassign(target.owner, id)
    }

    fn set_map_root(&mut self, owner: Owner, root: u64) -> Result<()> {
        let map = match owner {
            Owner::Container => &mut self.map,
            Owner::Volume(index) => &mut self.state_mut(index)?.map,
        };
        put_u64(map, 48, root)
    }

    pub(super) fn current_mapping(&self, owner: Owner, oid: u64) -> Result<Option<Mapping>> {
        omap::lookup(&self.container, self.object_map(owner)?.root, oid, self.xid)
    }

    pub(super) fn edit_map(&mut self, owner: Owner, key: &[u8], edit: Edit<'_>) -> Result<()> {
        let target = self.object_map(owner)?;
        let root = self.edit(&target, key, edit)?;
        self.set_map_root(owner, root)
    }

    pub(super) fn assign(&mut self, owner: Owner, oid: u64, block: u64) -> Result<()> {
        let mut val = [0; 16];
        if self.key(owner)?.is_some() {
            put_u32(&mut val, 0, ENCRYPTED)?;
        }
        put_u32(&mut val, 4, self.container.block_size)?;
        put_u64(&mut val, 8, block)?;
        let key = pair(oid, self.xid);
        match self.current_mapping(owner, oid)? {
            Some(old) if old.xid > self.last_snapshot(owner)? => {
                self.edit_map(owner, &pair(oid, old.xid), Edit::Rekey(&key, &val))?;
                self.free(owner, (old.block, 1))
            }
            _ => self.edit_map(owner, &key, Edit::Insert(&val)),
        }
    }

    fn unassign(&mut self, owner: Owner, oid: u64) -> Result<()> {
        let old = self.current_mapping(owner, oid)?;
        let old = old.ok_or(Error::Corrupt("object is not mapped"))?;
        let mut val = [0; 16];
        put_u32(&mut val, 0, DELETED)?;
        put_u32(&mut val, 4, self.container.block_size)?;
        let key = pair(oid, self.xid);
        if old.xid <= self.last_snapshot(owner)? {
            return self.edit_map(owner, &key, Edit::Insert(&val));
        }
        let map = self.object_map(owner)?.root;
        let older = omap::lookup(&self.container, map, oid, old.xid - 1)?;
        let edit = match older {
            Some(_) => Edit::Rekey(&key, &val),
            None => Edit::Remove,
        };
        self.edit_map(owner, &pair(oid, old.xid), edit)?;
        self.free(owner, (old.block, 1))
    }

    pub(super) fn new_tree(&mut self, target: &Target) -> Result<u64> {
        let (flags, key, val) = match target.subtype {
            ObjectType::Omap => (PHYSICAL_TREE, 16, 16),
            ObjectType::OmapSnapshot => (PHYSICAL_TREE, 8, 16),
            _ if target.physical => (PHYSICAL_TREE | UNALIGNED, 0, 0),
            _ => (UNALIGNED, 0, 0),
        };
        let shape = Shape {
            key_size: key as usize,
            val_size: val as usize,
            ..Shape::default()
        };
        let block = self.container.block_size as usize;
        let layout = Layout {
            block,
            shape,
            level: 0,
            root: true,
        };
        let mut data = layout.encode(&[])?;
        put_info(
            &mut data,
            &new_info(block, flags, key, val)?,
            &Change::default(),
        )?;
        self.put_node(target, None, Node::parse_root(data)?)
    }
}

pub(super) fn pair(first: u64, second: u64) -> [u8; 16] {
    let mut key = [0; 16];
    let (left, right) = key.split_at_mut(8);
    left.copy_from_slice(&first.to_le_bytes());
    right.copy_from_slice(&second.to_le_bytes());
    key
}
