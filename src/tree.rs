use alloc::vec::Vec;

use crate::block::{ObjectType, array_at, checksum_valid, has_type, u16_at, u32_at, u64_at};
use crate::crypto::{Xts, first_unit};
use crate::omap::{self, Mapping};
use crate::seal::{Hash, hash};
use crate::{Container, Device, Error, Result};

pub(crate) const DATA: usize = 56;
pub(crate) const INFO: usize = 40;
pub(crate) const MAX_DEPTH: usize = 12;
pub(crate) const NO_OFFSET: u16 = 0xffff;

pub(crate) const NODE_ROOT: u16 = 0x01;
pub(crate) const NODE_LEAF: u16 = 0x02;
pub(crate) const NODE_FIXED: u16 = 0x04;
const TREE_HASHED: u32 = 0x80;
const TREE_NO_HEADER: u32 = 0x100;

pub(crate) trait Key: Ord + Sized {
    fn parse(raw: &[u8]) -> Result<Self>;
}

#[derive(Clone, Copy)]
pub(crate) enum Space<'c> {
    Physical,
    Virtual {
        omap_root: u64,
        xid: u64,
        key: Option<&'c Xts>,
    },
}

pub(crate) struct Tree<'c, D> {
    pub container: &'c Container<D>,
    pub root: u64,
    pub space: Space<'c>,
}

impl<D> Clone for Tree<'_, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D> Copy for Tree<'_, D> {}

#[derive(Clone, Copy, Default)]
pub(crate) struct Shape {
    pub key_size: usize,
    pub val_size: usize,
    pub no_header: bool,
    pub hashed: bool,
}

pub(crate) struct Node {
    pub data: Vec<u8>,
    pub shape: Shape,
    pub level: u16,
    pub count: usize,
    fixed: bool,
    toc: usize,
    keys: usize,
    end: usize,
}

impl Node {
    pub fn parse(data: Vec<u8>, shape: Shape, root: bool) -> Result<Self> {
        let flags = u16_at(&data, 32)?;
        let level = u16_at(&data, 34)?;
        let count = u32_at(&data, 36)? as usize;
        let toc = DATA + usize::from(u16_at(&data, 40)?);
        let toc_len = usize::from(u16_at(&data, 42)?);
        let keys = toc + toc_len;
        let end = data.len().saturating_sub(if root { INFO } else { 0 });
        let fixed = flags & NODE_FIXED != 0;

        if (flags & NODE_ROOT != 0) != root || (flags & NODE_LEAF != 0) != (level == 0) {
            return Err(Error::Corrupt("tree node flags"));
        }
        if keys > end || count > toc_len / if fixed { 4 } else { 8 } {
            return Err(Error::Corrupt("tree node table"));
        }
        Ok(Self {
            data,
            shape,
            level,
            count,
            fixed,
            toc,
            keys,
            end,
        })
    }

    pub fn parse_root(data: Vec<u8>) -> Result<Node> {
        let info = data.len().saturating_sub(INFO);
        if u32_at(&data, info + 4)? as usize != data.len() {
            return Err(Error::Unsupported("tree node size"));
        }
        let flags = u32_at(&data, info)?;
        let shape = Shape {
            key_size: u32_at(&data, info + 8)? as usize,
            val_size: u32_at(&data, info + 12)? as usize,
            no_header: flags & TREE_NO_HEADER != 0,
            hashed: flags & TREE_HASHED != 0,
        };
        let node = Node::parse(data, shape, true)?;
        if usize::from(node.level) >= MAX_DEPTH {
            return Err(Error::Corrupt("tree depth"));
        }
        Ok(node)
    }

    pub fn record(&self, index: usize) -> Result<(&[u8], Option<&[u8]>)> {
        const BAD: Error = Error::Corrupt("tree record bounds");
        if index >= self.count {
            return Err(BAD);
        }
        let (key_off, key_len, val_off, val_len) = if self.fixed {
            let at = self.toc + index * 4;
            let val_len = if self.level == 0 {
                self.shape.val_size
            } else {
                8
            };
            (
                u16_at(&self.data, at)?,
                self.shape.key_size,
                u16_at(&self.data, at + 2)?,
                val_len,
            )
        } else {
            let at = self.toc + index * 8;
            (
                u16_at(&self.data, at)?,
                usize::from(u16_at(&self.data, at + 2)?),
                u16_at(&self.data, at + 4)?,
                usize::from(u16_at(&self.data, at + 6)?),
            )
        };
        let area = self.data.get(self.keys..self.end).ok_or(BAD)?;
        let key = area
            .get(usize::from(key_off)..)
            .and_then(|tail| tail.get(..key_len))
            .ok_or(BAD)?;
        if val_off == NO_OFFSET {
            return Ok((key, None));
        }
        let val = area
            .len()
            .checked_sub(usize::from(val_off))
            .and_then(|start| area.get(start..))
            .and_then(|tail| tail.get(..val_len))
            .ok_or(BAD)?;
        Ok((key, Some(val)))
    }

    fn key<K: Key>(&self, index: usize) -> Result<K> {
        K::parse(self.record(index)?.0)
    }

    pub fn child(&self, index: usize) -> Result<u64> {
        u64_at(
            self.record(index)?
                .1
                .ok_or(Error::Corrupt("tree node without child"))?,
            0,
        )
    }

    /// Number of leading records whose key satisfies `before`.
    fn partition<K: Key>(&self, before: impl Fn(&K) -> bool) -> Result<usize> {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if before(&self.key(mid)?) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}

impl<'c, D: Device> Tree<'c, D> {
    fn load_child(&self, node: &Node, index: usize) -> Result<Node> {
        let child = node.child(index)?;
        // Not documented: a hashed tree numbers its nodes relative to the root.
        let oid = match self.space {
            Space::Virtual { .. } if node.shape.hashed => self.root.checked_add(child),
            _ => Some(child),
        };
        self.load(oid.ok_or(Error::Corrupt("tree node number"))?, Some(node))
    }

    /// Checks the hash of every node, passes all records to `visit` and returns the node count.
    pub fn verify(
        self,
        root_hash: &Hash,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<u64> {
        const BAD: Error = Error::Corrupt("tree node hash");
        let root = self.load(self.root, None)?;
        if !root.shape.hashed || hash(&root.data) != *root_hash {
            return Err(BAD);
        }
        let mut nodes = 1;
        let mut path = Vec::new();
        path.try_reserve_exact(MAX_DEPTH)
            .map_err(|_| Error::OutOfMemory)?;
        path.push(Step {
            node: root,
            slot: 0,
        });
        while let Some(Step { node, slot }) = path.last_mut() {
            if *slot >= node.count {
                path.pop();
                continue;
            }
            let index = *slot;
            *slot += 1;
            let (key, val) = node.record(index)?;
            let val = val.unwrap_or_default();
            if node.level == 0 {
                visit(key, val)?;
                continue;
            }
            let child = self.load_child(node, index)?;
            if hash(&child.data) != array_at(val, 8)? {
                return Err(BAD);
            }
            nodes += 1;
            if nodes > self.container.block_count() {
                return Err(BAD);
            }
            path.push(Step {
                node: child,
                slot: 0,
            });
        }
        Ok(nodes)
    }

    pub fn locate(&self, oid: u64) -> Result<Mapping> {
        match self.space {
            Space::Physical => Ok(Mapping {
                xid: 0,
                block: oid,
                no_header: false,
                encrypted: false,
            }),
            Space::Virtual { omap_root, xid, .. } => {
                omap::lookup(self.container, omap_root, oid, xid)?
                    .ok_or(Error::Corrupt("tree node is not mapped"))
            }
        }
    }

    pub fn load(&self, oid: u64, parent: Option<&Node>) -> Result<Node> {
        let at = self.locate(oid)?;
        self.load_at(&at, parent)
    }

    pub fn load_at(&self, at: &Mapping, parent: Option<&Node>) -> Result<Node> {
        let mut data = self.container.read_block(at.block)?;
        if at.encrypted {
            let Space::Virtual { key: Some(key), .. } = self.space else {
                return Err(Error::Locked);
            };
            key.decrypt(first_unit(at.block, self.container.block_size), &mut data)?;
        }
        let no_header = at.no_header || parent.is_some_and(|p| p.shape.no_header);
        if !no_header {
            let want = if parent.is_some() {
                ObjectType::TreeNode
            } else {
                ObjectType::TreeRoot
            };
            if !checksum_valid(&data) || !has_type(&data, want) {
                return Err(Error::Corrupt("tree node checksum or type"));
            }
        }
        match parent {
            Some(parent) => {
                let node = Node::parse(data, parent.shape, false)?;
                if node.level.checked_add(1) != Some(parent.level) || node.count == 0 {
                    return Err(Error::Corrupt("tree node level"));
                }
                Ok(node)
            }
            None => Node::parse_root(data),
        }
    }

    /// Last record at or before `target`.
    pub fn floor<K: Key>(self, target: &K) -> Result<Option<Cursor<'c, D>>> {
        let (cursor, rank) = self.descend(|key: &K| key <= target)?;
        Ok((rank > 0).then_some(cursor))
    }

    /// First record at or after `target`.
    pub fn ceil<K: Key>(self, target: &K) -> Result<Option<Cursor<'c, D>>> {
        let (mut cursor, rank) = self.descend(|key: &K| key < target)?;
        if cursor.path.last().is_none_or(|leaf| leaf.node.count == 0) {
            return Ok(None);
        }
        let found = rank == 0 || cursor.advance::<K>()?;
        Ok(found.then_some(cursor))
    }

    fn descend<K: Key>(self, before: impl Fn(&K) -> bool) -> Result<(Cursor<'c, D>, usize)> {
        let mut path = Vec::new();
        path.try_reserve_exact(MAX_DEPTH)
            .map_err(|_| Error::OutOfMemory)?;
        let mut node = self.load(self.root, None)?;
        loop {
            let rank = node.partition(&before)?;
            let slot = rank.saturating_sub(1);
            if node.level == 0 {
                path.push(Step { node, slot });
                return Ok((
                    Cursor {
                        tree: self,
                        path,
                        leaves: 1,
                    },
                    rank,
                ));
            }
            let child = self.load_child(&node, slot)?;
            path.push(Step { node, slot });
            node = child;
        }
    }
}

struct Step {
    node: Node,
    slot: usize,
}

pub(crate) struct Cursor<'c, D> {
    tree: Tree<'c, D>,
    path: Vec<Step>,
    leaves: u64,
}

impl<D: Device> Cursor<'_, D> {
    pub fn record(&self) -> Result<(&[u8], &[u8])> {
        let leaf = self.path.last().ok_or(Error::NotFound)?;
        let (key, val) = leaf.node.record(leaf.slot)?;
        Ok((key, val.unwrap_or_default()))
    }

    pub fn advance<K: Key>(&mut self) -> Result<bool> {
        let Some(leaf) = self.path.last_mut() else {
            return Ok(false);
        };
        if leaf.slot + 1 < leaf.node.count {
            leaf.slot += 1;
            return Ok(true);
        }
        let last = leaf.node.key::<K>(leaf.slot)?;
        while self.path.pop().is_some() {
            let Some(step) = self.path.last_mut() else {
                return Ok(false);
            };
            if step.slot + 1 < step.node.count {
                step.slot += 1;
                break;
            }
        }
        while let Some(step) = self.path.last().filter(|step| step.node.level > 0) {
            let node = self.tree.load_child(&step.node, step.slot)?;
            self.path.push(Step { node, slot: 0 });
        }
        self.leaves += 1;
        let ordered = match self.path.last() {
            Some(leaf) => leaf.node.key::<K>(0)? >= last,
            None => false,
        };
        if !ordered || self.leaves > self.tree.container.block_count() {
            return Err(Error::Corrupt("tree order"));
        }
        Ok(true)
    }
}
