use alloc::string::String;

use crate::block::{
    ObjectType, array_at, is_physical, owned_str, terminated, u16_at, u32_at, u64_at,
};
use crate::crypto::Xts;
use crate::tree::{Cursor, Key, Space, Tree};
use crate::{Container, Device, Error, Result, omap};

const MAGIC: [u8; 4] = *b"APSB";
pub(crate) const UNENCRYPTED: u64 = 0x1;
pub(crate) const ONE_KEY: u64 = 0x8;

const CASE_INSENSITIVE: u64 = 0x01;
const DATALESS_SNAPSHOTS: u64 = 0x02;
const NORMALIZATION_INSENSITIVE: u64 = 0x08;
const SEALED: u64 = 0x20;
const KNOWN: u64 = CASE_INSENSITIVE | DATALESS_SNAPSHOTS | NORMALIZATION_INSENSITIVE | SEALED;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RecordKey {
    pub id: u64,
    pub kind: u8,
    pub offset: u64,
}

impl RecordKey {
    pub const SNAPSHOT: u8 = 1;
    pub const EXTENT_REF: u8 = 2;
    pub const INODE: u8 = 3;
    pub const XATTR: u8 = 4;
    pub const SIBLING: u8 = 5;
    pub const STREAM: u8 = 6;
    pub const CRYPTO_STATE: u8 = 7;
    pub const EXTENT: u8 = 8;
    pub const DIR_ENTRY: u8 = 9;
    pub const SNAPSHOT_NAME: u8 = 11;
    pub const SIBLING_MAP: u8 = 12;
    pub const FILE_INFO: u8 = 13;

    pub fn first(id: u64, kind: u8) -> Self {
        Self {
            id,
            kind,
            offset: 0,
        }
    }

    pub fn same_group(&self, other: &Self) -> bool {
        (self.id, self.kind) == (other.id, other.kind)
    }
}

impl Key for RecordKey {
    fn parse(raw: &[u8]) -> Result<Self> {
        let head = u64_at(raw, 0)?;
        let kind = (head >> 60) as u8;
        let offset = if kind == Self::EXTENT {
            u64_at(raw, 8)?
        } else {
            0
        };
        Ok(Self {
            id: head & (u64::MAX >> 4),
            kind,
            offset,
        })
    }
}

pub struct Volume<'c, D> {
    pub(crate) container: &'c Container<D>,
    pub(crate) extent_tree: u64,
    pub(crate) integrity: u64,
    pub(crate) xid: u64,
    pub(crate) omap_root: u64,
    key: Option<&'c Xts>,
    rolling: u64,
    pub(crate) revert_to: u64,
    root_snapshot: u64,
    root_tree: u64,
    root_physical: bool,
    snapshot_tree: u64,
    snapshot_physical: bool,
    incompatible: u64,
    read_only_features: u64,
    flags: u64,
    role: u16,
    used_blocks: u64,
    file_count: u64,
    directory_count: u64,
    snapshot_count: u64,
    uuid: [u8; 16],
    group: [u8; 16],
    name: [u8; 256],
}

impl<'c, D: Device> Volume<'c, D> {
    pub(crate) fn load(
        container: &'c Container<D>,
        block: u64,
        xid: u64,
        omap_root: Option<u64>,
        key: Option<&'c Xts>,
    ) -> Result<Self> {
        let sb = container.read_object(block, ObjectType::Volume)?;
        Self::parse(container, &sb, xid, omap_root, key)
    }

    pub(crate) fn parse(
        container: &'c Container<D>,
        sb: &[u8],
        xid: u64,
        omap_root: Option<u64>,
        key: Option<&'c Xts>,
    ) -> Result<Self> {
        if array_at(sb, 32)? != MAGIC {
            return Err(Error::Corrupt("volume magic"));
        }
        Ok(Self {
            container,
            xid,
            key,
            rolling: u64_at(sb, 976)?,
            revert_to: u64_at(sb, 160)?,
            root_snapshot: u64_at(sb, 968)?,
            omap_root: match omap_root {
                Some(root) => root,
                None => omap::root(container, u64_at(sb, 128)?)?,
            },
            incompatible: u64_at(sb, 56)?,
            read_only_features: u64_at(sb, 48)?,
            root_physical: is_physical(u32_at(sb, 116)?),
            snapshot_physical: is_physical(u32_at(sb, 124)?),
            root_tree: u64_at(sb, 136)?,
            snapshot_tree: u64_at(sb, 152)?,
            used_blocks: u64_at(sb, 88)?,
            file_count: u64_at(sb, 184)?,
            directory_count: u64_at(sb, 192)?,
            snapshot_count: u64_at(sb, 216)?,
            uuid: array_at(sb, 240)?,
            flags: u64_at(sb, 264)?,
            name: array_at(sb, 704)?,
            role: u16_at(sb, 964)?,
            group: array_at(sb, 1008)?,
            integrity: u64_at(sb, 1024)?,
            extent_tree: u64_at(sb, 1032)?,
        })
    }

    pub(crate) fn tree(&self, root: u64, physical: bool) -> Tree<'c, D> {
        let space = if physical {
            Space::Physical
        } else {
            Space::Virtual {
                omap_root: self.omap_root,
                xid: self.xid,
                key: self.key(),
            }
        };
        Tree {
            container: self.container,
            root,
            space,
        }
    }

    pub(crate) fn records(&self) -> Result<Tree<'c, D>> {
        self.check_supported()?;
        Ok(self.tree(self.root_tree, self.root_physical))
    }

    pub fn snapshots(&self) -> Result<Snapshots<'c, D>> {
        let cursor = if self.snapshot_tree == 0 {
            None
        } else {
            self.tree(self.snapshot_tree, self.snapshot_physical)
                .ceil(&RecordKey::first(0, 0))?
        };
        Ok(Snapshots { cursor })
    }

    pub fn open_snapshot_at(&self, transaction: u64) -> Result<Self> {
        let target = RecordKey::first(transaction, RecordKey::SNAPSHOT);
        let tree = self.tree(self.snapshot_tree, self.snapshot_physical);
        let cursor = tree.ceil(&target)?.ok_or(Error::NotFound)?;
        let found = next_snapshot(&cursor)?.ok_or(Error::NotFound)?;
        if found.transaction != transaction {
            return Err(Error::NotFound);
        }
        Self::load(
            self.container,
            found.superblock,
            transaction,
            Some(self.omap_root),
            self.key,
        )
    }

    pub fn open_snapshot(&self, name: &str) -> Result<Self> {
        for snapshot in self.snapshots()? {
            let snapshot = snapshot?;
            if snapshot.name == name {
                let Snapshot {
                    superblock,
                    transaction,
                    ..
                } = snapshot;
                return Self::load(
                    self.container,
                    superblock,
                    transaction,
                    Some(self.omap_root),
                    self.key,
                );
            }
        }
        Err(Error::NotFound)
    }
}

impl<'c, D> Volume<'c, D> {
    pub(crate) fn key(&self) -> Option<&'c Xts> {
        self.key.filter(|_| self.is_encrypted())
    }

    /// Whether the volume can be used, except that it may still need a password.
    pub(crate) fn check_features(&self) -> Result<()> {
        if self.incompatible & !KNOWN != 0 {
            return Err(Error::Unsupported("volume features"));
        }
        if self.is_encrypted() && self.flags & ONE_KEY == 0 {
            return Err(Error::Unsupported("encryption by hardware"));
        }
        if self.rolling != 0 {
            return Err(Error::Unsupported("volume whose encryption is changing"));
        }
        if self.is_sealed() && self.extent_tree == 0 {
            return Err(Error::Corrupt("sealed volume without extents"));
        }
        Ok(())
    }

    pub fn check_supported(&self) -> Result<()> {
        self.check_features()?;
        if self.is_encrypted() && self.key.is_none() {
            return Err(Error::Locked);
        }
        Ok(())
    }

    pub(crate) fn is_write_supported(&self) -> bool {
        self.read_only_features == 0
    }

    pub fn is_sealed(&self) -> bool {
        self.incompatible & SEALED != 0
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & UNENCRYPTED == 0
    }

    pub fn is_case_insensitive(&self) -> bool {
        self.incompatible & CASE_INSENSITIVE != 0
    }

    pub(crate) fn has_hashed_names(&self) -> bool {
        self.incompatible & (CASE_INSENSITIVE | NORMALIZATION_INSENSITIVE) != 0
    }

    pub fn name(&self) -> &str {
        let name = self.name.split(|byte| *byte == 0).next();
        core::str::from_utf8(name.unwrap_or_default()).unwrap_or_default()
    }

    pub fn role(&self) -> u16 {
        self.role
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    pub fn group(&self) -> &[u8; 16] {
        &self.group
    }

    pub fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    pub fn file_count(&self) -> u64 {
        self.file_count
    }

    pub fn directory_count(&self) -> u64 {
        self.directory_count
    }

    /// The transaction of the snapshot that a system starts from, or zero.
    pub fn root_snapshot(&self) -> u64 {
        self.root_snapshot
    }

    pub fn snapshot_count(&self) -> u64 {
        self.snapshot_count
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub name: String,
    pub transaction: u64,
    pub created: u64,
    superblock: u64,
}

pub struct Snapshots<'c, D> {
    cursor: Option<Cursor<'c, D>>,
}

fn next_snapshot<D: Device>(cursor: &Cursor<'_, D>) -> Result<Option<Snapshot>> {
    let (key, val) = cursor.record()?;
    let key = RecordKey::parse(key)?;
    if key.kind != RecordKey::SNAPSHOT {
        return Ok(None);
    }
    let len = usize::from(u16_at(val, 48)?);
    let name = val
        .get(50..)
        .and_then(|tail| tail.get(..len))
        .ok_or(Error::Corrupt("snapshot"))?;
    Ok(Some(Snapshot {
        name: owned_str(terminated(name)?)?,
        transaction: key.id,
        created: u64_at(val, 16)?,
        superblock: u64_at(val, 8)?,
    }))
}

impl<D: Device> Iterator for Snapshots<'_, D> {
    type Item = Result<Snapshot>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let mut cursor = self.cursor.take()?;
            let found = match next_snapshot(&cursor) {
                Ok(found) => found,
                Err(err) => return Some(Err(err)),
            };
            match cursor.advance::<RecordKey>() {
                Ok(true) => self.cursor = Some(cursor),
                Ok(false) => {}
                Err(err) => return Some(Err(err)),
            }
            if let Some(snapshot) = found {
                return Some(Ok(snapshot));
            }
        }
    }
}
