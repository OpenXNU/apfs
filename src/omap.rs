use crate::block::{ObjectType, is_physical, u32_at, u64_at};
use crate::tree::{Key, Space, Tree};
use crate::{Container, Device, Error, Result};

pub(crate) const DELETED: u32 = 0x1;
const ENCRYPTED: u32 = 0x4;
const NO_HEADER: u32 = 0x8;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OmapKey {
    pub oid: u64,
    pub xid: u64,
}

impl Key for OmapKey {
    fn parse(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            oid: u64_at(raw, 0)?,
            xid: u64_at(raw, 8)?,
        })
    }
}

pub(crate) struct Mapping {
    pub xid: u64,
    pub block: u64,
    pub no_header: bool,
}

pub(crate) fn root<D: Device>(container: &Container<D>, block: u64) -> Result<u64> {
    let data = container.read_object(block, ObjectType::Omap)?;
    if !is_physical(u32_at(&data, 40)?) {
        return Err(Error::Unsupported("object map tree storage"));
    }
    u64_at(&data, 48)
}

pub(crate) fn lookup<D: Device>(
    container: &Container<D>,
    root: u64,
    oid: u64,
    xid: u64,
) -> Result<Option<Mapping>> {
    let tree = Tree {
        container,
        root,
        space: Space::Physical,
    };
    let Some(cursor) = tree.floor(&OmapKey { oid, xid })? else {
        return Ok(None);
    };
    let (key, val) = cursor.record()?;
    let flags = u32_at(val, 0)?;
    let key = OmapKey::parse(key)?;
    if key.oid != oid || flags & DELETED != 0 {
        return Ok(None);
    }
    if flags & ENCRYPTED != 0 {
        return Err(Error::Unsupported("encrypted object"));
    }
    if u32_at(val, 4)? != container.block_size() {
        return Err(Error::Unsupported("object size"));
    }
    Ok(Some(Mapping {
        xid: key.xid,
        block: u64_at(val, 8)?,
        no_header: flags & NO_HEADER != 0,
    }))
}
