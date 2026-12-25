use alloc::vec::Vec;

use super::files::{COMPRESSED, HAS_RESOURCE_FORK, NO_RESOURCE_FORK};
use crate::block::{put_u16, put_u32, put_u64, u16_at, u32_at, u64_at, zeroed};
use crate::file::{FIELD_DEVICE, FIELD_STREAM, name_hash};
use crate::volume::RecordKey;
use crate::{Error, Result};

const INODE_SIZE: usize = 92;
const ENTRY_SIZE: usize = 18;
const FIELD_NAME: u8 = 4;
const FIELD_SPARSE: u8 = 13;
const FIELD_SIBLING: u8 = 1;
const CHILDREN_INHERIT: u8 = 0x8;
const DO_NOT_COPY: u8 = 0x2;
const SYSTEM: u8 = 0x20;
const FLAG_SPARSE: u64 = 0x200;
const HAS_PLAIN_SIZE: u64 = 0x40000;
pub(super) const MAX_NAME: usize = 255;

pub(super) fn key(id: u64, kind: u8) -> [u8; 8] {
    (id | u64::from(kind) << 60).to_le_bytes()
}

pub(super) fn numbered_key(id: u64, kind: u8, number: u64) -> [u8; 16] {
    super::edit::pair(id | u64::from(kind) << 60, number)
}

pub(super) fn named_key(id: u64, kind: u8, name: &str) -> Vec<u8> {
    let mut out = key(id, kind).to_vec();
    out.extend((name.len() as u16 + 1).to_le_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    out
}

pub(super) fn entry_key(id: u64, name: &str, hashed: bool, fold: bool) -> Result<Vec<u8>> {
    if !hashed {
        return Ok(named_key(id, RecordKey::DIR_ENTRY, name));
    }
    let mut out = key(id, RecordKey::DIR_ENTRY).to_vec();
    out.extend((name_hash(name, fold)? | (name.len() as u32 + 1)).to_le_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    Ok(out)
}

pub(super) fn sibling_value(parent: u64, name: &str) -> Vec<u8> {
    let mut out = parent.to_le_bytes().to_vec();
    out.extend((name.len() as u16 + 1).to_le_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    out
}

struct Field {
    kind: u8,
    flags: u8,
    data: Vec<u8>,
}

#[derive(Default)]
struct Fields(Vec<Field>);

impl Fields {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut fields = Vec::new();
        if raw.is_empty() {
            return Ok(Self(fields));
        }
        let count = usize::from(u16_at(raw, 0)?);
        let mut at = 4 + count * 4;
        for index in 0..count {
            let [kind, flags] = u16_at(raw, 4 + index * 4)?.to_le_bytes();
            let size = usize::from(u16_at(raw, 6 + index * 4)?);
            let data = raw.get(at..).and_then(|tail| tail.get(..size));
            fields.push(Field {
                kind,
                flags,
                data: data.ok_or(Error::Corrupt("extended field"))?.to_vec(),
            });
            at += size.next_multiple_of(8);
        }
        Ok(Self(fields))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.0.is_empty() {
            return;
        }
        let used: usize = self
            .0
            .iter()
            .map(|field| field.data.len().next_multiple_of(8))
            .sum();
        out.extend((self.0.len() as u16).to_le_bytes());
        out.extend((used as u16).to_le_bytes());
        for field in &self.0 {
            out.extend([field.kind, field.flags]);
            out.extend((field.data.len() as u16).to_le_bytes());
        }
        for field in &self.0 {
            out.extend(&field.data);
            out.resize(
                out.len() + field.data.len().next_multiple_of(8) - field.data.len(),
                0,
            );
        }
    }

    fn get(&self, kind: u8) -> Option<&[u8]> {
        let found = self.0.iter().find(|field| field.kind == kind);
        found.map(|field| &field.data[..])
    }

    fn set(&mut self, kind: u8, flags: u8, data: Vec<u8>) {
        match self.0.iter_mut().find(|field| field.kind == kind) {
            Some(field) => field.data = data,
            None => self.0.push(Field { kind, flags, data }),
        }
    }

    fn remove(&mut self, kind: u8) {
        self.0.retain(|field| field.kind != kind);
    }
}

/// Size and block count of a file or of a large extended attribute.
#[derive(Clone, Copy, Default)]
pub(super) struct Stream {
    pub id: u64,
    pub size: u64,
    pub allocated: u64,
    pub crypto: u64,
    pub written: u64,
    pub read: u64,
    pub sparse: u64,
}

impl Stream {
    pub fn parse(id: u64, raw: &[u8]) -> Result<Self> {
        Ok(Self {
            id,
            size: u64_at(raw, 0)?,
            allocated: u64_at(raw, 8)?,
            crypto: u64_at(raw, 16)?,
            written: u64_at(raw, 24)?,
            read: u64_at(raw, 32)?,
            sparse: 0,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        [
            self.size,
            self.allocated,
            self.crypto,
            self.written,
            self.read,
        ]
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
    }
}

pub(super) struct InodeRecord {
    pub id: u64,
    raw: Vec<u8>,
    fields: Fields,
}

impl InodeRecord {
    pub const PARENT: usize = 0;
    pub const STREAM: usize = 8;
    pub const CREATED: usize = 16;
    pub const MODIFIED: usize = 24;
    pub const CHANGED: usize = 32;
    pub const ACCESSED: usize = 40;
    const INTERNAL: usize = 48;
    pub const LINKS: usize = 56;
    pub const GENERATION: usize = 64;
    pub const PROTECTION: usize = 60;
    pub const FLAGS: usize = 68;
    pub const UID: usize = 72;
    pub const GID: usize = 76;
    const MODE: usize = 80;
    const PLAIN_SIZE: usize = 84;

    pub fn new(id: u64, parent: u64, name: &str, mode: u16, now: u64) -> Result<Self> {
        let mut inode = Self {
            id,
            raw: zeroed(INODE_SIZE)?,
            fields: Fields::default(),
        };
        inode.set(Self::PARENT, parent)?;
        inode.set(Self::STREAM, id)?;
        for at in [Self::CREATED, Self::MODIFIED, Self::CHANGED, Self::ACCESSED] {
            inode.set(at, now)?;
        }
        inode.set(Self::INTERNAL, NO_RESOURCE_FORK)?;
        inode.set_mode(mode)?;
        inode.set_name(name);
        Ok(inode)
    }

    pub fn parse(id: u64, val: &[u8]) -> Result<Self> {
        let (raw, fields) = val
            .split_at_checked(INODE_SIZE)
            .ok_or(Error::Corrupt("inode"))?;
        Ok(Self {
            id,
            raw: raw.to_vec(),
            fields: Fields::parse(fields)?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.raw.clone();
        self.fields.encode(&mut out);
        out
    }

    pub fn get(&self, at: usize) -> Result<u64> {
        u64_at(&self.raw, at)
    }

    pub fn set(&mut self, at: usize, value: u64) -> Result<()> {
        put_u64(&mut self.raw, at, value)
    }

    pub fn get32(&self, at: usize) -> Result<u32> {
        u32_at(&self.raw, at)
    }

    pub fn set32(&mut self, at: usize, value: u32) -> Result<()> {
        put_u32(&mut self.raw, at, value)
    }

    pub fn add32(&mut self, at: usize, delta: i32) -> Result<()> {
        let value = self.get32(at)?.checked_add_signed(delta);
        self.set32(at, value.ok_or(Error::Corrupt("link count"))?)
    }

    pub fn mode(&self) -> Result<u16> {
        u16_at(&self.raw, Self::MODE)
    }

    pub fn set_mode(&mut self, mode: u16) -> Result<()> {
        put_u16(&mut self.raw, Self::MODE, mode)
    }

    pub fn is_dir(&self) -> Result<bool> {
        Ok(self.mode()? >> 12 == 4)
    }

    pub fn set_internal(&mut self, flag: u64, on: bool) -> Result<()> {
        let old = self.get(Self::INTERNAL)?;
        self.set(Self::INTERNAL, if on { old | flag } else { old & !flag })
    }

    /// Clears everything that marks the file as compressed.
    pub fn set_plain(&mut self) -> Result<()> {
        let flags = self.get32(Self::FLAGS)?;
        self.set32(Self::FLAGS, flags & !COMPRESSED)?;
        self.set(Self::PLAIN_SIZE, 0)?;
        self.set_internal(HAS_PLAIN_SIZE | HAS_RESOURCE_FORK, false)?;
        self.set_internal(NO_RESOURCE_FORK, true)
    }

    pub fn name(&self) -> &[u8] {
        let name = self.fields.get(FIELD_NAME).unwrap_or_default();
        name.strip_suffix(&[0]).unwrap_or(name)
    }

    pub fn set_name(&mut self, name: &str) {
        let mut data = name.as_bytes().to_vec();
        data.push(0);
        self.fields.set(FIELD_NAME, DO_NOT_COPY, data);
    }

    pub fn set_device(&mut self, device: u32) {
        self.fields
            .set(FIELD_DEVICE, SYSTEM, device.to_le_bytes().to_vec());
    }

    pub fn stream(&self) -> Result<Option<Stream>> {
        let Some(raw) = self.fields.get(FIELD_STREAM) else {
            return Ok(None);
        };
        let mut stream = Stream::parse(self.get(Self::STREAM)?, raw)?;
        if let Some(raw) = self.fields.get(FIELD_SPARSE) {
            stream.sparse = u64_at(raw, 0)?;
        }
        Ok(Some(stream))
    }

    pub fn set_stream(&mut self, stream: &Stream) -> Result<()> {
        self.fields.set(FIELD_STREAM, SYSTEM, stream.encode());
        if stream.sparse == 0 {
            self.fields.remove(FIELD_SPARSE);
        } else {
            let data = stream.sparse.to_le_bytes().to_vec();
            self.fields
                .set(FIELD_SPARSE, SYSTEM | CHILDREN_INHERIT, data);
        }
        self.set_internal(FLAG_SPARSE, stream.sparse != 0)
    }
}

pub(super) struct EntryRecord {
    pub inode: u64,
    pub added: u64,
    pub flags: u16,
    fields: Fields,
}

impl EntryRecord {
    pub fn new(inode: u64, added: u64, mode: u16) -> Self {
        Self {
            inode,
            added,
            flags: mode >> 12,
            fields: Fields::default(),
        }
    }

    pub fn parse(val: &[u8]) -> Result<Self> {
        Ok(Self {
            inode: u64_at(val, 0)?,
            added: u64_at(val, 8)?,
            flags: u16_at(val, 16)?,
            fields: Fields::parse(val.get(ENTRY_SIZE..).unwrap_or_default())?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.inode.to_le_bytes().to_vec();
        out.extend(self.added.to_le_bytes());
        out.extend(self.flags.to_le_bytes());
        self.fields.encode(&mut out);
        out
    }

    pub fn sibling(&self) -> Result<Option<u64>> {
        self.fields
            .get(FIELD_SIBLING)
            .map(|raw| u64_at(raw, 0))
            .transpose()
    }

    pub fn set_sibling(&mut self, id: u64) {
        self.fields
            .set(FIELD_SIBLING, DO_NOT_COPY, id.to_le_bytes().to_vec());
    }
}
