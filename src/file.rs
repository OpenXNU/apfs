use alloc::string::String;
use alloc::vec::Vec;

use unicode_normalization::char::{canonical_combining_class, decompose_canonical};

use crate::block::{array_at, owned_str, terminated, u16_at, u32_at, u64_at, zeroed};
use crate::compression::{Compressed, FORK_XATTR, HEADER_XATTR};
use crate::crypto::{UNIT, first_unit};
use crate::tree::{Cursor, Key, Space, Tree};
use crate::volume::RecordKey;
use crate::{Device, Error, ROOT_INODE, Result, Volume};

const NAME_HASH: u32 = !0x3ff;
pub(crate) const FIELD_STREAM: u8 = 8;
pub(crate) const FIELD_SPARSE: u8 = 13;
pub(crate) const FIELD_DEVICE: u8 = 14;
const FLAG_COMPRESSED: u32 = 0x20;
const XATTR_STREAM: u16 = 0x1;
const XATTR_EMBEDDED: u16 = 0x2;
pub(crate) const SYMLINK_XATTR: &str = "com.apple.fs.symlink";
const MAX_XATTR: u64 = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Fifo = 1,
    CharDevice = 2,
    Directory = 4,
    BlockDevice = 6,
    Regular = 8,
    Symlink = 10,
    Socket = 12,
    Whiteout = 14,
}

impl FileKind {
    pub(crate) fn from_bits(bits: u16) -> Result<Self> {
        Ok(match bits {
            1 => Self::Fifo,
            2 => Self::CharDevice,
            4 => Self::Directory,
            6 => Self::BlockDevice,
            8 => Self::Regular,
            10 => Self::Symlink,
            12 => Self::Socket,
            14 => Self::Whiteout,
            _ => return Err(Error::Corrupt("file type")),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub id: u64,
    pub parent: u64,
    pub kind: FileKind,
    pub mode: u16,
    pub size: u64,
    pub links: u32,
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub device: u32,
    pub protection: u32,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub accessed: u64,
    pub allocated: u64,
    pub(crate) stream: u64,
    pub(crate) compressed: Option<Compressed>,
}

impl Inode {
    fn parse(id: u64, val: &[u8]) -> Result<Self> {
        let mode = u16_at(val, 80)?;
        let fields = val.get(92..).ok_or(Error::Corrupt("inode"))?;
        let number = |kind, at| find_field(fields, kind)?.map_or(Ok(0), |field| u64_at(field, at));
        Ok(Self {
            id,
            parent: u64_at(val, 0)?,
            stream: u64_at(val, 8)?,
            compressed: None,
            protection: u32_at(val, 60)?,
            created: u64_at(val, 16)?,
            modified: u64_at(val, 24)?,
            changed: u64_at(val, 32)?,
            accessed: u64_at(val, 40)?,
            links: u32_at(val, 56)?,
            flags: u32_at(val, 68)?,
            uid: u32_at(val, 72)?,
            gid: u32_at(val, 76)?,
            mode,
            kind: FileKind::from_bits(mode >> 12)?,
            size: number(FIELD_STREAM, 0)?,
            allocated: number(FIELD_STREAM, 8)?.saturating_sub(number(FIELD_SPARSE, 0)?),
            device: match find_field(fields, FIELD_DEVICE)? {
                Some(field) => u32_at(field, 0)?,
                None => 0,
            },
        })
    }

    pub fn is_compressed(&self) -> bool {
        self.flags & FLAG_COMPRESSED != 0
    }
}

fn find_field(fields: &[u8], want: u8) -> Result<Option<&[u8]>> {
    if fields.is_empty() {
        return Ok(None);
    }
    let count = usize::from(u16_at(fields, 0)?);
    let mut at = 4 + count * 4;
    for index in 0..count {
        let [kind, _] = u16_at(fields, 4 + index * 4)?.to_le_bytes();
        let size = usize::from(u16_at(fields, 6 + index * 4)?);
        let data = fields.get(at..).and_then(|tail| tail.get(..size));
        let data = data.ok_or(Error::Corrupt("extended field"))?;
        if kind == want {
            return Ok(Some(data));
        }
        at += size.next_multiple_of(8);
    }
    Ok(None)
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub inode: u64,
    pub kind: FileKind,
    pub position: u64,
}

struct Group<'c, D> {
    cursor: Option<Cursor<'c, D>>,
    key: RecordKey,
}

impl<'c, D: Device> Group<'c, D> {
    fn open(volume: &Volume<'c, D>, id: u64, kind: u8) -> Result<Self> {
        let key = RecordKey::first(id, kind);
        Ok(Self {
            cursor: volume.records()?.ceil(&key)?,
            key,
        })
    }

    fn next<T>(&mut self, parse: impl FnOnce(&[u8], &[u8]) -> Result<T>) -> Option<Result<T>> {
        let mut cursor = self.cursor.take()?;
        let step = || -> Result<Option<T>> {
            let (raw, val) = cursor.record()?;
            if !RecordKey::parse(raw)?.same_group(&self.key) {
                return Ok(None);
            }
            let item = parse(raw.get(8..).unwrap_or_default(), val)?;
            if cursor.advance::<RecordKey>()? {
                self.cursor = Some(cursor);
            }
            Ok(Some(item))
        };
        step().transpose()
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct NameKey {
    id: u64,
    kind: u8,
    hash: u32,
}

impl Key for NameKey {
    fn parse(raw: &[u8]) -> Result<Self> {
        let RecordKey { id, kind, .. } = RecordKey::parse(raw)?;
        let hash = if kind == RecordKey::DIR_ENTRY {
            u32_at(raw, 8)? & NAME_HASH
        } else {
            0
        };
        Ok(Self { id, kind, hash })
    }
}

fn fold_case(letter: char) -> impl Iterator<Item = char> {
    let (fixed, letter) = match letter {
        '\u{131}' | '\u{13a0}'..='\u{13f5}' => (Some(letter), None),
        '\u{13f8}'..='\u{13fd}' => (char::from_u32(letter as u32 - 8), None),
        '\u{ab70}'..='\u{abbf}' => (char::from_u32(letter as u32 - 0x97d0), None),
        '\u{1e9e}' => (None, Some('\u{df}')),
        _ => (None, Some(letter)),
    };
    let folded = letter.into_iter().flat_map(char::to_uppercase);
    fixed.into_iter().chain(folded.flat_map(char::to_lowercase))
}

struct Letters(Vec<char>);

impl Letters {
    fn push(&mut self, letter: char) -> Result<()> {
        let mut result = Ok(());
        decompose_canonical(letter, |part| {
            if self.0.try_reserve(1).is_ok() {
                self.0.push(part);
            } else {
                result = Err(Error::OutOfMemory);
            }
        });
        result
    }

    fn order(&mut self) {
        let class = |letter: Option<&char>| letter.map_or(0, |c| canonical_combining_class(*c));
        for end in 1..self.0.len() {
            let mark = class(self.0.get(end));
            let mut at = end;
            while mark != 0 && at > 0 && class(self.0.get(at - 1)) > mark {
                self.0.swap(at - 1, at);
                at -= 1;
            }
        }
    }
}

fn normalized(name: &str, fold: bool) -> Result<Vec<char>> {
    let mut letters = Letters(Vec::new());
    name.chars().try_for_each(|letter| letters.push(letter))?;
    letters.order();
    if fold {
        let mut folded = Letters(Vec::new());
        letters
            .0
            .into_iter()
            .flat_map(fold_case)
            .try_for_each(|letter| folded.push(letter))?;
        folded.order();
        letters = folded;
    }
    Ok(letters.0)
}

fn hash_letters(letters: impl Iterator<Item = char>) -> u32 {
    let hash = letters
        .flat_map(|letter| u32::from(letter).to_le_bytes())
        .fold(u32::MAX, |crc, byte| {
            (0..8).fold(crc ^ u32::from(byte), |crc, _| {
                (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg())
            })
        });
    hash << 10
}

pub(crate) fn name_hash(name: &str, fold: bool) -> Result<u32> {
    if !name.is_ascii() {
        return Ok(hash_letters(normalized(name, fold)?.into_iter()));
    }
    Ok(if fold {
        hash_letters(name.chars().map(|letter| letter.to_ascii_lowercase()))
    } else {
        hash_letters(name.chars())
    })
}

pub(crate) fn same_name(left: &str, right: &str, fold: bool) -> Result<bool> {
    if left == right || (fold && left.eq_ignore_ascii_case(right)) {
        return Ok(true);
    }
    if left.is_ascii() && right.is_ascii() {
        return Ok(false);
    }
    Ok(normalized(left, fold)? == normalized(right, fold)?)
}

const SAME_HASH: u32 = 8;

fn dir_entry(key: &[u8], val: &[u8], hashed: bool) -> Result<DirEntry> {
    let (len, start) = if hashed {
        ((u32_at(key, 0)? & 0x3ff) as usize, 4)
    } else {
        (usize::from(u16_at(key, 0)?), 2)
    };
    let name = key.get(start..).and_then(|tail| tail.get(..len));
    let name = terminated(name.ok_or(Error::Corrupt("directory entry"))?)?;
    if name.contains(&b'/') {
        return Err(Error::Corrupt("directory entry"));
    }
    Ok(DirEntry {
        name: owned_str(name)?,
        inode: u64_at(val, 0)?,
        kind: FileKind::from_bits(u16_at(val, 16)? & 0xf)?,
        position: 0,
    })
}

pub struct ReadDir<'c, D> {
    group: Group<'c, D>,
    hashed: bool,
    skip: u64,
    next: u64,
}

impl<D: Device> ReadDir<'_, D> {
    fn number(&mut self, key: &[u8]) -> Result<u64> {
        let first = if self.hashed {
            u64::from(u32_at(key, 0)?) << SAME_HASH
        } else {
            0
        };
        let at = self.next.max(first);
        self.next = at + 1;
        Ok(at)
    }
}

impl<D: Device> Iterator for ReadDir<'_, D> {
    type Item = Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let mut raw = [0; 4];
            let hashed = self.hashed;
            let entry = self.group.next(|key, val| {
                raw = array_at(key, 0)?;
                dir_entry(key, val, hashed)
            })?;
            let numbered = entry.and_then(|mut entry| {
                entry.position = self.number(&raw)? + 1;
                Ok(entry)
            });
            match numbered {
                Ok(entry) if entry.position <= self.skip => {}
                other => return Some(other),
            }
        }
    }
}

pub(crate) enum XattrData {
    Embedded(Vec<u8>),
    Stream { id: u64, size: u64 },
}

pub struct Xattrs<'c, D> {
    group: Group<'c, D>,
}

fn xattr_name(key: &[u8]) -> Result<&[u8]> {
    let len = usize::from(u16_at(key, 0)?);
    let name = key.get(2..).and_then(|tail| tail.get(..len));
    terminated(name.ok_or(Error::Corrupt("extended attribute"))?)
}

fn xattr_data(val: &[u8]) -> Result<XattrData> {
    let flags = u16_at(val, 0)?;
    let len = usize::from(u16_at(val, 2)?);
    let data = val.get(4..).and_then(|tail| tail.get(..len));
    let data = data.ok_or(Error::Corrupt("extended attribute"))?;
    match flags & (XATTR_STREAM | XATTR_EMBEDDED) {
        XATTR_EMBEDDED => {
            let mut copy = zeroed(data.len())?;
            copy.copy_from_slice(data);
            Ok(XattrData::Embedded(copy))
        }
        XATTR_STREAM => Ok(XattrData::Stream {
            id: u64_at(data, 0)?,
            size: u64_at(data, 8)?,
        }),
        _ => Err(Error::Corrupt("extended attribute flags")),
    }
}

impl<D: Device> Iterator for Xattrs<'_, D> {
    type Item = Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        self.group.next(|key, _| owned_str(xattr_name(key)?))
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SealedExtentKey {
    id: u64,
    offset: u64,
}

impl Key for SealedExtentKey {
    fn parse(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            id: u64_at(raw, 0)?,
            offset: u64_at(raw, 8)?,
        })
    }
}

struct Extent {
    start: u64,
    len: u64,
    block: u64,
    crypto: u64,
}

impl<'c, D: Device> Volume<'c, D> {
    pub fn inode(&self, id: u64) -> Result<Inode> {
        let mut inode = Group::open(self, id, RecordKey::INODE)?
            .next(|_, val| Inode::parse(id, val))
            .unwrap_or(Err(Error::NotFound))?;
        if inode.is_compressed() && inode.kind == FileKind::Regular {
            match self.xattr(id, HEADER_XATTR) {
                Ok(header) => {
                    let header = Compressed::parse(&header)?;
                    inode.size = header.size;
                    inode.allocated = self.fork_size(id)?;
                    inode.compressed = Some(header);
                }
                Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(inode)
    }

    fn fork_size(&self, id: u64) -> Result<u64> {
        match self.xattr_source(id, FORK_XATTR) {
            Ok(XattrData::Stream { size, .. }) => {
                Ok(size.next_multiple_of(self.container.block_size.into()))
            }
            Ok(XattrData::Embedded(_)) | Err(Error::NotFound) => Ok(0),
            Err(error) => Err(error),
        }
    }

    pub fn read_dir(&self, id: u64) -> Result<ReadDir<'c, D>> {
        self.read_dir_from(id, 0)
    }

    pub fn read_dir_from(&self, id: u64, position: u64) -> Result<ReadDir<'c, D>> {
        let hashed = self.has_hashed_names();
        let group = if hashed {
            let target = NameKey {
                id,
                kind: RecordKey::DIR_ENTRY,
                hash: (position >> SAME_HASH) as u32 & NAME_HASH,
            };
            Group {
                cursor: self.records()?.ceil(&target)?,
                key: RecordKey::first(id, RecordKey::DIR_ENTRY),
            }
        } else {
            Group::open(self, id, RecordKey::DIR_ENTRY)?
        };
        Ok(ReadDir {
            group,
            hashed,
            skip: position,
            next: 0,
        })
    }

    pub fn lookup(&self, directory: u64, name: &str) -> Result<DirEntry> {
        let fold = self.is_case_insensitive();
        if self.has_hashed_names() {
            return self.lookup_hashed(directory, name, fold);
        }
        for entry in self.read_dir(directory)? {
            let entry = entry?;
            if same_name(&entry.name, name, fold)? {
                return Ok(entry);
            }
        }
        Err(Error::NotFound)
    }

    fn lookup_hashed(&self, directory: u64, name: &str, fold: bool) -> Result<DirEntry> {
        let target = NameKey {
            id: directory,
            kind: RecordKey::DIR_ENTRY,
            hash: name_hash(name, fold)?,
        };
        let mut cursor = self.records()?.ceil(&target)?.ok_or(Error::NotFound)?;
        loop {
            let (raw, val) = cursor.record()?;
            if NameKey::parse(raw)? != target {
                return Err(Error::NotFound);
            }
            let entry = dir_entry(raw.get(8..).unwrap_or_default(), val, true)?;
            if same_name(&entry.name, name, fold)? {
                return Ok(entry);
            }
            if !cursor.advance::<NameKey>()? {
                return Err(Error::NotFound);
            }
        }
    }

    pub fn resolve(&self, path: &str) -> Result<Inode> {
        let id = path
            .split('/')
            .filter(|part| !part.is_empty())
            .try_fold(ROOT_INODE, |dir, part| {
                self.lookup(dir, part).map(|entry| entry.inode)
            })?;
        self.inode(id)
    }

    pub fn read(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match &inode.compressed {
            Some(file) => self.read_compressed(inode.id, file, offset, buf),
            None => self.read_stream(inode.stream, inode.size, offset, buf),
        }
    }

    pub fn xattrs(&self, id: u64) -> Result<Xattrs<'c, D>> {
        Ok(Xattrs {
            group: Group::open(self, id, RecordKey::XATTR)?,
        })
    }

    pub(crate) fn xattr_source(&self, id: u64, name: &str) -> Result<XattrData> {
        let mut group = Group::open(self, id, RecordKey::XATTR)?;
        while let Some(found) = group.next(|key, val| {
            (xattr_name(key)? == name.as_bytes())
                .then(|| xattr_data(val))
                .transpose()
        }) {
            if let Some(data) = found? {
                return Ok(data);
            }
        }
        Err(Error::NotFound)
    }

    pub fn xattr(&self, id: u64, name: &str) -> Result<Vec<u8>> {
        match self.xattr_source(id, name)? {
            XattrData::Embedded(data) => Ok(data),
            XattrData::Stream { size, .. } if size > MAX_XATTR => {
                Err(Error::Unsupported("extended attribute size"))
            }
            XattrData::Stream { id, size } => {
                let mut data = zeroed(size as usize)?;
                self.read_stream(id, size, 0, &mut data)?;
                Ok(data)
            }
        }
    }

    pub fn read_link(&self, id: u64) -> Result<String> {
        owned_str(terminated(&self.xattr(id, SYMLINK_XATTR)?)?)
    }

    fn extent(&self, stream: u64, offset: u64) -> Result<Option<Extent>> {
        let cursor = if self.is_sealed() {
            let tree = Tree {
                container: self.container,
                root: self.extent_tree,
                space: Space::Physical,
            };
            tree.floor(&SealedExtentKey { id: stream, offset })?
        } else {
            self.records()?.floor(&RecordKey {
                id: stream,
                kind: RecordKey::EXTENT,
                offset,
            })?
        };
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        let (key, val) = cursor.record()?;
        let start = if self.is_sealed() {
            let key = SealedExtentKey::parse(key)?;
            (key.id == stream).then_some(key.offset)
        } else {
            let key = RecordKey::parse(key)?;
            (key.id == stream && key.kind == RecordKey::EXTENT).then_some(key.offset)
        };
        let Some(start) = start else {
            return Ok(None);
        };
        let len = u64_at(val, 0)? & (u64::MAX >> 8);
        let size = u64::from(self.container.block_size());
        if len == 0 || !len.is_multiple_of(size) || !start.is_multiple_of(size) {
            return Err(Error::Corrupt("extent"));
        }
        Ok(Some(Extent {
            start,
            len,
            block: u64_at(val, 8)?,
            crypto: if self.is_sealed() {
                0
            } else {
                u64_at(val, 16)?
            },
        }))
    }

    fn read_extent(&self, extent: &Extent, skip: u64, buf: &mut [u8]) -> Result<()> {
        let Some(key) = self.key() else {
            return self.container.read_bytes(extent.block, skip, buf);
        };
        let first = first_unit(extent.crypto, self.container.block_size());
        let mut at = skip;
        let mut rest = buf;
        while !rest.is_empty() {
            let (unit, inside) = (at / UNIT as u64, (at % UNIT as u64) as usize);
            let whole = rest.len() - rest.len() % UNIT;
            let len = if inside == 0 && whole != 0 {
                whole
            } else {
                rest.len().min(UNIT - inside)
            };
            let (part, tail) = rest.split_at_mut_checked(len).ok_or(Error::Read)?;
            if inside == 0 && whole != 0 {
                self.container.read_bytes(extent.block, at, part)?;
                key.decrypt(first.wrapping_add(unit), part)?;
            } else {
                let mut copy = [0; UNIT];
                let start = unit * UNIT as u64;
                self.container.read_bytes(extent.block, start, &mut copy)?;
                key.decrypt(first.wrapping_add(unit), &mut copy)?;
                let source = copy.iter().skip(inside);
                part.iter_mut()
                    .zip(source)
                    .for_each(|(to, from)| *to = *from);
            }
            at += len as u64;
            rest = tail;
        }
        Ok(())
    }

    pub(crate) fn read_stream(
        &self,
        stream: u64,
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let total = usize::try_from(size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let total = total.min(buf.len());
        let mut rest = buf.get_mut(..total).unwrap_or_default();
        let mut at = offset;
        while !rest.is_empty() {
            let extent = self
                .extent(stream, at)?
                .filter(|extent| at - extent.start < extent.len);
            let run = match &extent {
                Some(extent) => extent.len - (at - extent.start),
                None => {
                    let block = u64::from(self.container.block_size());
                    block - at % block
                }
            };
            let len = usize::try_from(run).unwrap_or(usize::MAX).min(rest.len());
            let (part, tail) = rest.split_at_mut_checked(len).ok_or(Error::Read)?;
            match extent {
                Some(extent) if extent.block != 0 => {
                    self.read_extent(&extent, at - extent.start, part)?;
                }
                _ => part.fill(0),
            }
            at += len as u64;
            rest = tail;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_matches_unicode() {
        use caseless::Caseless;
        let mut wrong = String::new();
        for letter in '\0'..'\u{a7c0}' {
            if !fold_case(letter).eq(core::iter::once(letter).default_case_fold()) {
                wrong.push(letter);
            }
        }
        assert_eq!(wrong, "");
    }

    #[test]
    fn names_fold_only_when_asked() {
        assert_eq!(name_hash("System", true), name_hash("sYSTEM", true));
        assert_ne!(name_hash("System", false), name_hash("sYSTEM", false));
        assert_eq!(name_hash("System", false).unwrap() >> 10, 0x0019_334c);
        assert_eq!(name_hash("\u{e9}", false), name_hash("e\u{301}", false));
        assert!(same_name("\u{e9}", "e\u{301}", false).unwrap());
        assert!(same_name("stra\u{df}e", "STRASSE", true).unwrap());
        assert!(same_name("\u{c9}t\u{e9}", "\u{e9}T\u{c9}", true).unwrap());
        assert!(!same_name("a", "A", false).unwrap());
    }

    #[test]
    fn normalization_matches_the_library() {
        use unicode_normalization::UnicodeNormalization;
        for name in [
            "a\u{301}\u{323}\u{307}b\u{5b0}\u{5bc}\u{5b7}",
            "\u{1e69}\u{ac01}\u{1fc3}\u{345}\u{301}",
            "\u{323}\u{301}\u{308}\u{30a}\u{327}",
        ] {
            assert!(normalized(name, false).unwrap().into_iter().eq(name.nfd()));
            let folded = name.nfd().flat_map(fold_case).nfd();
            assert!(normalized(name, true).unwrap().into_iter().eq(folded));
        }
    }

    #[test]
    fn fields_are_found_after_padding() {
        let fields = [
            2, 0, 16, 0, 4, 2, 3, 0, 8, 0x20, 8, 0, b'a', b'b', 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0,
            0, 0,
        ];
        assert_eq!(find_field(&fields, 4), Ok(Some(&b"ab\0"[..])));
        assert_eq!(
            find_field(&fields, 8),
            Ok(Some(&[5, 0, 0, 0, 0, 0, 0, 0][..]))
        );
        assert_eq!(find_field(&fields, 14), Ok(None));
        assert!(find_field(&fields[..20], 8).is_err());
        assert_eq!(find_field(&[], 8), Ok(None));
    }
}
