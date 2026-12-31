use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::Filesystem;
use super::edit::Edit;
use super::records::{
    EntryRecord, InodeRecord, MAX_NAME, Stream, entry_key, key, named_key, numbered_key,
    sibling_value,
};
use crate::block::{owned_str, terminated, u16_at, u32_at, u64_at, zeroed};
use crate::compression::HEADER_XATTR;
use crate::file::SYMLINK_XATTR;
use crate::tree::Key;
use crate::volume::RecordKey;
use crate::{DeviceMut, DirEntry, Error, FileKind, ROOT_INODE, Result};

const PRIVATE_DIR: u64 = 3;
const FILES: usize = 184;
const DIRECTORIES: usize = 192;
const SYMLINKS: usize = 200;
const OTHERS: usize = 208;
const MAX_EMBEDDED: usize = 3804;
const XATTR_STREAM: u16 = 0x1;
const XATTR_EMBEDDED: u16 = 0x2;
const XATTR_OWNED: u16 = 0x4;
const RESOURCE_FORK: &str = "com.apple.ResourceFork";
const SECURITY: &str = "com.apple.system.Security";
const CLONED: u64 = 0x10;
pub(super) const COMPRESSED: u32 = 0x20;
const EVER_CLONED: u64 = 0x400;
const HAS_SECURITY: u64 = 0x40;
const HAS_FINDER_INFO: u64 = 0x100;
pub(super) const HAS_RESOURCE_FORK: u64 = 0x4000;
pub(super) const NO_RESOURCE_FORK: u64 = 0x8000;

pub struct NewFile<'a> {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub device: u32,
    pub link: Option<&'a str>,
}

#[derive(Default)]
pub struct Attributes {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub flags: Option<u32>,
    pub protection: Option<u32>,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub accessed: Option<u64>,
}

fn check_name(name: &str) -> Result<()> {
    let bad = matches!(name, "" | "." | "..") || name.contains(['/', '\0']);
    if bad || name.len() > MAX_NAME {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn counter(mode: u16) -> usize {
    match mode >> 12 {
        4 => DIRECTORIES,
        8 => FILES,
        10 => SYMLINKS,
        _ => OTHERS,
    }
}

fn dead_name(id: u64) -> String {
    format!("0x{id:x}-dead")
}

impl<D: DeviceMut> Filesystem<D> {
    fn inode_record(&self, volume: usize, id: u64) -> Result<InodeRecord> {
        let found = self.find(&self.records(volume)?, &key(id, RecordKey::INODE))?;
        InodeRecord::parse(id, &found.ok_or(Error::NotFound)?)
    }

    fn put_inode(&mut self, volume: usize, inode: &InodeRecord) -> Result<()> {
        let key = key(inode.id, RecordKey::INODE);
        self.edit_records(volume, &key, Edit::Put(&inode.encode()))
    }

    fn entry_key(&self, volume: usize, directory: u64, name: &str) -> Result<Vec<u8>> {
        let volume = self.volume(volume)?;
        let (hashed, fold) = (volume.has_hashed_names(), volume.is_case_insensitive());
        entry_key(directory, name, hashed, fold)
    }

    fn put_entry(
        &mut self,
        volume: usize,
        directory: u64,
        name: &str,
        entry: &EntryRecord,
    ) -> Result<()> {
        let key = self.entry_key(volume, directory, name)?;
        self.edit_records(volume, &key, Edit::Put(&entry.encode()))
    }

    fn entry(&self, volume: usize, directory: u64, name: &str) -> Result<EntryRecord> {
        let key = self.entry_key(volume, directory, name)?;
        let found = self.find(&self.records(volume)?, &key)?;
        EntryRecord::parse(&found.ok_or(Error::Corrupt("directory entry"))?)
    }

    fn check_directory(&self, volume: usize, id: u64) -> Result<()> {
        if !self.inode_record(volume, id)?.is_dir()? {
            return Err(Error::NotDirectory);
        }
        Ok(())
    }

    fn check_free_name(&self, volume: usize, directory: u64, name: &str) -> Result<()> {
        check_name(name)?;
        self.check_directory(volume, directory)?;
        match self.volume(volume)?.lookup(directory, name) {
            Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(Error::Exists),
        }
    }

    fn touch_directory(&mut self, volume: usize, id: u64, delta: i32) -> Result<()> {
        let mut inode = self.inode_record(volume, id)?;
        inode.add32(InodeRecord::LINKS, delta)?;
        inode.set(InodeRecord::MODIFIED, self.now)?;
        inode.set(InodeRecord::CHANGED, self.now)?;
        self.put_inode(volume, &inode)
    }

    pub fn create(
        &mut self,
        volume: usize,
        directory: u64,
        name: &str,
        file: &NewFile<'_>,
        now: u64,
    ) -> Result<u64> {
        self.begin(volume, now, 0)?;
        self.check_free_name(volume, directory, name)?;
        let kind = FileKind::from_bits(file.mode >> 12)?;
        if (kind == FileKind::Symlink) != file.link.is_some() {
            return Err(Error::InvalidName);
        }
        self.run(|fs| {
            let id = fs.next_id(volume)?;
            let mut inode = InodeRecord::new(id, directory, name, file.mode, now)?;
            inode.set32(InodeRecord::UID, file.uid)?;
            inode.set32(InodeRecord::GID, file.gid)?;
            if kind != FileKind::Directory {
                inode.set32(InodeRecord::LINKS, 1)?;
            }
            if matches!(kind, FileKind::CharDevice | FileKind::BlockDevice) {
                inode.set_device(file.device);
            }
            fs.put_inode(volume, &inode)?;
            if let Some(target) = file.link {
                let mut data = target.as_bytes().to_vec();
                data.push(0);
                fs.put_xattr(volume, id, SYMLINK_XATTR, &data, XATTR_OWNED)?;
            }
            let entry = EntryRecord::new(id, now, file.mode);
            fs.put_entry(volume, directory, name, &entry)?;
            fs.touch_directory(volume, directory, 1)?;
            fs.add(volume, counter(file.mode), 1)?;
            Ok(id)
        })
    }

    pub fn remove(
        &mut self,
        volume: usize,
        directory: u64,
        name: &str,
        keep: bool,
        now: u64,
    ) -> Result<u64> {
        self.begin_small(volume, now)?;
        let entry = self.volume(volume)?.lookup(directory, name)?;
        self.check_removable(volume, &entry)?;
        let slowly = !keep && self.is_in_pieces(volume, &entry)?;
        let id = self.run(|fs| fs.remove_entry(volume, directory, &entry, keep || slowly))?;
        if slowly {
            match self.reclaim(volume, id, now) {
                Ok(()) | Err(Error::NoSpace) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(id)
    }

    fn is_in_pieces(&self, volume: usize, entry: &DirEntry) -> Result<bool> {
        if entry.kind != FileKind::Regular {
            return Ok(false);
        }
        let inode = self.inode_record(volume, entry.inode)?;
        let Some(stream) = inode.stream()?.filter(|stream| stream.size != 0) else {
            return Ok(false);
        };
        Ok(inode.get32(InodeRecord::LINKS)? <= 1
            && self.next_pieces(volume, stream.id, 0, u64::MAX)?.is_some())
    }

    fn free_slowly(&mut self, volume: usize, id: u64, from: u64, to: u64, now: u64) -> Result<()> {
        let block = u64::from(self.container.block_size);
        let Some(mut at) = from.checked_next_multiple_of(block) else {
            return Ok(());
        };
        loop {
            self.begin_small(volume, now)?;
            let mut inode = self.inode_record(volume, id)?;
            let Some(mut stream) = inode.stream()? else {
                return Ok(());
            };
            if self.stream_users(volume, stream.id)? > 1 {
                return Ok(());
            }
            let Some(stop) = self.next_pieces(volume, stream.id, at, to)? else {
                return Ok(());
            };
            self.run(|fs| {
                fs.punch_stream(volume, &mut stream, at, stop)?;
                inode.set_stream(&stream)?;
                fs.put_inode(volume, &inode)
            })?;
            at = stop;
        }
    }

    fn check_removable(&self, volume: usize, entry: &DirEntry) -> Result<()> {
        if entry.kind == FileKind::Directory {
            let inode = self.inode_record(volume, entry.inode)?;
            if inode.get32(InodeRecord::LINKS)? != 0 {
                return Err(Error::NotEmpty);
            }
        }
        Ok(())
    }

    fn remove_entry(
        &mut self,
        volume: usize,
        directory: u64,
        entry: &DirEntry,
        keep: bool,
    ) -> Result<u64> {
        let key = self.entry_key(volume, directory, &entry.name)?;
        let record = self.entry(volume, directory, &entry.name)?;
        self.edit_records(volume, &key, Edit::Remove)?;
        self.touch_directory(volume, directory, -1)?;
        let id = entry.inode;
        if let Some(sibling) = record.sibling()? {
            self.remove_sibling(volume, id, sibling)?;
        }
        let mut inode = self.inode_record(volume, id)?;
        inode.set(InodeRecord::CHANGED, self.now)?;
        if !inode.is_dir()? && inode.get32(InodeRecord::LINKS)? > 1 {
            inode.add32(InodeRecord::LINKS, -1)?;
            if inode.get(InodeRecord::PARENT)? == directory && inode.name() == entry.name.as_bytes()
            {
                let (parent, name) = self.first_sibling(volume, id)?;
                inode.set(InodeRecord::PARENT, parent)?;
                inode.set_name(&name);
            }
            self.put_inode(volume, &inode)?;
            return Ok(id);
        }
        if directory != PRIVATE_DIR {
            self.add(volume, counter(inode.mode()?), -1)?;
        }
        if !keep {
            self.destroy(volume, &inode)?;
            return Ok(id);
        }
        let name = dead_name(id);
        let mode = inode.mode()?;
        if !inode.is_dir()? {
            inode.set32(InodeRecord::LINKS, 0)?;
        }
        inode.set_name(&name);
        self.put_inode(volume, &inode)?;
        self.put_entry(
            volume,
            PRIVATE_DIR,
            &name,
            &EntryRecord::new(id, self.now, mode),
        )?;
        self.touch_directory(volume, PRIVATE_DIR, 1)?;
        Ok(id)
    }

    pub fn remove_tree(
        &mut self,
        volume: usize,
        directory: u64,
        name: &str,
        now: u64,
    ) -> Result<()> {
        let top = self.volume(volume)?.lookup(directory, name)?;
        let mut path = Vec::from([(directory, top)]);
        while let Some((parent, last)) = path.last() {
            let inside = if last.kind == FileKind::Directory {
                let mut entries = self.volume(volume)?.read_dir(last.inode)?;
                entries.next().transpose()?
            } else {
                None
            };
            if let Some(entry) = inside {
                path.push((last.inode, entry));
            } else {
                self.remove(volume, *parent, &last.name, false, now)?;
                path.pop();
            }
        }
        Ok(())
    }

    pub fn reclaim(&mut self, volume: usize, id: u64, now: u64) -> Result<()> {
        let entry = self.volume(volume)?.lookup(PRIVATE_DIR, &dead_name(id))?;
        self.free_slowly(volume, id, 0, u64::MAX, now)?;
        self.begin_small(volume, now)?;
        self.run(|fs| fs.remove_entry(volume, PRIVATE_DIR, &entry, false))?;
        Ok(())
    }

    pub fn reclaim_all(&mut self, volume: usize, now: u64) -> Result<usize> {
        let mut dead = Vec::new();
        for entry in self.volume(volume)?.read_dir(PRIVATE_DIR)? {
            let entry = entry?;
            if entry.name == dead_name(entry.inode) {
                dead.push(entry.inode);
            }
        }
        for id in &dead {
            self.reclaim(volume, *id, now)?;
        }
        Ok(dead.len())
    }

    fn destroy(&mut self, volume: usize, inode: &InodeRecord) -> Result<()> {
        let mut names = Vec::new();
        for name in self.volume(volume)?.xattrs(inode.id)? {
            names.push(name?);
        }
        for name in names {
            self.drop_xattr(volume, inode.id, &name)?;
        }
        if let Some(stream) = inode.stream()? {
            self.remove_stream(volume, stream)?;
        }
        self.edit_records(volume, &key(inode.id, RecordKey::INODE), Edit::Remove)
    }

    fn remove_sibling(&mut self, volume: usize, id: u64, sibling: u64) -> Result<()> {
        let link = numbered_key(id, RecordKey::SIBLING, sibling);
        self.edit_records(volume, &link, Edit::Remove)?;
        self.edit_records(volume, &key(sibling, RecordKey::SIBLING_MAP), Edit::Remove)
    }

    fn add_sibling(&mut self, volume: usize, id: u64, parent: u64, name: &str) -> Result<u64> {
        let sibling = self.next_id(volume)?;
        let link = numbered_key(id, RecordKey::SIBLING, sibling);
        self.edit_records(volume, &link, Edit::Insert(&sibling_value(parent, name)))?;
        let map = key(sibling, RecordKey::SIBLING_MAP);
        self.edit_records(volume, &map, Edit::Insert(&id.to_le_bytes()))?;
        Ok(sibling)
    }

    fn first_sibling(&self, volume: usize, id: u64) -> Result<(u64, String)> {
        const BAD: Error = Error::Corrupt("hard link");
        let target = RecordKey::first(id, RecordKey::SIBLING);
        let cursor = self.volume(volume)?.records()?.ceil(&target)?.ok_or(BAD)?;
        let (key, val) = cursor.record()?;
        if !RecordKey::parse(key)?.same_group(&target) {
            return Err(BAD);
        }
        let len = usize::from(u16_at(val, 8)?);
        let name = val.get(10..).and_then(|tail| tail.get(..len)).ok_or(BAD)?;
        Ok((u64_at(val, 0)?, owned_str(terminated(name)?)?))
    }

    pub fn link(
        &mut self,
        volume: usize,
        id: u64,
        directory: u64,
        name: &str,
        now: u64,
    ) -> Result<()> {
        self.begin(volume, now, 0)?;
        self.check_free_name(volume, directory, name)?;
        let mut inode = self.inode_record(volume, id)?;
        if inode.is_dir()? {
            return Err(Error::IsDirectory);
        }
        self.run(|fs| {
            let mode = inode.mode()?;
            if inode.get32(InodeRecord::LINKS)? == 1 {
                let parent = inode.get(InodeRecord::PARENT)?;
                let first = owned_str(inode.name())?;
                let mut entry = fs.entry(volume, parent, &first)?;
                if entry.sibling()?.is_none() {
                    let sibling = fs.add_sibling(volume, id, parent, &first)?;
                    entry.set_sibling(sibling);
                    fs.put_entry(volume, parent, &first, &entry)?;
                }
            }
            let mut entry = EntryRecord::new(id, now, mode);
            entry.set_sibling(fs.add_sibling(volume, id, directory, name)?);
            fs.put_entry(volume, directory, name, &entry)?;
            fs.touch_directory(volume, directory, 1)?;
            inode.add32(InodeRecord::LINKS, 1)?;
            inode.set(InodeRecord::CHANGED, now)?;
            fs.put_inode(volume, &inode)
        })
    }

    pub fn rename(
        &mut self,
        volume: usize,
        (from, old): (u64, &str),
        (to, new): (u64, &str),
        replace: bool,
        now: u64,
    ) -> Result<Option<u64>> {
        self.begin_small(volume, now)?;
        let source = self.volume(volume)?.lookup(from, old)?;
        check_name(new)?;
        self.check_directory(volume, to)?;
        let target = match self.volume(volume)?.lookup(to, new) {
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
            Ok(found) if from == to && found.name == source.name => None,
            Ok(found) if replace && found.inode == source.inode => return Ok(None),
            Ok(found) if replace => Some(found),
            Ok(_) => return Err(Error::Exists),
        };
        if let Some(target) = &target {
            match (source.kind, target.kind) {
                (FileKind::Directory, FileKind::Directory) => {}
                (FileKind::Directory, _) => return Err(Error::NotDirectory),
                (_, FileKind::Directory) => return Err(Error::IsDirectory),
                _ => {}
            }
            self.check_removable(volume, target)?;
        }
        self.check_not_inside(volume, to, &source)?;
        self.run(|fs| {
            if let Some(target) = &target {
                let keep = target.kind != FileKind::Directory;
                fs.remove_entry(volume, to, target, keep)?;
            }
            fs.move_entry(volume, (from, &source), (to, new))?;
            Ok(target.map(|target| target.inode))
        })
    }

    pub fn exchange(
        &mut self,
        volume: usize,
        (left, left_name): (u64, &str),
        (right, right_name): (u64, &str),
        now: u64,
    ) -> Result<()> {
        self.begin_small(volume, now)?;
        let first = self.volume(volume)?.lookup(left, left_name)?;
        let second = self.volume(volume)?.lookup(right, right_name)?;
        if first.inode == second.inode {
            return Ok(());
        }
        self.check_not_inside(volume, right, &first)?;
        self.check_not_inside(volume, left, &second)?;
        self.run(|fs| {
            let first_entry = fs.entry(volume, left, &first.name)?;
            let second_entry = fs.entry(volume, right, &second.name)?;
            fs.place_entry(volume, (left, &first), first_entry, (right, &second.name))?;
            fs.place_entry(volume, (right, &second), second_entry, (left, &first.name))?;
            fs.touch_directory(volume, left, 0)?;
            if left != right {
                fs.touch_directory(volume, right, 0)?;
            }
            Ok(())
        })
    }

    fn check_not_inside(&self, volume: usize, directory: u64, entry: &DirEntry) -> Result<()> {
        let mut above = directory;
        while entry.kind == FileKind::Directory && above != ROOT_INODE {
            if above == entry.inode {
                return Err(Error::InvalidName);
            }
            above = self.inode_record(volume, above)?.get(InodeRecord::PARENT)?;
        }
        Ok(())
    }

    fn move_entry(
        &mut self,
        volume: usize,
        (from, source): (u64, &DirEntry),
        (to, new): (u64, &str),
    ) -> Result<()> {
        let entry = self.entry(volume, from, &source.name)?;
        let key = self.entry_key(volume, from, &source.name)?;
        self.edit_records(volume, &key, Edit::Remove)?;
        self.place_entry(volume, (from, source), entry, (to, new))?;
        self.touch_directory(volume, from, if from == to { 0 } else { -1 })?;
        if from != to {
            self.touch_directory(volume, to, 1)?;
        }
        Ok(())
    }

    fn place_entry(
        &mut self,
        volume: usize,
        (from, source): (u64, &DirEntry),
        mut entry: EntryRecord,
        (to, new): (u64, &str),
    ) -> Result<()> {
        let now = self.now;
        if from != to {
            entry.added = now;
        }
        self.put_entry(volume, to, new, &entry)?;
        if let Some(sibling) = entry.sibling()? {
            let link = numbered_key(source.inode, RecordKey::SIBLING, sibling);
            self.edit_records(volume, &link, Edit::Put(&sibling_value(to, new)))?;
        }
        let mut inode = self.inode_record(volume, source.inode)?;
        let primary =
            inode.get(InodeRecord::PARENT)? == from && inode.name() == source.name.as_bytes();
        if primary {
            inode.set(InodeRecord::PARENT, to)?;
            inode.set_name(new);
        }
        inode.set(InodeRecord::CHANGED, now)?;
        self.put_inode(volume, &inode)
    }

    pub fn set_attributes(
        &mut self,
        volume: usize,
        id: u64,
        new: &Attributes,
        now: u64,
    ) -> Result<()> {
        self.begin_small(volume, now)?;
        let mut inode = self.inode_record(volume, id)?;
        let flags = match new.flags {
            Some(flags) if flags & COMPRESSED != 0 => {
                match self.volume(volume)?.xattr_source(id, HEADER_XATTR) {
                    Ok(_) => Some(flags),
                    Err(Error::NotFound) => Some(flags & !COMPRESSED),
                    Err(error) => return Err(error),
                }
            }
            flags => flags,
        };
        self.run(|fs| {
            if let Some(mode) = new.mode {
                let kind = inode.mode()? & 0xf000;
                inode.set_mode(kind | (mode & 0xfff))?;
            }
            for (at, value) in [
                (InodeRecord::UID, new.uid),
                (InodeRecord::GID, new.gid),
                (InodeRecord::FLAGS, flags),
                (InodeRecord::PROTECTION, new.protection),
            ] {
                if let Some(value) = value {
                    inode.set32(at, value)?;
                }
            }
            for (at, value) in [
                (InodeRecord::CREATED, new.created),
                (InodeRecord::MODIFIED, new.modified),
                (InodeRecord::ACCESSED, new.accessed),
            ] {
                if let Some(value) = value {
                    inode.set(at, value)?;
                }
            }
            inode.set(InodeRecord::CHANGED, now)?;
            fs.put_inode(volume, &inode)
        })
    }

    /// Unlike other attributes this does not change the time of the last change.
    pub fn set_accessed(&mut self, volume: usize, id: u64, accessed: u64) -> Result<()> {
        self.begin_small(volume, accessed)?;
        let mut inode = self.inode_record(volume, id)?;
        self.run(|fs| {
            inode.set(InodeRecord::ACCESSED, accessed)?;
            fs.put_inode(volume, &inode)
        })
    }

    fn file_stream(&mut self, volume: usize, inode: &InodeRecord) -> Result<Stream> {
        match inode.stream()? {
            Some(stream) => self.own_stream(volume, stream),
            None => self.create_stream(volume, inode.get(InodeRecord::STREAM)?),
        }
    }

    fn check_file(&self, volume: usize, id: u64) -> Result<InodeRecord> {
        let inode = self.inode_record(volume, id)?;
        match inode.mode()? >> 12 {
            8 => Ok(inode),
            4 => Err(Error::IsDirectory),
            _ => Err(Error::InvalidName),
        }
    }

    pub fn write(
        &mut self,
        volume: usize,
        id: u64,
        offset: u64,
        data: &[u8],
        now: u64,
    ) -> Result<()> {
        self.write_back(volume, id, offset, data, now, now)
    }

    pub fn write_back(
        &mut self,
        volume: usize,
        id: u64,
        offset: u64,
        data: &[u8],
        modified: u64,
        now: u64,
    ) -> Result<()> {
        self.check_size(offset.checked_add(data.len() as u64))?;
        let blocks = data.len() as u64 / u64::from(self.container.block_size) + 2;
        let blocks = blocks + blocks / 4;
        self.begin(volume, now, blocks)?;
        let mut inode = self.check_file(volume, id)?;
        self.begin_rewrite(volume, &inode, blocks, now)?;
        self.run(|fs| {
            fs.decompress(volume, &mut inode)?;
            let mut stream = fs.file_stream(volume, &inode)?;
            fs.write_stream(volume, &mut stream, offset, data)?;
            fs.put_changed_file(volume, &mut inode, &stream, modified)
        })
    }

    pub fn clone_file(
        &mut self,
        volume: usize,
        id: u64,
        directory: u64,
        name: &str,
        now: u64,
    ) -> Result<u64> {
        self.begin(volume, now, 0)?;
        self.check_free_name(volume, directory, name)?;
        let mut source = self.inode_record(volume, id)?;
        let is_directory = source.is_dir()?;
        if let Some(stream) = source.stream()? {
            let extents = self.count_extents(volume, stream.id)?;
            self.begin(volume, now, extents)?;
        }
        if !matches!(source.mode()? >> 12, 4 | 8 | 10) {
            return Err(Error::InvalidName);
        }
        self.run(|fs| {
            let new = fs.next_id(volume)?;
            let stream = source.stream()?;
            if stream.is_none() {
                source.set(InodeRecord::STREAM, new)?;
            }
            if let Some(stream) = stream {
                let shared = fs.share_stream(volume, &stream)?;
                source.set_internal(EVER_CLONED, true)?;
                fs.put_inode(volume, &source)?;
                source.set_internal(CLONED, true)?;
                source.set_stream(&shared)?;
                source.set(InodeRecord::STREAM, shared.id)?;
            }
            source.id = new;
            source.set(InodeRecord::PARENT, directory)?;
            source.set32(InodeRecord::LINKS, u32::from(!is_directory))?;
            source.set(InodeRecord::CHANGED, fs.now)?;
            source.set_internal(HAS_SECURITY, false)?;
            source.set_name(name);
            fs.put_inode(volume, &source)?;
            let mut names = Vec::new();
            for name in fs.volume(volume)?.xattrs(id)? {
                let name = name?;
                if name != SECURITY {
                    names.push(name);
                }
            }
            for name in names {
                let raw = named_key(id, RecordKey::XATTR, &name);
                let old = fs.find(&fs.records(volume)?, &raw)?;
                let old = old.ok_or(Error::Corrupt("extended attribute"))?;
                let data = fs.volume(volume)?.xattr(id, &name)?;
                let owned = u16_at(&old, 0)? & XATTR_OWNED;
                fs.put_xattr(volume, new, &name, &data, owned)?;
            }
            let entry = EntryRecord::new(new, fs.now, source.mode()?);
            fs.put_entry(volume, directory, name, &entry)?;
            fs.touch_directory(volume, directory, 1)?;
            fs.add(volume, counter(source.mode()?), 1)?;
            Ok(new)
        })
    }

    fn begin_rewrite(
        &mut self,
        volume: usize,
        inode: &InodeRecord,
        blocks: u64,
        now: u64,
    ) -> Result<()> {
        const RECORDS_SHARE: u64 = 32;
        let mut need = 0;
        if inode.get32(InodeRecord::FLAGS)? & COMPRESSED != 0 {
            let size = self.volume(volume)?.inode(inode.id)?.size;
            let plain = size.div_ceil(self.container.block_size.into());
            need += plain + plain / RECORDS_SHARE;
        }
        if let Some(stream) = inode.stream()?
            && self.stream_users(volume, stream.id)? > 1
        {
            need += self.count_extents(volume, stream.id)?;
        }
        if need == 0 {
            return Ok(());
        }
        self.begin(volume, now, need.saturating_add(blocks))
    }

    fn decompress(&mut self, volume: usize, inode: &mut InodeRecord) -> Result<()> {
        const STEP: u64 = 1 << 20;
        if inode.get32(InodeRecord::FLAGS)? & COMPRESSED == 0 {
            return Ok(());
        }
        let source = self.volume(volume)?.inode(inode.id)?;
        if source.compressed.is_none() {
            return Ok(());
        }
        let mut stream = self.file_stream(volume, inode)?;
        let mut at = 0;
        while at < source.size {
            let mut data = zeroed(STEP.min(source.size - at) as usize)?;
            if self.volume(volume)?.read(&source, at, &mut data)? != data.len() {
                return Err(Error::Corrupt("compressed file"));
            }
            self.write_stream(volume, &mut stream, at, &data)?;
            at += data.len() as u64;
        }
        for name in [HEADER_XATTR, RESOURCE_FORK] {
            self.drop_xattr(volume, inode.id, name)?;
        }
        inode.set_plain()?;
        self.put_changed_file(volume, inode, &stream, self.now)
    }

    fn put_changed_file(
        &mut self,
        volume: usize,
        inode: &mut InodeRecord,
        stream: &Stream,
        modified: u64,
    ) -> Result<()> {
        inode.set_stream(stream)?;
        if inode.get(InodeRecord::STREAM)? != stream.id {
            inode.set(InodeRecord::STREAM, stream.id)?;
            inode.set_internal(CLONED, true)?;
        }
        let generation = inode.get32(InodeRecord::GENERATION)?;
        inode.set32(InodeRecord::GENERATION, generation.wrapping_add(1))?;
        inode.set(InodeRecord::MODIFIED, modified)?;
        let changed = inode.get(InodeRecord::CHANGED)?.max(modified);
        inode.set(InodeRecord::CHANGED, changed)?;
        self.put_inode(volume, inode)
    }

    fn check_size(&self, size: Option<u64>) -> Result<()> {
        let end =
            size.and_then(|size| size.checked_next_multiple_of(self.container.block_size.into()));
        if end.is_none_or(|end| end >= i64::MAX as u64) {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    pub fn resize(&mut self, volume: usize, id: u64, size: u64, now: u64) -> Result<()> {
        self.check_size(Some(size))?;
        self.begin_small(volume, now)?;
        self.check_file(volume, id)?;
        self.free_slowly(volume, id, size, u64::MAX, now)?;
        self.begin_small(volume, now)?;
        let mut inode = self.check_file(volume, id)?;
        self.begin_rewrite(volume, &inode, 0, now)?;
        self.run(|fs| {
            fs.decompress(volume, &mut inode)?;
            let mut stream = fs.file_stream(volume, &inode)?;
            fs.resize_stream(volume, &mut stream, size)?;
            fs.put_changed_file(volume, &mut inode, &stream, fs.now)
        })
    }

    pub fn punch_hole(
        &mut self,
        volume: usize,
        id: u64,
        from: u64,
        to: u64,
        now: u64,
    ) -> Result<()> {
        self.begin_small(volume, now)?;
        self.check_file(volume, id)?;
        self.free_slowly(volume, id, from, to, now)?;
        self.begin_small(volume, now)?;
        let mut inode = self.check_file(volume, id)?;
        self.begin_rewrite(volume, &inode, 0, now)?;
        self.run(|fs| {
            fs.decompress(volume, &mut inode)?;
            let mut stream = fs.file_stream(volume, &inode)?;
            fs.punch_stream(volume, &mut stream, from, to)?;
            fs.put_changed_file(volume, &mut inode, &stream, fs.now)
        })
    }

    pub fn set_xattr(
        &mut self,
        volume: usize,
        id: u64,
        name: &str,
        data: &[u8],
        now: u64,
    ) -> Result<()> {
        let blocks = data.len() as u64 / u64::from(self.container.block_size) + 2;
        self.begin(volume, now, blocks)?;
        if name.is_empty() || name.len() > MAX_NAME || name.contains('\0') {
            return Err(Error::InvalidName);
        }
        self.inode_record(volume, id)?;
        self.run(|fs| {
            fs.drop_xattr(volume, id, name)?;
            fs.put_xattr(volume, id, name, data, 0)?;
            fs.note_xattr(volume, id, name, true)
        })
    }

    pub fn write_xattr(
        &mut self,
        volume: usize,
        id: u64,
        name: &str,
        offset: u64,
        data: &[u8],
        now: u64,
    ) -> Result<()> {
        let key = named_key(id, RecordKey::XATTR, name);
        let old = self.find(&self.records(volume)?, &key)?;
        let stream = match &old {
            Some(val) if u16_at(val, 0)? & XATTR_STREAM != 0 => {
                let raw = val.get(12..).unwrap_or_default();
                Some(Stream::parse(u64_at(val, 4)?, raw)?)
            }
            _ => None,
        };
        let (Some(mut val), Some(mut stream)) = (old, stream) else {
            let mut whole = match self.volume(volume)?.xattr(id, name) {
                Err(Error::NotFound) => Vec::new(),
                old => old?,
            };
            let start = usize::try_from(offset).map_err(|_| Error::NoSpace)?;
            let end = start.checked_add(data.len()).ok_or(Error::NoSpace)?;
            if end > whole.len() {
                let more = end - whole.len();
                whole.try_reserve(more).map_err(|_| Error::OutOfMemory)?;
                whole.resize(end, 0);
            }
            whole
                .get_mut(start..end)
                .ok_or(Error::NoSpace)?
                .copy_from_slice(data);
            return self.set_xattr(volume, id, name, &whole, now);
        };
        let blocks = data.len() as u64 / u64::from(self.container.block_size) + 2;
        self.begin(volume, now, blocks)?;
        self.run(|fs| {
            fs.write_stream(volume, &mut stream, offset, data)?;
            val.truncate(12);
            val.extend(stream.encode());
            fs.edit_records(volume, &key, Edit::Put(&val))?;
            fs.note_xattr(volume, id, name, true)
        })
    }

    pub fn remove_xattr(&mut self, volume: usize, id: u64, name: &str, now: u64) -> Result<()> {
        self.begin_small(volume, now)?;
        self.volume(volume)?.xattr_source(id, name)?;
        self.run(|fs| {
            fs.drop_xattr(volume, id, name)?;
            fs.note_xattr(volume, id, name, false)
        })
    }

    fn note_xattr(&mut self, volume: usize, id: u64, name: &str, set: bool) -> Result<()> {
        let mut inode = self.inode_record(volume, id)?;
        inode.set(InodeRecord::CHANGED, self.now)?;
        match name {
            RESOURCE_FORK => {
                inode.set_internal(HAS_RESOURCE_FORK, set)?;
                inode.set_internal(NO_RESOURCE_FORK, !set)?;
            }
            SECURITY => inode.set_internal(HAS_SECURITY, set)?,
            "com.apple.FinderInfo" => inode.set_internal(HAS_FINDER_INFO, set)?,
            _ => {}
        }
        self.put_inode(volume, &inode)
    }

    fn put_xattr(
        &mut self,
        volume: usize,
        id: u64,
        name: &str,
        data: &[u8],
        owned: u16,
    ) -> Result<()> {
        let mut val;
        if data.len() <= MAX_EMBEDDED {
            val = (XATTR_EMBEDDED | owned).to_le_bytes().to_vec();
            val.extend((data.len() as u16).to_le_bytes());
            val.extend(data);
        } else {
            let stream_id = self.next_id(volume)?;
            let mut stream = self.empty_stream(volume, stream_id)?;
            self.write_stream(volume, &mut stream, 0, data)?;
            val = (XATTR_STREAM | owned).to_le_bytes().to_vec();
            val.extend(48u16.to_le_bytes());
            val.extend(stream_id.to_le_bytes());
            val.extend(stream.encode());
        }
        self.edit_records(
            volume,
            &named_key(id, RecordKey::XATTR, name),
            Edit::Put(&val),
        )
    }

    fn drop_xattr(&mut self, volume: usize, id: u64, name: &str) -> Result<()> {
        let key = named_key(id, RecordKey::XATTR, name);
        let Some(val) = self.find(&self.records(volume)?, &key)? else {
            return Ok(());
        };
        if u32_at(&val, 0)? as u16 & XATTR_STREAM != 0 {
            let raw = val.get(12..).unwrap_or_default();
            let stream = Stream::parse(u64_at(&val, 4)?, raw)?;
            self.remove_stream(volume, stream)?;
        }
        self.edit_records(volume, &key, Edit::Remove)
    }
}
