use alloc::vec::Vec;

use super::edit::{Edit, Target};
use super::node::Order;
use super::records::{Stream, key, numbered_key};
use super::{Filesystem, Owner};
use crate::block::{ObjectType, put_u32, put_u64, u32_at, u64_at, zeroed};
use crate::crypto::{UNIT, first_unit};
use crate::tree::Key;
use crate::volume::RecordKey;
use crate::{DeviceMut, Error, Result};

const BAD_REFERENCE: Error = Error::Corrupt("block reference");
const LENGTH: u64 = u64::MAX >> 8;
const TWEAK: u64 = 1 << 56;
const KIND_SHIFT: u32 = 60;
const NEW: u8 = 1;
const UPDATE: u8 = 2;
pub(super) const SOFTWARE_KEY: u64 = 4;
const NO_OWNER: u64 = u64::MAX;

#[derive(Clone, Copy)]
struct Extent {
    start: u64,
    len: u64,
    flags: u64,
    block: u64,
    crypto: u64,
}

impl Extent {
    fn value(&self) -> [u8; 24] {
        let mut out = [0; 24];
        let words = [self.len | self.flags, self.block, self.crypto];
        for (slot, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *slot = word.to_le_bytes();
        }
        out
    }
}

#[derive(Clone, Copy)]
pub(super) struct Reference {
    start: u64,
    len: u64,
    kind: u8,
    owner: u64,
    count: i32,
}

impl Reference {
    pub fn parse(key: &[u8], val: &[u8]) -> Result<Self> {
        let head = u64_at(val, 0)?;
        Ok(Self {
            start: RecordKey::parse(key)?.id,
            len: head & (u64::MAX >> 4),
            kind: (head >> KIND_SHIFT) as u8,
            owner: u64_at(val, 8)?,
            count: u32_at(val, 16)? as i32,
        })
    }

    pub fn new_blocks(&self) -> Option<(u64, u64)> {
        (self.kind == NEW).then_some((self.start, self.len))
    }

    fn end(&self) -> u64 {
        self.start + self.len
    }

    fn cut(&self, start: u64, end: u64) -> Self {
        let start = start.max(self.start);
        Self {
            start,
            len: end.min(self.end()).saturating_sub(start),
            ..*self
        }
    }
}

impl<D: DeviceMut> Filesystem<D> {
    fn extents(&self, volume: usize, stream: u64, from: u64, to: u64) -> Result<Vec<Extent>> {
        const AT_ONCE: usize = 256;
        let volume = self.volume(volume)?;
        let target = RecordKey {
            id: stream,
            kind: RecordKey::EXTENT,
            offset: from,
        };
        let mut cursor = volume.records()?.floor(&target)?;
        let mut found = Vec::new();
        if cursor.is_none() {
            cursor = volume.records()?.ceil(&target)?;
        }
        let Some(mut cursor) = cursor else {
            return Ok(found);
        };
        loop {
            let (key, val) = cursor.record()?;
            let key = RecordKey::parse(key)?;
            if key.same_group(&target) {
                let head = u64_at(val, 0)?;
                let extent = Extent {
                    start: key.offset,
                    len: head & LENGTH,
                    flags: head & !LENGTH,
                    block: u64_at(val, 8)?,
                    crypto: u64_at(val, 16)?,
                };
                if extent.start >= to {
                    break;
                }
                let size = u64::from(self.container.block_size);
                let last = extent.block.checked_add(extent.len / size);
                let end = extent.start.checked_add(extent.len).filter(|_| {
                    extent.len.is_multiple_of(size)
                        && (extent.block == 0
                            || last.is_some_and(|last| last <= self.container.block_count))
                });
                if end.ok_or(Error::Corrupt("file extent"))? > from {
                    found.push(extent);
                }
            } else if key > target {
                break;
            }
            if found.len() >= AT_ONCE || !cursor.advance::<RecordKey>()? {
                break;
            }
        }
        Ok(found)
    }

    pub(super) fn references(&self, volume: usize) -> Result<Target> {
        Ok(Target {
            root: u64_at(&self.state(volume)?.data, 144)?,
            physical: true,
            owner: Owner::Volume(volume),
            order: Order::Records { hashed: false },
            subtype: ObjectType::ExtentRefs,
        })
    }

    fn set_references(&mut self, volume: usize, target: &Target) -> Result<()> {
        put_u64(&mut self.state_mut(volume)?.data, 144, target.root)
    }

    fn put_reference(&mut self, target: &mut Target, reference: &Reference) -> Result<()> {
        if reference.len == 0 {
            return Ok(());
        }
        let mut val = [0; 20];
        let head = reference.len | u64::from(reference.kind) << KIND_SHIFT;
        put_u64(&mut val, 0, head)?;
        put_u64(&mut val, 8, reference.owner)?;
        put_u32(&mut val, 16, reference.count as u32)?;
        let key = key(reference.start, RecordKey::EXTENT_REF);
        target.root = self.edit(target, &key, Edit::Put(&val))?;
        Ok(())
    }

    fn reference_before(&self, target: &Target, block: u64) -> Result<Option<Reference>> {
        let found = self.floor(target, &key(block, RecordKey::EXTENT_REF))?;
        let Some((key, val)) = found else {
            return Ok(None);
        };
        let found = Reference::parse(&key, &val)?;
        let end = found.start.checked_add(found.len);
        if end.is_none_or(|end| end > self.container.block_count) {
            return Err(BAD_REFERENCE);
        }
        Ok(Some(found))
    }

    fn cut_reference(
        &mut self,
        target: &mut Target,
        found: &Reference,
        at: u64,
        stop: u64,
    ) -> Result<Reference> {
        if found.start < at {
            self.put_reference(target, &found.cut(0, at))?;
        } else {
            let key = key(found.start, RecordKey::EXTENT_REF);
            target.root = self.edit(target, &key, Edit::Remove)?;
        }
        self.put_reference(target, &found.cut(stop, u64::MAX))?;
        Ok(found.cut(at, stop))
    }

    fn next_reference(&self, target: &Target, at: u64, end: u64) -> Result<u64> {
        let first = RecordKey::first(at, RecordKey::EXTENT_REF);
        Ok(match self.tree(target)?.ceil(&first)? {
            Some(cursor) => end.min(RecordKey::parse(cursor.record()?.0)?.id),
            None => end,
        })
    }

    pub(super) fn merge_reference(
        &mut self,
        volume: usize,
        target: &mut Target,
        old: &Reference,
    ) -> Result<()> {
        let mut at = old.start;
        while at < old.end() {
            let found = self.reference_before(target, at)?;
            let Some(found) = found.filter(|found| found.end() > at) else {
                let stop = self.next_reference(target, at, old.end())?;
                self.put_reference(target, &old.cut(at, stop))?;
                at = stop;
                continue;
            };
            if found.kind != UPDATE {
                return Err(Error::Corrupt("file block has two owners"));
            }
            let stop = old.end().min(found.end());
            let update = self.cut_reference(target, &found, at, stop)?;
            let sum = Reference {
                count: old.count.checked_add(update.count).ok_or(BAD_REFERENCE)?,
                ..old.cut(at, stop)
            };
            if sum.count != 0 {
                self.put_reference(target, &sum)?;
            } else if sum.kind == NEW {
                self.free(Owner::Volume(volume), (at, stop - at))?;
            }
            at = stop;
        }
        Ok(())
    }

    fn add_reference(&mut self, volume: usize, owner: u64, start: u64, len: u64) -> Result<()> {
        let mut target = self.references(volume)?;
        let before = self.reference_before(&target, start)?.filter(|before| {
            before.end() == start && (before.kind, before.owner, before.count) == (NEW, owner, 1)
        });
        let reference = match before {
            Some(before) => Reference {
                len: before.len + len,
                ..before
            },
            None => Reference {
                start,
                len,
                kind: NEW,
                owner,
                count: 1,
            },
        };
        self.put_reference(&mut target, &reference)?;
        self.set_references(volume, &target)
    }

    fn change_reference(&mut self, volume: usize, start: u64, len: u64, delta: i32) -> Result<()> {
        let mut target = self.references(volume)?;
        let change = Reference {
            start,
            len,
            kind: UPDATE,
            owner: NO_OWNER,
            count: delta,
        };
        let mut at = start;
        while at < change.end() {
            let found = self.reference_before(&target, at)?;
            if let Some(found) = found.filter(|found| found.end() > at) {
                let stop = change.end().min(found.end());
                let mut middle = self.cut_reference(&mut target, &found, at, stop)?;
                middle.count = middle.count.checked_add(delta).ok_or(BAD_REFERENCE)?;
                if middle.count != 0 {
                    self.put_reference(&mut target, &middle)?;
                } else if middle.kind == NEW {
                    self.free(Owner::Volume(volume), (at, stop - at))?;
                }
                at = stop;
                continue;
            }
            if self.last_snapshot(Owner::Volume(volume))? == 0 {
                return Err(Error::Corrupt("file block without a reference"));
            }
            let stop = self.next_reference(&target, at, change.end())?;
            self.put_reference(&mut target, &change.cut(at, stop))?;
            at = stop;
        }
        self.set_references(volume, &target)
    }

    fn put_extent(&mut self, volume: usize, stream: u64, extent: &Extent) -> Result<()> {
        let key = numbered_key(stream, RecordKey::EXTENT, extent.start);
        self.edit_records(volume, &key, Edit::Put(&extent.value()))
    }

    fn punch(&mut self, volume: usize, stream: &mut Stream, from: u64, to: u64) -> Result<()> {
        let block = u64::from(self.container.block_size);
        loop {
            let found = self.extents(volume, stream.id, from, to)?;
            if found.is_empty() {
                return Ok(());
            }
            for extent in found {
                let end = extent.start + extent.len;
                let (cut_from, cut_to) = (from.max(extent.start), to.min(end));
                if extent.start < cut_from {
                    let left = Extent {
                        len: cut_from - extent.start,
                        ..extent
                    };
                    self.put_extent(volume, stream.id, &left)?;
                } else {
                    let key = numbered_key(stream.id, RecordKey::EXTENT, extent.start);
                    self.edit_records(volume, &key, Edit::Remove)?;
                }
                let skipped = (cut_to - extent.start) / block;
                if cut_to < end {
                    let moved = |at: u64| if at == 0 { 0 } else { at + skipped };
                    let right = Extent {
                        start: cut_to,
                        len: end - cut_to,
                        block: moved(extent.block),
                        crypto: moved(extent.crypto),
                        ..extent
                    };
                    self.put_extent(volume, stream.id, &right)?;
                }
                if extent.block == 0 {
                    stream.sparse = stream.sparse.saturating_sub(cut_to - cut_from);
                } else {
                    let start = extent.block + (cut_from - extent.start) / block;
                    self.change_reference(volume, start, (cut_to - cut_from) / block, -1)?;
                }
            }
        }
    }

    pub(super) fn punch_stream(
        &mut self,
        volume: usize,
        stream: &mut Stream,
        from: u64,
        to: u64,
    ) -> Result<()> {
        let block = u64::from(self.container.block_size);
        let to = to.min(stream.allocated);
        let to = to - to % block;
        let from = from.checked_next_multiple_of(block);
        let Some(from) = from.filter(|from| *from < to) else {
            return Ok(());
        };
        self.punch(volume, stream, from, to)?;
        stream.sparse += to - from;

        let mut hole = (from, to);
        if let Some(last) = from.checked_sub(1) {
            let before = self.extents(volume, stream.id, last, from)?;
            if let Some(before) = before.first().filter(|before| before.block == 0) {
                hole.0 = before.start;
            }
        }
        let after = self.extents(volume, stream.id, to, to.saturating_add(1))?;
        if let Some(after) = after.first().filter(|after| after.block == 0) {
            let key = numbered_key(stream.id, RecordKey::EXTENT, after.start);
            self.edit_records(volume, &key, Edit::Remove)?;
            hole.1 = after.start + after.len;
        }
        let hole = Extent {
            start: hole.0,
            len: hole.1 - hole.0,
            flags: 0,
            block: 0,
            crypto: 0,
        };
        self.put_extent(volume, stream.id, &hole)
    }

    fn add_hole(&mut self, volume: usize, stream: &mut Stream, to: u64) -> Result<()> {
        if to <= stream.allocated {
            return Ok(());
        }
        let hole = Extent {
            start: stream.allocated,
            len: to - stream.allocated,
            flags: 0,
            block: 0,
            crypto: 0,
        };
        let before = match stream.allocated.checked_sub(1) {
            Some(last) => self.extents(volume, stream.id, last, stream.allocated)?,
            None => Vec::new(),
        };
        let hole_len = hole.len;
        let hole = match before.first() {
            Some(before) if before.block == 0 => Extent {
                len: before.len + hole.len,
                ..*before
            },
            _ => hole,
        };
        self.put_extent(volume, stream.id, &hole)?;
        stream.sparse += hole_len;
        stream.allocated = to;
        Ok(())
    }

    fn add_extent(
        &mut self,
        volume: usize,
        stream: &Stream,
        at: u64,
        run: (u64, u64),
        crypto: u64,
    ) -> Result<()> {
        let size = u64::from(self.container.block_size);
        let before = match at.checked_sub(1) {
            Some(last) => self.extents(volume, stream.id, last, at)?,
            None => Vec::new(),
        };
        let encrypted = self.key(Owner::Volume(volume))?.is_some();
        let joined = before.first().filter(|before| {
            before.block != 0
                && before.start + before.len == at
                && before.block + before.len / size == run.0
                && (!encrypted || before.crypto + before.len / size == crypto)
        });
        let extent = match joined {
            Some(before) => Extent {
                len: before.len + run.1 * size,
                ..*before
            },
            None => Extent {
                start: at,
                len: run.1 * size,
                flags: if encrypted { TWEAK } else { 0 },
                block: run.0,
                crypto,
            },
        };
        self.put_extent(volume, stream.id, &extent)?;
        self.add_reference(volume, stream.id, run.0, run.1)
    }

    fn write_blocks(&self, volume: usize, block: u64, crypto: u64, data: &[u8]) -> Result<()> {
        const AT_ONCE: usize = 1 << 17;
        let size = self.container.block_size;
        let device = &self.container.device;
        let Some(key) = self.key(Owner::Volume(volume))? else {
            return device.write_through(block, data);
        };
        let mut buf = zeroed(data.len().min(AT_ONCE))?;
        for (index, part) in data.chunks(AT_ONCE).enumerate() {
            let done = index * AT_ONCE;
            let out = buf.get_mut(..part.len()).ok_or(Error::Failed)?;
            out.copy_from_slice(part);
            key.encrypt(first_unit(crypto, size) + (done / UNIT) as u64, out)?;
            device.write_through(block + done as u64 / u64::from(size), out)?;
        }
        Ok(())
    }

    fn edge(
        &self,
        volume: usize,
        stream: &Stream,
        at: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut block = zeroed(self.container.block_size as usize)?;
        self.volume(volume)?
            .read_stream(stream.id, stream.size, at, &mut block)?;
        let from = offset.saturating_sub(at) as usize;
        let skip = at.saturating_sub(offset) as usize;
        let source = data.get(skip..).unwrap_or_default();
        let place = block.get_mut(from..).unwrap_or_default();
        for (to, from) in place.iter_mut().zip(source) {
            *to = *from;
        }
        Ok(block)
    }

    pub(super) fn write_stream(
        &mut self,
        volume: usize,
        stream: &mut Stream,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let size = u64::from(self.container.block_size);
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end < i64::MAX as u64)
            .ok_or(Error::TooLarge)?;
        let first = offset - offset % size;
        let last = end.next_multiple_of(size);
        if first > stream.size && !stream.size.is_multiple_of(size) {
            self.clear_tail(volume, stream)?;
        }
        self.add_hole(volume, stream, first)?;

        let partial = |at: u64| at < offset || (at + size > end && at < end);
        let mut edges: [Option<(u64, Vec<u8>)>; 2] = [None, None];
        for (slot, at) in edges.iter_mut().zip([first, last - size]) {
            if partial(at) {
                *slot = Some((at, self.edge(volume, stream, at, offset, data)?));
            }
        }
        let old = self.extents(volume, stream.id, first, last)?;
        let reuse = old.first().filter(|extent| {
            let start = extent.block + (first - extent.start.min(first)) / size;
            extent.block != 0
                && extent.start <= first
                && extent.start + extent.len >= last
                && self.space.is_fresh_run(start, (last - first) / size)
        });
        let reuse = reuse.map(|extent| {
            let skip = (first - extent.start) / size;
            (extent.block + skip, extent.crypto + skip)
        });
        let reuse = match reuse {
            Some((block, _)) if self.has_one_user(volume, block, (last - first) / size)? => reuse,
            _ => None,
        };
        if reuse.is_none() {
            self.punch(volume, stream, first, last)?;
        }
        let mut at = first;
        while at < last {
            let want = (last - at) / size;
            let (run, crypto) = match reuse {
                Some((block, crypto)) => ((block, want), crypto),
                None => {
                    let run = self.allocate(Owner::Volume(volume), want)?;
                    let encrypted = self.key(Owner::Volume(volume))?.is_some();
                    (run, if encrypted { run.0 } else { 0 })
                }
            };
            let mut step = at;
            let stop = at + run.1 * size;
            while step < stop {
                let skip = (step - at) / size;
                let (block, crypto) = (run.0 + skip, crypto + skip);
                let edge = edges.iter().flatten().find(|(edge, _)| *edge == step);
                if let Some((_, edge)) = edge {
                    self.write_blocks(volume, block, crypto, edge)?;
                    step += size;
                    continue;
                }
                let to = if edges
                    .iter()
                    .flatten()
                    .any(|(edge, _)| *edge > step && *edge < stop)
                {
                    last - size
                } else {
                    stop
                };
                let part = data.get((step - offset) as usize..(to - offset) as usize);
                self.write_blocks(volume, block, crypto, part.ok_or(Error::Failed)?)?;
                step = to;
            }
            if reuse.is_none() {
                self.add_extent(volume, stream, at, run, crypto)?;
            }
            at = stop;
        }
        stream.allocated = stream.allocated.max(last);
        stream.size = stream.size.max(end);
        stream.written = stream.written.wrapping_add(data.len() as u64);
        Ok(())
    }

    fn clear_tail(&mut self, volume: usize, stream: &mut Stream) -> Result<()> {
        let size = u64::from(self.container.block_size);
        let start = stream.size - stream.size % size;
        let last = self.extents(volume, stream.id, start, start + size)?;
        if last.first().is_none_or(|extent| extent.block == 0) {
            return Ok(());
        }
        let used = (stream.size - start) as usize;
        let mut data = zeroed(used)?;
        self.volume(volume)?
            .read_stream(stream.id, stream.size, start, &mut data)?;
        self.write_stream(volume, stream, start, &data)
    }

    pub(super) fn resize_stream(
        &mut self,
        volume: usize,
        stream: &mut Stream,
        size: u64,
    ) -> Result<()> {
        let block = u64::from(self.container.block_size);
        let end = size
            .checked_next_multiple_of(block)
            .filter(|end| *end < i64::MAX as u64);
        let end = end.ok_or(Error::TooLarge)?;
        if size < stream.size {
            self.punch(volume, stream, end, u64::MAX)?;
            stream.allocated = stream.allocated.min(end);
            stream.size = size;
            if !size.is_multiple_of(block) {
                self.clear_tail(volume, stream)?;
            }
        } else if size > stream.size {
            if !stream.size.is_multiple_of(block) {
                self.clear_tail(volume, stream)?;
            }
            self.add_hole(volume, stream, end)?;
            stream.size = size;
        }
        Ok(())
    }

    fn has_one_user(&self, volume: usize, block: u64, count: u64) -> Result<bool> {
        let found = self.reference_before(&self.references(volume)?, block)?;
        Ok(found.is_some_and(|found| found.count == 1 && found.end() >= block + count))
    }

    pub(super) fn share_stream(&mut self, volume: usize, old: &Stream) -> Result<Stream> {
        let id = self.next_id(volume)?;
        self.create_stream(volume, id)?;
        let size = u64::from(self.container.block_size);
        let mut at = 0;
        loop {
            let found = self.extents(volume, old.id, at, u64::MAX)?;
            let Some(last) = found.last() else {
                return Ok(Stream { id, ..*old });
            };
            at = last.start + last.len;
            for extent in &found {
                self.put_extent(volume, id, extent)?;
                if extent.block != 0 {
                    self.change_reference(volume, extent.block, extent.len / size, 1)?;
                }
            }
        }
    }

    pub(super) fn stream_users(&self, volume: usize, id: u64) -> Result<u32> {
        let count = self.find(&self.records(volume)?, &key(id, RecordKey::STREAM))?;
        count.map_or(Ok(1), |val| u32_at(&val, 0))
    }

    pub(super) fn count_extents(&self, volume: usize, id: u64) -> Result<u64> {
        let (mut at, mut count) = (0, 0);
        loop {
            let found = self.extents(volume, id, at, u64::MAX)?;
            let Some(last) = found.last() else {
                return Ok(count);
            };
            at = last.start + last.len;
            count += found.len() as u64;
        }
    }

    pub(super) fn next_pieces(
        &self,
        volume: usize,
        id: u64,
        from: u64,
        to: u64,
    ) -> Result<Option<u64>> {
        const PIECES: usize = 32;
        let found = self.extents(volume, id, from, to)?;
        let mut pieces = found.iter().filter(|extent| extent.block != 0);
        let last = pieces.nth(PIECES - 1).map(|last| last.start + last.len);
        Ok(last.filter(|last| *last < to && pieces.next().is_some()))
    }

    pub(super) fn own_stream(&mut self, volume: usize, stream: Stream) -> Result<Stream> {
        let at = key(stream.id, RecordKey::STREAM);
        let count = self.stream_users(volume, stream.id)?;
        if count <= 1 {
            return Ok(stream);
        }
        let new = self.share_stream(volume, &stream)?;
        self.edit_records(volume, &at, Edit::Put(&(count - 1).to_le_bytes()))?;
        Ok(new)
    }

    pub(super) fn create_stream(&mut self, volume: usize, id: u64) -> Result<Stream> {
        let count = 1u32.to_le_bytes();
        self.edit_records(volume, &key(id, RecordKey::STREAM), Edit::Insert(&count))?;
        self.empty_stream(volume, id)
    }

    pub(super) fn empty_stream(&self, volume: usize, id: u64) -> Result<Stream> {
        let encrypted = self.key(Owner::Volume(volume))?.is_some();
        Ok(Stream {
            id,
            crypto: if encrypted { SOFTWARE_KEY } else { 0 },
            ..Stream::default()
        })
    }

    pub(super) fn remove_stream(&mut self, volume: usize, mut stream: Stream) -> Result<()> {
        let at = key(stream.id, RecordKey::STREAM);
        let target = self.records(volume)?;
        if let Some(count) = self.find(&target, &at)? {
            let count = u32_at(&count, 0)?;
            if count > 1 {
                let count = (count - 1).to_le_bytes();
                return self.edit_records(volume, &at, Edit::Put(&count));
            }
            self.edit_records(volume, &at, Edit::Remove)?;
        }
        self.punch(volume, &mut stream, 0, u64::MAX)
    }
}
