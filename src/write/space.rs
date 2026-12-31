use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::Overlay;
use super::node::{Change, Layout, Record, new_info, put_info};
use crate::block::{
    EPHEMERAL, ObjectType, PHYSICAL, checksum_valid, finish, put_u16, put_u32, put_u64, u16_at,
    u32_at, u64_at, zeroed,
};
use crate::tree::{INFO, MAX_DEPTH, Node, Shape};
use crate::{Container, Device, DeviceMut, Error, Result};

const NO_INDEX: u16 = 0xffff;
const POOL_QUEUE: usize = 200;
const MAIN_QUEUE: usize = 240;
const KEPT_CHECKPOINTS: u64 = 4;
const GOOD_RUN: u64 = 64;
const MAPPING_SIZE: usize = 40;
const LAST_MAP: u32 = 1;
const QUEUE_FLAGS: u32 = 0xe;
const QUEUE_ENTRY: usize = 36;

pub(super) type Run = (u64, u64);

#[derive(Default)]
struct Bitmap(Vec<u8>);

impl Bitmap {
    fn word(&self, bit: u64) -> u64 {
        let at = (bit / 64) as usize * 8;
        u64_at(&self.0, at).unwrap_or(u64::MAX) >> (bit % 64)
    }

    fn find(&self, from: u64, end: u64, need: u64, want: u64) -> Option<Run> {
        let mut at = from;
        while at < end {
            let word = self.word(at);
            let left = 64 - at % 64;
            if word & 1 != 0 {
                at += u64::from(word.trailing_ones()).min(left);
                continue;
            }
            let mut len = 0;
            while at + len < end && len < want {
                let word = self.word(at + len);
                let left = 64 - (at + len) % 64;
                let free = u64::from(word.trailing_zeros()).min(left);
                len += free;
                if free < left {
                    break;
                }
            }
            let len = len.min(end - at).min(want);
            if len >= need.min(want) {
                return Some((at, len));
            }
            at += len.max(1);
        }
        None
    }

    fn set(&mut self, (start, len): Run, used: bool) -> Result<()> {
        for bit in start..start + len {
            let byte = self.0.get_mut((bit / 8) as usize);
            let byte = byte.ok_or(Error::Corrupt("bitmap range"))?;
            let mask = 1 << (bit % 8);
            if (*byte & mask != 0) == used {
                return Err(Error::Corrupt("block allocated or freed twice"));
            }
            *byte ^= mask;
        }
        Ok(())
    }
}

struct Chunk {
    xid: u64,
    first: u64,
    blocks: u32,
    free: u32,
    reserved: u32,
    bitmap_at: u64,
    bitmap: Option<Bitmap>,
    dirty: bool,
}

#[derive(Default)]
struct Queue {
    runs: BTreeMap<(u64, u64), u64>,
    total: u64,
    info: Vec<u8>,
    root: u64,
    spare: Vec<u64>,
}

impl Queue {
    fn add(&mut self, xid: u64, (start, len): Run) {
        self.total += len;
        let before = self.runs.range(..(xid, start)).next_back();
        let joined = before
            .filter(|((x, at), count)| *x == xid && at + *count == start)
            .map(|(key, count)| (*key, *count));
        let (key, len) = match joined {
            Some((key, count)) => (key, count + len),
            None => ((xid, start), len),
        };
        let next = (xid, key.1 + len);
        let len = len + self.runs.remove(&next).unwrap_or(0);
        self.runs.insert(key, len);
    }

    fn oldest(&self) -> Option<u64> {
        self.runs.keys().next().map(|(xid, _)| *xid)
    }

    fn take(&mut self, xid: u64) -> Option<Run> {
        let (key, len) = self.runs.first_key_value().map(|(key, len)| (*key, *len))?;
        if key.0 > xid {
            return None;
        }
        self.runs.remove(&key);
        self.total -= len;
        Some((key.1, len))
    }
}

pub(super) struct Object {
    kind: u32,
    subtype: u32,
    fs: u64,
    oid: u64,
    data: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Space {
    raw: Vec<u8>,
    oid: u64,
    block_size: u64,
    chunks: Vec<Chunk>,
    chunks_per_info: usize,
    infos: Vec<u64>,
    free: u64,
    queue: Queue,
    waiting: u64,
    pool_base: u64,
    pool_blocks: u64,
    pool_free: u64,
    pool_queue: Queue,
    pool_bitmap: Bitmap,
    pool_dirty: bool,
    dirty_chunks: usize,
    fresh: BTreeMap<u64, u64>,
    retired: Vec<Run>,
    cursor: u64,
    others: Vec<Object>,
}

fn check_ring<D>(container: &Container<D>, base: u64, ring: [u32; 4]) -> Result<()> {
    let [blocks, next, first, len] = ring;
    let end = base.checked_add(blocks.into());
    if end.is_none_or(|end| end > container.block_count)
        || next >= blocks
        || first >= blocks
        || len > blocks
    {
        return Err(Error::Corrupt("checkpoint"));
    }
    Ok(())
}

fn check_queue(queue: &Queue, (base, blocks): Run) -> Result<()> {
    let inside = |(&(_, start), &len): (&(u64, u64), &u64)| {
        let end = start.checked_add(len);
        len != 0 && start >= base && end.is_some_and(|end| end <= base + blocks)
    };
    if !queue.runs.iter().all(inside) {
        return Err(Error::Corrupt("free queue"));
    }
    Ok(())
}

fn read_checkpoint<D: Device>(container: &Container<D>, nx: &[u8]) -> Result<Vec<Object>> {
    const BAD: Error = Error::Corrupt("checkpoint");
    let ring = u64::from(u32_at(nx, 104)?);
    let base = u64_at(nx, 112)?;
    let first = u64::from(u32_at(nx, 136)?);
    let len = u64::from(u32_at(nx, 140)?);
    let field = |at| u32_at(nx, at);
    let descriptors = [field(104)?, field(128)?, field(136)?, field(140)?];
    let data = [field(108)?, field(132)?, field(144)?, field(148)?];
    check_ring(container, base, descriptors)?;
    check_ring(container, u64_at(nx, 120)?, data)?;
    let mut objects = Vec::new();
    for index in 0..len.saturating_sub(1) {
        let map =
            container.read_object(base + (first + index) % ring, ObjectType::CheckpointMap)?;
        let count = u32_at(&map, 36)? as usize;
        for entry in 0..count {
            let at = 40 + entry * MAPPING_SIZE;
            let size = u32_at(&map, at + 8)? as usize;
            let block = container.block_size() as usize;
            if size == 0 || size > 64 * block || !size.is_multiple_of(block) {
                return Err(BAD);
            }
            let mut data = zeroed(size)?;
            container.read_bytes(u64_at(&map, at + 32)?, 0, &mut data)?;
            let oid = u64_at(&map, at + 24)?;
            if !checksum_valid(&data) || u64_at(&data, 8)? != oid {
                return Err(BAD);
            }
            objects.push(Object {
                kind: u32_at(&map, at)?,
                subtype: u32_at(&map, at + 4)?,
                fs: u64_at(&map, at + 16)?,
                oid,
                data,
            });
        }
    }
    Ok(objects)
}

fn read_queue(objects: &mut Vec<Object>, raw: &[u8], at: usize) -> Result<Queue> {
    let root = u64_at(raw, at + 8)?;
    let mut queue = Queue {
        root,
        ..Queue::default()
    };
    if root == 0 {
        if u64_at(raw, at)? != 0 {
            return Err(Error::Corrupt("free queue count"));
        }
        queue.info = new_info(u32_at(raw, 32)? as usize, QUEUE_FLAGS, 16, 8)?;
        return Ok(queue);
    }
    let mut take = |oid: u64| -> Result<Vec<u8>> {
        let index = objects.iter().position(|object| object.oid == oid);
        let index = index.ok_or(Error::Corrupt("free queue node is missing"))?;
        Ok(objects.swap_remove(index).data)
    };
    let node = Node::parse_root(take(root)?)?;
    let shape = node.shape;
    queue.info = node
        .data
        .get(node.data.len() - INFO..)
        .unwrap_or_default()
        .to_vec();
    let mut pending = alloc::vec![node];
    while let Some(node) = pending.pop() {
        for index in 0..node.count {
            let (key, val) = node.record(index)?;
            if node.level > 0 {
                let child = u64_at(val.unwrap_or_default(), 0)?;
                queue.spare.push(child);
                pending.push(Node::parse(take(child)?, shape, false)?);
                continue;
            }
            let count = val.map_or(Ok(1), |val| u64_at(val, 0))?;
            queue.runs.insert((u64_at(key, 0)?, u64_at(key, 8)?), count);
        }
        if pending.len() > 4096 {
            return Err(Error::Corrupt("free queue"));
        }
    }
    queue.total = u64_at(raw, at)?;
    let total = queue
        .runs
        .values()
        .try_fold(0u64, |sum, len| sum.checked_add(*len));
    if total != Some(queue.total) {
        return Err(Error::Corrupt("free queue count"));
    }
    Ok(queue)
}

impl Space {
    pub fn load<D: Device>(container: &Container<D>, nx: &[u8]) -> Result<Self> {
        const BAD: Error = Error::Corrupt("space manager");
        let mut objects = read_checkpoint(container, nx)?;
        let oid = u64_at(nx, 152)?;
        let index = objects.iter().position(|object| object.oid == oid);
        let raw = objects.swap_remove(index.ok_or(BAD)?).data;
        let block = container.block_size() as usize;
        let first = u32_at(&raw, 80)? as usize;
        if u64_at(&raw, 96)? != 0 || u32_at(&raw, 68)? != 0 {
            return Err(Error::Unsupported("writing to this container size or kind"));
        }
        if u32_at(&raw, 32)? as usize != block || u32_at(&raw, 36)? as usize != block * 8 {
            return Err(BAD);
        }
        let mut infos = Vec::new();
        let mut chunks = Vec::new();
        for index in 0..u32_at(&raw, 64)? as usize {
            let at = u64_at(&raw, first + index * 8)?;
            let info = container.read_object(at, ObjectType::ChunkInfo)?;
            for index in 0..u32_at(&info, 36)? as usize {
                let at = 40 + index * 32;
                let count = u32_at(&info, at + 20)?;
                chunks.push(Chunk {
                    xid: u64_at(&info, at)?,
                    first: u64_at(&info, at + 8)?,
                    blocks: u32_at(&info, at + 16)? & 0xf_ffff,
                    free: count & 0xf_ffff,
                    reserved: count & !0xf_ffff,
                    bitmap_at: u64_at(&info, at + 24)?,
                    bitmap: None,
                    dirty: false,
                });
            }
            infos.push(at);
        }
        let ordered = chunks
            .iter()
            .enumerate()
            .all(|(index, chunk)| chunk.first == (index * block * 8) as u64);
        if !ordered || chunks.len() as u64 != u64_at(&raw, 56)? {
            return Err(BAD);
        }
        let inside = |base: u64, len: u64| {
            base.checked_add(len)
                .is_some_and(|end| end <= container.block_count())
        };
        let (pool_base, pool_blocks) = (u64_at(&raw, 176)?, u64_at(&raw, 152)?);
        let (ring, ring_blocks) = (u64_at(&raw, 168)?, u32_at(&raw, 164)?);
        if !inside(pool_base, pool_blocks) || !inside(ring, ring_blocks.into()) {
            return Err(BAD);
        }
        let in_pool = |at: &u64| (pool_base..pool_base + pool_blocks).contains(at);
        let good = |chunk: &Chunk| {
            chunk.free <= chunk.blocks
                && chunk.blocks as usize <= block * 8
                && inside(chunk.first, chunk.blocks.into())
                && (chunk.bitmap_at == 0 || in_pool(&chunk.bitmap_at))
        };
        if !infos.iter().all(in_pool) || !chunks.iter().all(good) {
            return Err(BAD);
        }
        let free = u64_at(&raw, 72)?;
        if chunks
            .iter()
            .map(|chunk| u64::from(chunk.free))
            .sum::<u64>()
            != free
        {
            return Err(BAD);
        }
        let pool_queue = read_queue(&mut objects, &raw, POOL_QUEUE)?;
        let queue = read_queue(&mut objects, &raw, MAIN_QUEUE)?;
        check_queue(&pool_queue, (pool_base, pool_blocks))?;
        check_queue(&queue, (0, container.block_count))?;
        let mut pool = Vec::new();
        for index in 0..u32_at(&raw, 160)? as usize {
            let slot = u16_at(&raw, u32_at(&raw, 328)? as usize + index * 2)?;
            if u32::from(slot) >= ring_blocks {
                return Err(BAD);
            }
            pool.extend(container.read_block(ring + u64::from(slot))?);
        }
        let pool_bitmap = Bitmap(pool);
        let used: u32 = pool_bitmap.0.iter().map(|byte| byte.count_ones()).sum();
        Ok(Self {
            free,
            chunks_per_info: u32_at(&raw, 40)? as usize,
            pool_base,
            pool_free: pool_blocks.checked_sub(u64::from(used)).ok_or(BAD)?,
            pool_blocks,
            pool_bitmap,
            pool_queue,
            pool_dirty: false,
            dirty_chunks: 0,
            block_size: block as u64,
            fresh: BTreeMap::new(),
            retired: Vec::new(),
            cursor: 0,
            others: objects,
            oid,
            infos,
            chunks,
            queue,
            waiting: 0,
            raw,
        })
    }

    pub fn available(&self) -> u64 {
        self.free + self.queue.total
    }

    pub fn ready(&self) -> u64 {
        self.available().saturating_sub(self.waiting)
    }

    pub fn is_crowded(&self) -> bool {
        let limit = u16_at(&self.raw, MAIN_QUEUE + 24).unwrap_or(1);
        self.queue.runs.len() * 40 > usize::from(limit) * self.block_size as usize / 2
            || self.dirty_chunks + self.dirty_chunks.min(self.infos.len()) > self.pool_queue_room()
    }

    fn pool_queue_room(&self) -> usize {
        let limit = u16_at(&self.raw, POOL_QUEUE + 24).unwrap_or(1);
        let leaves = usize::from(limit).saturating_sub(1).max(1);
        leaves * (self.block_size as usize / QUEUE_ENTRY)
    }

    pub fn is_fresh(&self, block: u64) -> bool {
        let found = self.fresh.range(..=block).next_back();
        found.is_some_and(|(start, len)| block - start < *len)
    }

    pub fn is_fresh_run(&self, start: u64, count: u64) -> bool {
        let found = self.fresh.range(..=start).next_back();
        found.is_some_and(|(first, len)| start + count <= first + len)
    }

    fn load_bitmap<D: Device>(
        &mut self,
        container: &Container<D>,
        index: usize,
    ) -> Result<&mut Chunk> {
        let chunk = self.chunks.get_mut(index);
        let chunk = chunk.ok_or(Error::Corrupt("block out of range"))?;
        if chunk.bitmap.is_none() {
            let data = match chunk.bitmap_at {
                0 => zeroed(container.block_size() as usize)?,
                at => container.read_block(at)?,
            };
            let bitmap = Bitmap(data);
            let used: u32 = bitmap.0.iter().map(|byte| byte.count_ones()).sum();
            if used + chunk.free != chunk.blocks {
                return Err(Error::Corrupt("free block count"));
            }
            chunk.bitmap = Some(bitmap);
        }
        Ok(chunk)
    }

    fn find<D: Device>(
        &mut self,
        container: &Container<D>,
        need: u64,
        want: u64,
    ) -> Result<Option<Run>> {
        let size = self.block_size * 8;
        let count = self.chunks.len();
        let start = (self.cursor / size) as usize;
        for step in 0..=count {
            let index = (start + step) % count;
            let from = if step == 0 { self.cursor % size } else { 0 };
            if self.chunks.get(index).is_none_or(|chunk| chunk.free == 0) {
                continue;
            }
            let chunk = self.load_bitmap(container, index)?;
            let bitmap = chunk.bitmap.as_ref().ok_or(Error::Failed)?;
            if let Some((at, len)) = bitmap.find(from, chunk.blocks.into(), need, want) {
                return Ok(Some((chunk.first + at, len)));
            }
        }
        Ok(None)
    }

    fn mark<D: Device>(&mut self, container: &Container<D>, run: Run, used: bool) -> Result<()> {
        let size = self.block_size * 8;
        let (mut at, mut left) = run;
        while left > 0 {
            let chunk = self.load_bitmap(container, (at / size) as usize)?;
            let len = left.min(size - at % size);
            let bitmap = chunk.bitmap.as_mut().ok_or(Error::Failed)?;
            bitmap.set((at % size, len), used)?;
            let newly_dirty = !core::mem::replace(&mut chunk.dirty, true);
            if used {
                chunk.free -= len as u32;
                self.free -= len;
            } else {
                chunk.free += len as u32;
                self.free += len;
            }
            self.dirty_chunks += usize::from(newly_dirty);
            at += len;
            left -= len;
        }
        Ok(())
    }

    pub fn retire(&mut self, runs: Vec<Run>) {
        self.retired.extend(runs);
    }

    fn release<D: Device>(&mut self, container: &Container<D>, last: u64) -> Result<bool> {
        let mut any = false;
        while let Some(run) = self.queue.take(last) {
            self.mark(container, run, false)?;
            any = true;
        }
        Ok(any)
    }

    fn add_fresh(&mut self, (start, len): Run) {
        match self.fresh.range_mut(..start).next_back() {
            Some((first, count)) if first + *count == start => *count += len,
            _ => {
                self.fresh.insert(start, len);
            }
        }
    }

    pub fn allocate<D: Device>(
        &mut self,
        container: &Container<D>,
        xid: u64,
        want: u64,
    ) -> Result<Run> {
        self.release(container, xid.saturating_sub(KEPT_CHECKPOINTS))?;
        loop {
            let mut found = self.find(container, GOOD_RUN.min(want), want)?;
            if found.is_none() && want > 1 {
                found = self.find(container, 1, want)?;
            }
            if let Some(run) = found {
                self.mark(container, run, true)?;
                self.cursor = run.0 + run.1;
                self.add_fresh(run);
                return Ok(run);
            }
            let oldest = self.queue.oldest().filter(|oldest| *oldest < xid);
            let Some(oldest) = oldest else {
                return Err(Error::NoSpace);
            };
            self.release(container, oldest)?;
        }
    }

    pub fn free<D: Device>(&mut self, container: &Container<D>, xid: u64, run: Run) -> Result<()> {
        let (mut at, end) = (run.0, run.0 + run.1);
        while at < end {
            let before = self.fresh.range(..=at).next_back().map(|(s, l)| (*s, *l));
            if let Some((start, len)) = before.filter(|(start, len)| at - start < *len) {
                let stop = end.min(start + len);
                self.fresh.remove(&start);
                if at > start {
                    self.fresh.insert(start, at - start);
                }
                if stop < start + len {
                    self.fresh.insert(stop, start + len - stop);
                }
                self.mark(container, (at, stop - at), false)?;
                at = stop;
            } else {
                let next = self.fresh.range(at..end).next().map_or(end, |(s, _)| *s);
                self.queue.add(xid, (at, next - at));
                self.waiting += next - at;
                at = next;
            }
        }
        Ok(())
    }

    fn pool_take(&mut self, xid: u64) -> Result<u64> {
        loop {
            if let Some((at, _)) = self.pool_bitmap.find(0, self.pool_blocks, 1, 1) {
                self.pool_bitmap.set((at, 1), true)?;
                self.pool_free -= 1;
                self.pool_dirty = true;
                return Ok(self.pool_base + at);
            }
            let oldest = self.pool_queue.oldest().filter(|oldest| *oldest < xid);
            self.pool_release(oldest.ok_or(Error::NoSpace)?)?;
        }
    }

    fn pool_release(&mut self, last: u64) -> Result<()> {
        while let Some((at, len)) = self.pool_queue.take(last) {
            let at = at.checked_sub(self.pool_base);
            let at = at.ok_or(Error::Corrupt("internal pool"))?;
            self.pool_bitmap.set((at, len), false)?;
            self.pool_free += len;
            self.pool_dirty = true;
        }
        Ok(())
    }

    fn write_chunks<D: DeviceMut>(
        &mut self,
        container: &mut Container<Overlay<D>>,
        xid: u64,
    ) -> Result<()> {
        for group in 0..self.infos.len() {
            let range = group * self.chunks_per_info..;
            let members = |chunks: &[Chunk]| -> usize {
                chunks
                    .get(range.clone())
                    .map_or(0, |tail| tail.len().min(self.chunks_per_info))
            };
            let count = members(&self.chunks);
            let first = group * self.chunks_per_info;
            let mut changed = false;
            for index in first..first + count {
                let taken = match self.chunks.get(index) {
                    Some(chunk) if chunk.dirty && chunk.free != chunk.blocks => {
                        self.pool_take(xid)?
                    }
                    _ => 0,
                };
                let Some(chunk) = self.chunks.get_mut(index).filter(|chunk| chunk.dirty) else {
                    continue;
                };
                if chunk.bitmap_at != 0 {
                    self.pool_queue.add(xid, (chunk.bitmap_at, 1));
                }
                if let (Some(bitmap), true) = (&chunk.bitmap, taken != 0) {
                    container.device.put(taken, bitmap.0.clone());
                }
                chunk.bitmap_at = taken;
                chunk.xid = xid;
                chunk.dirty = false;
                changed = true;
            }
            if !changed {
                continue;
            }
            let at = self.pool_take(xid)?;
            let mut info = zeroed(self.block_size as usize)?;
            put_u32(&mut info, 32, group as u32)?;
            put_u32(&mut info, 36, count as u32)?;
            for (index, chunk) in self.chunks.iter().skip(first).take(count).enumerate() {
                let to = 40 + index * 32;
                put_u64(&mut info, to, chunk.xid)?;
                put_u64(&mut info, to + 8, chunk.first)?;
                put_u32(&mut info, to + 16, chunk.blocks)?;
                put_u32(&mut info, to + 20, chunk.free | chunk.reserved)?;
                put_u64(&mut info, to + 24, chunk.bitmap_at)?;
            }
            finish(
                &mut info,
                at,
                xid,
                PHYSICAL | ObjectType::ChunkInfo as u32,
                0,
            )?;
            container.device.put(at, info);
            let table = u32_at(&self.raw, 80)? as usize;
            put_u64(&mut self.raw, table + group * 8, at)?;
            if let Some(old) = self.infos.get_mut(group) {
                self.pool_queue.add(xid, (*old, 1));
                *old = at;
            }
        }
        Ok(())
    }

    fn write_pool<D: DeviceMut>(
        &mut self,
        container: &mut Container<Overlay<D>>,
        xid: u64,
    ) -> Result<()> {
        let raw = &mut self.raw;
        let current = u32_at(raw, 328)? as usize;
        let next = u32_at(raw, 332)? as usize;
        let xids = u32_at(raw, 324)? as usize;
        let base = u64_at(raw, 168)?;
        for (index, part) in self
            .pool_bitmap
            .0
            .chunks(self.block_size as usize)
            .enumerate()
        {
            let slot = u16_at(raw, 320)?;
            if slot == NO_INDEX {
                return Err(Error::Corrupt("internal pool ring"));
            }
            let link = next + usize::from(slot) * 2;
            let head = u16_at(raw, link)?;
            put_u16(raw, 320, head)?;
            put_u16(raw, link, NO_INDEX)?;
            container.device.put(base + u64::from(slot), part.to_vec());
            let old = u16_at(raw, current + index * 2)?;
            put_u16(raw, current + index * 2, slot)?;
            put_u64(raw, xids + index * 8, xid)?;
            let tail = usize::from(u16_at(raw, 322)?);
            put_u16(raw, next + tail * 2, old)?;
            put_u16(raw, next + usize::from(old) * 2, NO_INDEX)?;
            put_u16(raw, 322, old)?;
        }
        self.pool_dirty = false;
        Ok(())
    }

    fn queue_tree(queue: &mut Queue, block: usize, next_oid: &mut u64) -> Result<Vec<Object>> {
        let shape = Shape {
            key_size: 16,
            val_size: 8,
            ..Shape::default()
        };
        let mut rows: Vec<([u8; 16], Vec<u8>)> = queue
            .runs
            .iter()
            .map(|((xid, at), len)| {
                let mut key = [0; 16];
                let (left, right) = key.split_at_mut(8);
                left.copy_from_slice(&xid.to_le_bytes());
                right.copy_from_slice(&at.to_le_bytes());
                let val = if *len == 1 {
                    Vec::new()
                } else {
                    len.to_le_bytes().to_vec()
                };
                (key, val)
            })
            .collect();
        let count = rows.len();
        let mut spare = queue.spare.clone().into_iter();
        let mut used = Vec::new();
        let mut nodes = Vec::new();
        for level in 0..MAX_DEPTH as u16 {
            let records: Vec<Record<'_>> = rows.iter().map(|(k, v)| (&k[..], &v[..])).collect();
            let mut layout = Layout {
                block,
                shape,
                level,
                root: true,
            };
            if layout.fits(&records) {
                let mut data = layout.encode(&records)?;
                let mut old = queue.info.clone();
                put_u64(&mut old, 24, 0)?;
                put_u64(&mut old, 32, 0)?;
                let change = Change {
                    keys: count as i64,
                    nodes: nodes.len() as i64 + 1,
                    ..Change::default()
                };
                put_info(&mut data, &old, &change)?;
                nodes.push(Object {
                    kind: EPHEMERAL | ObjectType::TreeRoot as u32,
                    subtype: ObjectType::FreeQueue as u32,
                    fs: 0,
                    oid: queue.root,
                    data,
                });
                queue.spare = used;
                queue.spare.extend(spare);
                return Ok(nodes);
            }
            layout.root = false;
            let mut parents = Vec::new();
            let mut rest = &records[..];
            while let Some((first, _)) = rest.first() {
                let taken = if layout.fits(rest) {
                    rest.len()
                } else {
                    layout.split(rest, true)?
                };
                let (part, tail) = rest.split_at_checked(taken).unwrap_or((rest, &[]));
                let oid = spare.next().unwrap_or_else(|| {
                    *next_oid += 1;
                    *next_oid - 1
                });
                used.push(oid);
                let mut key = [0; 16];
                key.copy_from_slice(first);
                parents.push((key, oid.to_le_bytes().to_vec()));
                nodes.push(Object {
                    kind: EPHEMERAL | ObjectType::TreeNode as u32,
                    subtype: ObjectType::FreeQueue as u32,
                    fs: 0,
                    oid,
                    data: layout.encode(part)?,
                });
                rest = tail;
            }
            rows = parents;
        }
        Err(Error::Corrupt("free queue depth"))
    }

    fn put_queue(&mut self, at: usize, pool: bool) -> Result<()> {
        let queue = if pool { &self.pool_queue } else { &self.queue };
        put_u64(&mut self.raw, at, queue.total)?;
        put_u64(&mut self.raw, at + 8, queue.root)?;
        put_u64(&mut self.raw, at + 16, queue.oldest().unwrap_or(0))
    }

    pub fn commit<D: DeviceMut>(
        &mut self,
        container: &mut Container<Overlay<D>>,
        nx: &mut [u8],
        xid: u64,
    ) -> Result<()> {
        for run in core::mem::take(&mut self.retired) {
            self.mark(container, run, false)?;
        }
        if let Some(last) = xid.checked_sub(1) {
            let dirty = self.dirty_chunks as u64;
            while self.pool_free < 2 * dirty + self.infos.len() as u64 {
                let Some(oldest) = self.pool_queue.oldest().filter(|oldest| *oldest <= last) else {
                    break;
                };
                self.pool_release(oldest)?;
            }
        }
        self.write_chunks(container, xid)?;
        self.dirty_chunks = 0;
        while self.pool_queue.runs.len() > self.pool_queue_room() {
            let Some(oldest) = self.pool_queue.oldest().filter(|oldest| *oldest < xid) else {
                break;
            };
            self.pool_release(oldest)?;
        }
        if self.pool_dirty {
            self.write_pool(container, xid)?;
        }
        put_u64(&mut self.raw, 72, self.free)?;
        let mut next_oid = u64_at(nx, 88)?;
        for queue in [&mut self.pool_queue, &mut self.queue] {
            if queue.root == 0 {
                queue.root = next_oid;
                next_oid += 1;
            }
        }
        self.put_queue(POOL_QUEUE, true)?;
        self.put_queue(MAIN_QUEUE, false)?;
        self.fresh.clear();
        self.waiting = 0;

        let block = self.block_size as usize;
        let mut objects = Vec::new();
        objects.push(Object {
            kind: EPHEMERAL | ObjectType::Space as u32,
            subtype: 0,
            fs: 0,
            oid: self.oid,
            data: self.raw.clone(),
        });
        for object in &self.others {
            objects.push(Object {
                data: object.data.clone(),
                ..*object
            });
        }
        for queue in [&mut self.pool_queue, &mut self.queue] {
            objects.extend(Self::queue_tree(queue, block, &mut next_oid)?);
        }
        put_u64(nx, 88, next_oid)?;
        write_objects(container, nx, xid, objects)
    }
}

fn write_objects<D: DeviceMut>(
    container: &mut Container<Overlay<D>>,
    nx: &mut [u8],
    xid: u64,
    objects: Vec<Object>,
) -> Result<()> {
    let block = u64::from(container.block_size);
    let (desc_blocks, data_blocks) = (u32_at(nx, 104)?, u32_at(nx, 108)?);
    let (desc_base, data_base) = (u64_at(nx, 112)?, u64_at(nx, 120)?);
    let (desc_first, data_first) = (u32_at(nx, 128)?, u32_at(nx, 132)?);
    let old_data = u32_at(nx, 148)?;
    let per_map = (block as usize - 40) / MAPPING_SIZE;
    let maps = objects.len().div_ceil(per_map) as u32;
    let total: u64 = objects
        .iter()
        .map(|object| object.data.len() as u64 / block)
        .sum();
    let desc_old = u32_at(nx, 140)?;
    if desc_blocks == 0 || data_blocks == 0 || desc_old + maps + 1 > desc_blocks {
        return Err(Error::NoSpace);
    }
    if u64::from(old_data) + total > data_blocks.into() {
        return Err(Error::NoSpace);
    }
    let mut at = data_first;
    let mut entries = Vec::new();
    for mut object in objects {
        finish(
            &mut object.data,
            object.oid,
            xid,
            object.kind,
            object.subtype,
        )?;
        let count = (object.data.len() as u64 / block) as u32;
        if at + count > data_blocks && count > 1 {
            return Err(Error::Unsupported(
                "space manager at the end of the checkpoint area",
            ));
        }
        let place = data_base + u64::from(at);
        for (k, chunk) in object.data.chunks(block as usize).enumerate() {
            container.device.put(place + k as u64, chunk.to_vec());
        }
        at = (at + count) % data_blocks;
        let mut entry = [0; MAPPING_SIZE];
        put_u32(&mut entry, 0, object.kind)?;
        put_u32(&mut entry, 4, object.subtype)?;
        put_u32(&mut entry, 8, object.data.len() as u32)?;
        put_u64(&mut entry, 16, object.fs)?;
        put_u64(&mut entry, 24, object.oid)?;
        put_u64(&mut entry, 32, place)?;
        entries.push(entry);
    }
    for (index, part) in entries.chunks(per_map).enumerate() {
        let index = index as u32;
        let mut map = zeroed(block as usize)?;
        put_u32(&mut map, 32, if index + 1 == maps { LAST_MAP } else { 0 })?;
        put_u32(&mut map, 36, part.len() as u32)?;
        for (slot, entry) in part.iter().enumerate() {
            crate::block::put(&mut map, 40 + slot * MAPPING_SIZE, *entry)?;
        }
        let place = desc_base + u64::from((desc_first + index) % desc_blocks);
        let kind = PHYSICAL | ObjectType::CheckpointMap as u32;
        finish(&mut map, place, xid, kind, 0)?;
        container.device.put(place, map);
    }
    put_u32(nx, 128, (desc_first + maps + 1) % desc_blocks)?;
    put_u32(nx, 132, at)?;
    put_u32(nx, 136, desc_first)?;
    put_u32(nx, 140, maps + 1)?;
    put_u32(nx, 144, data_first)?;
    put_u32(nx, 148, total as u32)
}
