use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use apfs::{Container, Device, FileKind, ROOT_INODE, ReadError, Result, Volume};

const BLOCK: usize = 4096;
const IMAGE_SIZE: u64 = 128 << 20;

struct Memory<'a> {
    data: &'a [u8],
    reads: AtomicU32,
}

impl<'a> Memory<'a> {
    fn new(data: &'a [u8], reads: u32) -> Self {
        Self {
            data,
            reads: AtomicU32::new(reads),
        }
    }
}

impl Device for Memory<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::result::Result<(), ReadError> {
        let left = self
            .reads
            .load(Ordering::Relaxed)
            .checked_sub(1)
            .ok_or(ReadError)?;
        self.reads.store(left, Ordering::Relaxed);
        let start = usize::try_from(offset).map_err(|_| ReadError)?;
        let end = start.checked_add(buf.len()).ok_or(ReadError)?;
        buf.copy_from_slice(self.data.get(start..end).ok_or(ReadError)?);
        Ok(())
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[derive(Debug, PartialEq)]
enum Item {
    Directory,
    File(Vec<u8>),
    Link(String),
}

type Listing = BTreeMap<String, Item>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("apfs-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tool(variable: &str, args: &[&Path]) {
    let program = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{variable}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn sample_tree() -> Listing {
    let mut random = Random(1);
    let mut tree = Listing::new();
    let mut file = |path: String, data: Vec<u8>| tree.insert(path, Item::File(data));
    file("/empty".into(), vec![]);
    file("/small".into(), b"hello\n".to_vec());
    file("/block".into(), random.bytes(BLOCK));
    file("/odd".into(), random.bytes(BLOCK + 1));
    file("/large".into(), random.bytes(3 << 20));
    file("/çağrı-ünite".into(), b"unicode".to_vec());
    file(format!("/{}", "n".repeat(255)), b"long name".to_vec());
    file("/a/b/c/d/deep".into(), b"deep".to_vec());
    for index in 0..3000 {
        file(format!("/many/file-{index:05}"), random.bytes(index % 97));
    }
    for path in ["/a", "/a/b", "/a/b/c", "/a/b/c/d", "/many"] {
        tree.insert(path.into(), Item::Directory);
    }
    tree.insert("/link".into(), Item::Link("small".into()));
    tree
}

fn build_image(name: &str, tree: &Listing) -> Vec<u8> {
    let temp = TempDir::new(name);
    let source = temp.0.join("source");
    let image = temp.0.join("image");
    fs::create_dir(&source).unwrap();
    for (path, item) in tree {
        let path = source.join(&path[1..]);
        match item {
            Item::Directory => fs::create_dir_all(path).unwrap(),
            Item::File(data) => {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, data).unwrap();
            }
            Item::Link(target) => symlink(target, path).unwrap(),
        }
    }
    File::create(&image).unwrap().set_len(IMAGE_SIZE).unwrap();
    tool("MKAPFS", &["-L".as_ref(), "Test".as_ref(), &image]);
    tool("APFSRW", &["populate".as_ref(), &image, &source]);
    let small = ["/small", "user.test", "value"].map(Path::new);
    tool(
        "APFSRW",
        &["setxattr".as_ref(), &image, small[0], small[1], small[2]],
    );
    fs::read(&image).unwrap()
}

fn read_all<D: Device>(volume: &Volume<D>, id: u64) -> Result<Vec<u8>> {
    let inode = volume.inode(id)?;
    let mut data = Vec::new();
    let mut chunk = [0; 10_000];
    loop {
        let len = volume.read(&inode, data.len() as u64, &mut chunk)?;
        if len == 0 {
            return Ok(data);
        }
        data.extend_from_slice(&chunk[..len]);
    }
}

fn list<D: Device>(volume: &Volume<D>, id: u64, base: &str, out: &mut Listing) -> Result<()> {
    for entry in volume.read_dir(id)? {
        let entry = entry?;
        let found = volume.lookup(id, &entry.name).map(|found| found.inode);
        assert_eq!(found, Ok(entry.inode), "{}", entry.name);
        if volume.is_case_insensitive() {
            let upper = entry.name.to_ascii_uppercase();
            let found = volume.lookup(id, &upper).map(|found| found.inode);
            assert_eq!(found, Ok(entry.inode), "{upper}");
        }
        let path = format!("{base}/{}", entry.name);
        let item = match entry.kind {
            FileKind::Directory => {
                list(volume, entry.inode, &path, out)?;
                Item::Directory
            }
            FileKind::Symlink => Item::Link(volume.read_link(entry.inode)?),
            _ => Item::File(read_all(volume, entry.inode)?),
        };
        assert!(out.insert(path, item).is_none(), "duplicate entry");
    }
    Ok(())
}

#[test]
#[ignore = "needs MKAPFS and APFSRW"]
fn reads_back_a_tree() {
    let tree = sample_tree();
    let image = build_image("tree", &tree);
    let container = Container::open(Memory::new(&image, u32::MAX)).unwrap();
    assert_eq!(container.volume_count(), 1);
    let volume = container.volume(0).unwrap();
    assert_eq!(volume.name(), "Test");

    let mut found = Listing::new();
    list(&volume, ROOT_INODE, "", &mut found).unwrap();
    assert_eq!(found.len(), tree.len());
    for (path, item) in &tree {
        assert!(found.get(path) == Some(item), "{path} differs");
    }

    let small = volume.resolve("/small").unwrap();
    assert_eq!(volume.xattr(small.id, "user.test").unwrap(), b"value");
    assert_eq!(volume.resolve("/a/b/c/d/deep").unwrap().size, 4);
    assert_eq!(
        volume.resolve("/missing").unwrap_err(),
        apfs::Error::NotFound
    );
    assert_eq!(
        volume.xattr(small.id, "missing").unwrap_err(),
        apfs::Error::NotFound
    );
    assert_eq!(volume.read(&small, u64::MAX, &mut [0; 8]), Ok(0));

    let large = volume.resolve("/large").unwrap();
    let Item::File(want) = &tree["/large"] else {
        unreachable!()
    };
    let mut random = Random(7);
    for _ in 0..500 {
        let at = random.below(want.len());
        let mut buf = vec![0; random.below(20_000)];
        let len = volume.read(&large, at as u64, &mut buf).unwrap();
        assert_eq!(len, buf.len().min(want.len() - at));
        assert!(buf[..len] == want[at..at + len]);
    }
}

fn checksum(block: &[u8]) -> [u8; 8] {
    const MOD: u64 = 0xffff_ffff;
    let (mut lo, mut hi) = (0u64, 0u64);
    for word in block[8..].as_chunks::<4>().0 {
        lo = (lo + u64::from(u32::from_le_bytes(*word))) % MOD;
        hi = (hi + lo) % MOD;
    }
    let first = MOD - (lo + hi) % MOD;
    let second = MOD - (lo + first) % MOD;
    (second << 32 | first).to_le_bytes()
}

fn exercise(image: &[u8], reads: u32) -> usize {
    let Ok(container) = Container::open(Memory::new(image, reads)) else {
        return 0;
    };
    let mut budget = 300;
    let mut visited = 0;
    for volume in (0..container.volume_count()).filter_map(|index| container.volume(index).ok()) {
        if let Ok(snapshots) = volume.snapshots() {
            snapshots.take(10).for_each(drop);
        }
        let mut pending = vec![ROOT_INODE];
        while let Some(entries) = pending.pop().map(|id| volume.read_dir(id)) {
            for entry in entries.into_iter().flatten().flatten() {
                if budget == 0 {
                    return visited;
                }
                budget -= 1;
                let Ok(inode) = volume.inode(entry.inode) else {
                    continue;
                };
                let mut buf = [0; 5000];
                let _ = volume.read(&inode, 0, &mut buf);
                let _ = volume.read(&inode, inode.size.saturating_sub(100), &mut buf);
                let _ = volume.read_link(inode.id);
                volume
                    .xattrs(inode.id)
                    .into_iter()
                    .flatten()
                    .take(10)
                    .for_each(drop);
                visited += 1;
                if entry.kind == FileKind::Directory {
                    pending.push(entry.inode);
                }
            }
        }
    }
    visited
}

fn corrupt(image: &mut [u8], blocks: &[usize], random: &mut Random) -> Vec<(usize, Vec<u8>)> {
    let mut saved = Vec::new();
    for _ in 0..=random.below(4) {
        let index = blocks[random.below(blocks.len())];
        let block = &mut image[index * BLOCK..][..BLOCK];
        saved.push((index, block.to_vec()));
        for _ in 0..=random.below(4) {
            let at = match random.below(4) {
                0 => 32 + random.below(32),
                1 => 56 + random.below(512),
                2 => BLOCK - 1 - random.below(512),
                _ => 32 + random.below(BLOCK - 32),
            };
            block[at] = if random.below(3) == 0 {
                0xff
            } else {
                random.next() as u8
            };
        }
        let sum = checksum(block);
        block[..8].copy_from_slice(&sum);
    }
    saved
}

#[test]
#[ignore = "needs MKAPFS and APFSRW"]
fn survives_corruption() {
    corrupt_rounds(build_image("corrupt", &sample_tree()));
}

#[test]
#[ignore = "needs APFS_IMAGE"]
fn survives_corruption_of_given_image() {
    let path = std::env::var("APFS_IMAGE").expect("APFS_IMAGE is not set");
    corrupt_rounds(fs::read(path).unwrap());
}

fn corrupt_rounds(image: Vec<u8>) {
    let rounds: usize = std::env::var("FUZZ_ROUNDS").map_or(2000, |value| value.parse().unwrap());
    let blocks: Vec<usize> = image
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, block)| block[24] != 0 && block[..8] == checksum(&block[..]))
        .map(|(index, _)| index)
        .collect();
    assert!(exercise(&image, u32::MAX) >= 300);

    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get().div_ceil(2))
        .min(8);
    let reached: usize = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|worker| {
                let (blocks, mut image) = (&blocks, image.clone());
                scope.spawn(move || {
                    let mut random = Random(0x9e37_79b9_7f4a_7c15 ^ worker as u64);
                    let mut reached = 0;
                    for _ in 0..rounds.div_ceil(threads) {
                        let saved = corrupt(&mut image, blocks, &mut random);
                        reached += usize::from(exercise(&image, 100_000) > 0);
                        for (index, block) in saved.into_iter().rev() {
                            image[index * BLOCK..][..BLOCK].copy_from_slice(&block);
                        }
                    }
                    reached
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum()
    });
    println!(
        "{rounds} rounds over {} blocks, {reached} reached files",
        blocks.len()
    );
    assert!(reached > 0);
}

#[test]
fn rejects_other_data() {
    let open = |data: &[u8]| Container::open(Memory::new(data, 100)).err();
    assert_eq!(open(&[]), Some(apfs::Error::Read));
    assert_eq!(open(&[0; 8192]), Some(apfs::Error::NotApfs));
}

struct Changed<'a>(Memory<'a>, Option<u64>);

impl Device for Changed<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::result::Result<(), ReadError> {
        self.0.read_at(offset, buf)?;
        let at = self.1.and_then(|at| at.checked_sub(offset));
        if let Some(byte) = at.and_then(|at| buf.get_mut(at as usize)) {
            *byte ^= 1;
        }
        Ok(())
    }
}

#[test]
#[ignore = "needs SEALED_IMAGE, a container whose first volume is sealed"]
fn detects_changes_under_a_seal() {
    let path = std::env::var("SEALED_IMAGE").expect("SEALED_IMAGE is not set");
    let image = std::fs::read(path).unwrap();
    let check = |changed: Option<u64>| {
        let device = Changed(Memory::new(&image, u32::MAX), changed);
        Container::open(device)?.volume(0)?.check_seal()
    };
    let volume_file = {
        let container = Container::open(Memory::new(&image, u32::MAX)).unwrap();
        let volume = container.volume(0).unwrap();
        let mut found = None;
        let mut pending = vec![ROOT_INODE];
        while let Some(directory) = pending.pop() {
            for entry in volume.read_dir(directory).unwrap() {
                let inode = volume.inode(entry.unwrap().inode).unwrap();
                if inode.kind == FileKind::Directory {
                    pending.push(inode.id);
                } else if inode.kind == FileKind::Regular
                    && !inode.is_compressed()
                    && inode.size >= 256
                {
                    let mut data = vec![0; inode.size.min(4096) as usize];
                    volume.read(&inode, 0, &mut data).unwrap();
                    found = Some((inode.id, data));
                }
            }
        }
        found.unwrap()
    };
    let (id, data) = volume_file;
    let block = image
        .chunks(4096)
        .position(|block| block.starts_with(&data))
        .unwrap();
    let changed = block as u64 * 4096 + 100;
    let (before, after) = std::thread::scope(|scope| {
        let before = scope.spawn(|| check(None).unwrap());
        let after = check(Some(changed)).unwrap();
        (before.join().unwrap(), after)
    });
    assert!(before.nodes > 1 && before.segments > 0);
    assert!(after.damaged.contains(&id) || after.damaged.len() > before.damaged.len());
}
