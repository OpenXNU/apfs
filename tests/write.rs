use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use apfs::{
    Attributes, Container, Device, DeviceMut, DirEntry, Error, FileKind, Filesystem, NewFile,
    NewSecret, NewVolume, RECOVERY_USER, ReadError, Volume, WriteError,
};

const NOW: u64 = 1_800_000_000_000_000_000;

struct Disk<'a>(&'a RefCell<Vec<u8>>);

impl Device for Disk<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let start = offset as usize;
        let data = self.0.borrow();
        buf.copy_from_slice(data.get(start..start + buf.len()).ok_or(ReadError)?);
        Ok(())
    }
}

impl DeviceMut for Disk<'_> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        let start = offset as usize;
        let mut disk = self.0.borrow_mut();
        let place = disk.get_mut(start..start + data.len());
        place.ok_or(WriteError)?.copy_from_slice(data);
        Ok(())
    }

    fn flush(&self) -> Result<(), WriteError> {
        Ok(())
    }
}

fn save(path: &Path, data: &[u8]) {
    const PIECE: usize = 1 << 16;
    let mut file = fs::File::create(path).unwrap();
    file.set_len(data.len() as u64).unwrap();
    for (index, piece) in data.chunks(PIECE).enumerate() {
        if piece.iter().any(|byte| *byte != 0) {
            file.seek(SeekFrom::Start((index * PIECE) as u64)).unwrap();
            file.write_all(piece).unwrap();
        }
    }
}

struct Image {
    path: std::path::PathBuf,
}

impl Image {
    fn new(name: &str, megabytes: u64, options: &[&str]) -> (Self, RefCell<Vec<u8>>) {
        let path = std::env::temp_dir().join(format!("apfs-write-{name}-{}", std::process::id()));
        let file = fs::File::create(&path).unwrap();
        file.set_len(megabytes << 20).unwrap();
        let tool = std::env::var("MKAPFS").expect("MKAPFS is not set");
        let done = Command::new(tool)
            .args(options)
            .arg(&path)
            .status()
            .unwrap();
        assert!(done.success());
        let data = fs::read(&path).unwrap();
        (Self { path }, RefCell::new(data))
    }

    fn check(&self, disk: &RefCell<Vec<u8>>, what: &str) {
        self.check_with(disk, what, "-cuw");
    }

    fn check_with(&self, disk: &RefCell<Vec<u8>>, what: &str, options: &str) {
        save(&self.path, &disk.borrow());
        let tool = std::env::var("APFSCK").expect("APFSCK is not set");
        let output = Command::new(tool)
            .arg(options)
            .arg(&self.path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        if !output.status.success() || !text.is_empty() {
            let kept = std::env::temp_dir().join("apfs-write-failed.img");
            save(&kept, &disk.borrow());
            fs::rename(
                &kept,
                kept.with_file_name(format!("{}.img", what.replace(" ", "-"))),
            )
            .unwrap();
            panic!("{what}: {text}\nkept {}", kept.display());
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn file(mode: u16) -> NewFile<'static> {
    NewFile {
        mode,
        uid: 501,
        gid: 20,
        device: 0,
        link: None,
    }
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn small_changes_stay_consistent() {
    let (image, disk) = Image::new("small", 64, &["-L", "Test"]);
    image.check(&disk, "fresh");
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let step = |fs: &mut Filesystem<Disk<'_>>, what: &str| {
        fs.close().unwrap_or_else(|error| panic!("{what}: {error}"));
        image.check(&disk, what);
    };
    let dir = fs.create(0, 2, "dir", &file(0o40755), NOW).unwrap();
    step(&mut fs, "directory");
    let id = fs.create(0, dir, "file", &file(0o100644), NOW).unwrap();
    step(&mut fs, "empty file");
    fs.write(0, id, 0, b"hello", NOW).unwrap();
    step(&mut fs, "small write");
    fs.write(0, id, 5, &[7; 10000], NOW).unwrap();
    step(&mut fs, "larger write");
    fs.write(0, id, 40000, b"after a hole", NOW).unwrap();
    step(&mut fs, "hole");
    fs.resize(0, id, 9000, NOW).unwrap();
    step(&mut fs, "shrink");
    fs.resize(0, id, 90000, NOW).unwrap();
    step(&mut fs, "grow");
    let link = NewFile {
        link: Some("dir/file"),
        ..file(0o120755)
    };
    let made = fs.create(0, 2, "link", &link, NOW).unwrap();
    let copy = fs.clone_file(0, made, 2, "link copy", NOW).unwrap();
    assert_eq!(fs.volume(0).unwrap().read_link(copy).unwrap(), "dir/file");
    step(&mut fs, "cloned link");
    fs.remove(0, 2, "link copy", false, NOW).unwrap();
    let source = fs.volume(0).unwrap().lookup(2, "dir").unwrap().inode;
    let top = fs.clone_file(0, source, 2, "dir copy", NOW).unwrap();
    assert_eq!(fs.volume(0).unwrap().read_dir(top).unwrap().count(), 0);
    step(&mut fs, "cloned directory");
    fs.clone_file(0, id, top, "file", NOW).unwrap();
    let below = fs.create(0, top, "below", &file(0o040755), NOW).unwrap();
    fs.create(0, below, "leaf", &file(0o100644), NOW).unwrap();
    step(&mut fs, "filled directory");
    fs.remove_tree(0, 2, "dir copy", NOW).unwrap();
    fs.create(0, 2, "fifo", &file(0o010644), NOW).unwrap();
    let device = NewFile {
        device: 0x0300_0005,
        ..file(0o060600)
    };
    fs.create(0, 2, "device", &device, NOW).unwrap();
    step(&mut fs, "special files");
    fs.set_xattr(0, id, "user.small", b"value", NOW).unwrap();
    step(&mut fs, "small attribute");
    fs.set_xattr(0, id, "user.large", &[9; 20000], NOW).unwrap();
    step(&mut fs, "large attribute");
    fs.link(0, id, 2, "second", NOW).unwrap();
    fs.link(0, id, 2, "third", NOW).unwrap();
    step(&mut fs, "hard links");
    fs.rename(0, (dir, "file"), (2, "Moved"), false, NOW)
        .unwrap();
    step(&mut fs, "rename");
    fs.rename(0, (2, "Moved"), (2, "moved"), false, NOW)
        .unwrap();
    step(&mut fs, "rename case");
    fs.remove(0, 2, "moved", false, NOW).unwrap();
    step(&mut fs, "remove first link");
    fs.remove(0, 2, "second", false, NOW).unwrap();
    step(&mut fs, "remove second link");
    fs.remove_xattr(0, id, "user.large", NOW).unwrap();
    step(&mut fs, "remove attribute");
    let new = Attributes {
        mode: Some(0o600),
        uid: Some(0),
        ..Attributes::default()
    };
    fs.set_attributes(0, id, &new, NOW).unwrap();
    step(&mut fs, "attributes");
    fs.set_accessed(0, id, NOW + 1).unwrap();
    let inode = fs.volume(0).unwrap().inode(id).unwrap();
    assert_eq!((inode.accessed, inode.changed), (NOW + 1, NOW));
    step(&mut fs, "access time");
    fs.remove(0, 2, "third", true, NOW).unwrap();
    fs.close().unwrap();
    image.check_with(&disk, "removed while open", "-cuw");
    fs.write(0, id, 0, b"still there", NOW).unwrap();
    fs.reclaim(0, id, NOW).unwrap();
    step(&mut fs, "reclaimed");
    assert_eq!(fs.remove(0, 2, "none", false, NOW), Err(Error::NotFound));
    assert_eq!(
        fs.create(0, 2, "DIR", &file(0o100644), NOW),
        Err(Error::Exists)
    );
    fs.remove(0, 2, "dir", false, NOW).unwrap();
    step(&mut fs, "remove directory");
    fs.close().unwrap();
    image.check(&disk, "finish");
    let container = Container::open(Disk(&disk)).unwrap();
    assert_eq!(container.volume(0).unwrap().read_dir(2).unwrap().count(), 3);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn volumes_and_snapshots_stay_consistent() {
    let (image, disk) = Image::new("volumes", 1100, &["-L", "First"]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let new = NewVolume {
        name: "VM",
        role: 8,
        uuid: [3; 16],
        group: [0; 16],
        case_sensitive: false,
        secret: None,
    };
    let volume = fs.create_volume(&new, NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "new volume");
    let id = fs.create(volume, 2, "swap", &file(0o100600), NOW).unwrap();
    fs.write(volume, id, 0, &[1; 100_000], NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "file in new volume");
    fs.create_snapshot(volume, "one", NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "snapshot");
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

#[derive(Clone, Default, PartialEq, Debug)]
struct Model {
    files: BTreeMap<u64, Vec<u8>>,
    names: BTreeMap<(u64, String), u64>,
    xattrs: BTreeMap<(u64, String), Vec<u8>>,
}

fn read_volume<D: Device>(volume: &Volume<'_, D>) -> Model {
    let mut model = Model::default();
    let mut pending = vec![2];
    while let Some(directory) = pending.pop() {
        let entries: Vec<_> = volume
            .read_dir(directory)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for (index, entry) in entries.iter().enumerate() {
            let mut rest = volume.read_dir_from(directory, entry.position).unwrap();
            let next = rest.next().map(|entry| entry.unwrap().name);
            assert_eq!(
                next.as_ref(),
                entries.get(index + 1).map(|entry| &entry.name)
            );
        }
        for entry in entries {
            model.names.insert((directory, entry.name), entry.inode);
            for name in volume.xattrs(entry.inode).unwrap() {
                let name = name.unwrap();
                let value = volume.xattr(entry.inode, &name).unwrap();
                model.xattrs.insert((entry.inode, name), value);
            }
            if entry.kind == FileKind::Directory {
                pending.push(entry.inode);
                continue;
            }
            let inode = volume.inode(entry.inode).unwrap();
            let mut data = vec![0; inode.size as usize];
            volume.read(&inode, 0, &mut data).unwrap();
            model.files.insert(entry.inode, data);
        }
    }
    model
}

struct Run {
    random: Random,
    model: Model,
    directories: Vec<u64>,
    most_bytes: u64,
}

impl Run {
    fn new(seed: u64, most_bytes: u64) -> Self {
        Self {
            random: Random(seed),
            model: Model::default(),
            directories: vec![2],
            most_bytes,
        }
    }

    fn bytes(&mut self, most: u64) -> Vec<u8> {
        let len = self.random.below(most) + 1;
        let start = self.random.next();
        (0..len)
            .map(|at| (start ^ at.wrapping_mul(0x9e37_79b9) >> 7) as u8)
            .collect()
    }

    fn pick_name(&mut self) -> Option<((u64, String), u64)> {
        let count = self.model.names.len() as u64;
        let index = self.random.below(count.max(1)) as usize;
        let found = self.model.names.iter().nth(index);
        found.map(|(key, id)| (key.clone(), *id))
    }

    fn forget(&mut self, id: u64) {
        self.directories.retain(|directory| *directory != id);
        if !self.model.names.values().any(|other| *other == id) {
            self.model.files.remove(&id);
            self.model.xattrs.retain(|(owner, _), _| *owner != id);
        }
    }

    fn step<D: DeviceMut>(&mut self, fs: &mut Filesystem<D>, volume: usize) {
        let action = self.random.below(100);
        let parent = self.directories[self.random.below(self.directories.len() as u64) as usize];
        let name = format!(
            "{:0>1$}",
            self.random.next(),
            self.random.below(60) as usize
        );
        let picked = self.pick_name();
        let is_file = |id: &u64, model: &Model| model.files.contains_key(id);
        match (action, picked) {
            (0..30, _) | (_, None) => {
                let id = fs
                    .create(volume, parent, &name, &file(0o100644), NOW)
                    .unwrap();
                self.model.names.insert((parent, name), id);
                self.model.files.insert(id, Vec::new());
            }
            (30..34, _) => {
                let id = fs
                    .create(volume, parent, &name, &file(0o40755), NOW)
                    .unwrap();
                self.model.names.insert((parent, name), id);
                self.directories.push(id);
            }
            (34..60, Some((_, id))) if is_file(&id, &self.model) => {
                let data = self.bytes(self.most_bytes);
                let offset = self.random.below(self.most_bytes);
                fs.write(volume, id, offset, &data, NOW).unwrap();
                let place = self.model.files.get_mut(&id).unwrap();
                let end = offset as usize + data.len();
                place.resize(place.len().max(end), 0);
                place[offset as usize..end].copy_from_slice(&data);
            }
            (60..68, Some((_, id))) if is_file(&id, &self.model) => {
                let size = self.random.below(self.most_bytes);
                fs.resize(volume, id, size, NOW).unwrap();
                self.model
                    .files
                    .get_mut(&id)
                    .unwrap()
                    .resize(size as usize, 0);
            }
            (68..71, Some((_, id))) if is_file(&id, &self.model) => {
                let from = self.random.below(self.most_bytes);
                let to = from + self.random.below(self.most_bytes);
                fs.punch_hole(volume, id, from, to, NOW).unwrap();
                let data = self.model.files.get_mut(&id).unwrap();
                let blocks = data.len().next_multiple_of(4096);
                let to = (to as usize).min(blocks) / 4096 * 4096;
                let from = (from as usize).next_multiple_of(4096);
                let end = to.min(data.len());
                if from < end {
                    data[from..end].fill(0);
                }
            }
            (71..74, Some((_, id))) if is_file(&id, &self.model) => {
                fs.link(volume, id, parent, &name, NOW).unwrap();
                self.model.names.insert((parent, name), id);
            }
            (74..77, Some((_, id))) if is_file(&id, &self.model) => {
                let new = fs.clone_file(volume, id, parent, &name, NOW).unwrap();
                self.model.names.insert((parent, name), new);
                let data = self.model.files[&id].clone();
                self.model.files.insert(new, data);
                let copies: Vec<_> = self
                    .model
                    .xattrs
                    .iter()
                    .filter(|((owner, _), _)| *owner == id)
                    .map(|((_, name), data)| ((new, name.clone()), data.clone()))
                    .collect();
                self.model.xattrs.extend(copies);
            }
            (77..79, Some((left, id))) => {
                let (right, other) = self.pick_name().unwrap();
                match fs.exchange(volume, (left.0, &left.1), (right.0, &right.1), NOW) {
                    Ok(()) => {
                        self.model.names.insert(left, other);
                        self.model.names.insert(right, id);
                    }
                    Err(error) => assert_eq!(error, Error::InvalidName),
                }
            }
            (74..82, Some((old, id))) => {
                let old_name = (old.0, &old.1[..]);
                let other = self.pick_name().filter(|_| action > 79);
                let (parent, name) = other.map_or((parent, name), |(key, _)| key);
                let replaced = self.model.names.get(&(parent, name.clone())).copied();
                match fs.rename(volume, old_name, (parent, &name), true, NOW) {
                    Ok(_) if replaced == Some(id) => {}
                    Ok(found) => {
                        assert_eq!(found, replaced);
                        self.model.names.remove(&old);
                        self.model.names.insert((parent, name), id);
                        if let Some(replaced) = replaced {
                            self.forget(replaced);
                            match fs.reclaim(volume, replaced, NOW) {
                                Ok(()) | Err(Error::NotFound) => {}
                                Err(error) => panic!("{error}"),
                            }
                        }
                    }
                    Err(error) => assert!(matches!(
                        error,
                        Error::InvalidName
                            | Error::IsDirectory
                            | Error::NotDirectory
                            | Error::NotEmpty
                    )),
                }
            }
            (82..88, Some((_, id))) => {
                let name = format!("user.{}", self.random.below(4));
                let most = if self.random.below(3) == 0 {
                    20000
                } else {
                    200
                };
                let data = self.bytes(most);
                fs.set_xattr(volume, id, &name, &data, NOW).unwrap();
                self.model.xattrs.insert((id, name), data);
            }
            (_, Some((old, id))) => match fs.remove(volume, old.0, &old.1, false, NOW) {
                Ok(_) => {
                    self.model.names.remove(&old);
                    self.forget(id);
                }
                Err(error) => assert_eq!(error, Error::NotEmpty),
            },
        }
    }
}

fn stress(name: &str, options: &[&str], seed: u64, rounds: usize, steps: usize, most_bytes: u64) {
    let (image, disk) = Image::new(name, 128, options);
    let mut run = Run::new(seed, most_bytes);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    for round in 0..rounds {
        for step in 0..steps {
            run.step(&mut fs, 0);
            if step % 97 == 0 {
                fs.commit().unwrap();
            }
        }
        assert!(
            read_volume(&fs.volume(0).unwrap()) == run.model,
            "before commit {round}"
        );
        fs.close().unwrap();
        image.check(&disk, &format!("{name} round {round}"));
        let container = Container::open(Disk(&disk)).unwrap();
        assert!(
            read_volume(&container.volume(0).unwrap()) == run.model,
            "round {round}"
        );
        if round % 3 == 2 {
            fs = Filesystem::open(Disk(&disk)).unwrap();
        }
    }
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn random_changes_with_small_files() {
    stress("random-small", &[], 0x1234_5678_9abc, 12, 1500, 3000);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn random_changes_with_large_files() {
    stress("random-large", &["-s"], 0xfeed_beef_1234, 12, 150, 120_000);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn random_changes_between_snapshots() {
    let (image, disk) = Image::new("snapshots", 128, &[]);
    let mut run = Run::new(0xabcd_1234_9999, 40_000);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let mut kept: Vec<(String, Model)> = Vec::new();
    for round in 0..40 {
        for _ in 0..40 {
            run.step(&mut fs, 0);
        }
        if round % 5 == 4 {
            let index = run.random.below(kept.len() as u64) as usize;
            kept.truncate(index + 1);
            fs.request_revert(0, &kept[index].0, NOW).unwrap();
            assert!(read_volume(&fs.volume(0).unwrap()) == run.model);
            assert_eq!(fs.finish_revert(0, NOW), Ok(true));
            assert_eq!(fs.finish_revert(0, NOW), Ok(false));
            run.model = kept[index].1.clone();
            let ids = run.model.names.values();
            run.directories = ids
                .filter(|id| !run.model.files.contains_key(id))
                .copied()
                .chain([2])
                .collect();
        } else if kept.len() < 2 || (kept.len() < 7 && run.random.below(2) == 0) {
            let name = format!("snapshot {round}");
            fs.create_snapshot(0, &name, NOW).unwrap();
            kept.push((name, run.model.clone()));
        } else {
            let index = run.random.below(kept.len() as u64) as usize;
            fs.delete_snapshot(0, &kept.remove(index).0, NOW).unwrap();
        }
        assert!(
            read_volume(&fs.volume(0).unwrap()) == run.model,
            "round {round}"
        );
        fs.close().unwrap();
        image.check(&disk, &format!("snapshot round {round}"));
        let container = Container::open(Disk(&disk)).unwrap();
        let volume = container.volume(0).unwrap();
        for (name, model) in &kept {
            let snapshot = volume.open_snapshot(name).unwrap();
            let mut found = volume.snapshots().unwrap().map(Result::unwrap);
            let at = found.find(|found| found.name == *name).unwrap().transaction;
            assert_eq!(
                volume.open_snapshot_at(at).unwrap().file_count(),
                snapshot.file_count()
            );
            assert!(read_volume(&snapshot) == *model, "round {round}, {name}");
        }
    }
    while let Some((name, _)) = kept.pop() {
        fs.delete_snapshot(0, &name, NOW).unwrap();
        fs.close().unwrap();
        image.check(&disk, "deleted snapshot");
    }
    assert!(read_volume(&fs.volume(0).unwrap()) == run.model);
}

#[derive(Default)]
struct Log {
    writes: Vec<(u64, Vec<u8>)>,
    flushes: Vec<usize>,
}

struct Logged<'a>(Disk<'a>, &'a RefCell<Log>);

impl Device for Logged<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        self.0.read_at(offset, buf)
    }
}

impl DeviceMut for Logged<'_> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        self.1.borrow_mut().writes.push((offset, data.to_vec()));
        self.0.write_at(offset, data)
    }

    fn flush(&self) -> Result<(), WriteError> {
        let mut log = self.1.borrow_mut();
        let count = log.writes.len();
        log.flushes.push(count);
        Ok(())
    }
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn survives_power_loss() {
    let (image, disk) = Image::new("crash", 32, &[]);
    let mut base = disk.borrow().clone();
    let log = RefCell::new(Log::default());
    let mut run = Run::new(0x5555_1234_0001, 30_000);
    let mut fs = Filesystem::open(Logged(Disk(&disk), &log)).unwrap();
    let mut states = BTreeMap::from([(fs.container().transaction(), run.model.clone())]);
    states.insert(1, run.model.clone());
    for round in 0..40 {
        for _ in 0..12 {
            run.step(&mut fs, 0);
        }
        if round % 9 == 5 {
            fs.create_snapshot(0, &format!("{round}"), NOW).unwrap();
        } else if round % 9 == 8 {
            fs.delete_snapshot(0, &format!("{}", round - 3), NOW)
                .unwrap();
            fs.commit().unwrap();
        } else {
            fs.commit().unwrap();
        }
        let container = Container::open(Disk(&disk)).unwrap();
        states.insert(container.transaction(), run.model.clone());
    }
    let log = log.borrow();
    let mut random = Random(0x7777_0001);
    let (mut start, mut checked) = (0, 0);
    let mut seen = std::collections::BTreeSet::new();
    for end in &log.flushes {
        for attempt in 0..3 {
            let mut torn = base.clone();
            for (offset, data) in &log.writes[start..*end] {
                let sectors = data.chunks(SECTOR).enumerate();
                let whole = random.below(3);
                for (index, sector) in sectors {
                    if whole == 0 || (whole == 1 && random.below(2) == 0) {
                        let at = *offset as usize + index * SECTOR;
                        torn[at..at + sector.len()].copy_from_slice(sector);
                    }
                }
            }
            let torn = RefCell::new(torn);
            {
                let container = Container::open(Disk(&torn)).unwrap();
                let xid = container.transaction();
                let model = read_volume(&container.volume(0).unwrap());
                assert!(
                    model == states[&xid],
                    "write {start}, attempt {attempt}, state {xid}"
                );
                seen.insert(xid);
            }
            if attempt == 0 {
                let mut fs = Filesystem::open(Disk(&torn)).unwrap();
                fs.create(0, 2, "after the crash", &file(0o100644), NOW)
                    .unwrap();
                fs.close().unwrap();
                image.check(&torn, &format!("crash at write {start}"));
            }
            checked += 1;
        }
        for (offset, data) in &log.writes[start..*end] {
            let at = *offset as usize;
            base[at..at + data.len()].copy_from_slice(data);
        }
        start = *end;
    }
    assert!(checked > 200 && seen.len() > 35, "{checked} {}", seen.len());
}

const SECTOR: usize = 512;

struct Torn<'a> {
    base: &'a [u8],
    sectors: RefCell<BTreeMap<usize, [u8; SECTOR]>>,
}

impl Device for &Torn<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let start = offset as usize;
        buf.copy_from_slice(self.base.get(start..start + buf.len()).ok_or(ReadError)?);
        let (first, last) = (start / SECTOR, (start + buf.len()).div_ceil(SECTOR));
        for (number, sector) in self.sectors.borrow().range(first..last) {
            for (at, byte) in (number * SECTOR..).zip(sector) {
                if let Some(place) = at.checked_sub(start).and_then(|at| buf.get_mut(at)) {
                    *place = *byte;
                }
            }
        }
        Ok(())
    }
}

impl DeviceMut for &Torn<'_> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        assert!((offset as usize | data.len()).is_multiple_of(SECTOR));
        let mut sectors = self.sectors.borrow_mut();
        for (number, sector) in (offset as usize / SECTOR..).zip(data.chunks(SECTOR)) {
            sectors.insert(number, sector.try_into().unwrap());
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), WriteError> {
        Ok(())
    }
}

impl Torn<'_> {
    fn check(&self, file: &fs::File, path: &Path) -> String {
        let sectors = self.sectors.borrow();
        for (number, sector) in &*sectors {
            file.write_all_at(sector, (number * SECTOR) as u64).unwrap();
        }
        let tool = std::env::var("APFSCK").expect("APFSCK is not set");
        let output = Command::new(tool).arg("-cuw").arg(path).output().unwrap();
        for number in sectors.keys() {
            let at = number * SECTOR;
            file.write_all_at(&self.base[at..at + SECTOR], at as u64)
                .unwrap();
        }
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).trim().to_owned();
        match output.status.success() {
            true => text,
            false => format!("{text} (failed)"),
        }
    }
}

fn deletion_survives_power_loss(name: &str, encrypted: bool) {
    let (image, disk) = Image::new(name, 600, &[]);
    let new = NewVolume {
        name: "Doomed",
        role: 0,
        uuid: [9; 16],
        group: [0; 16],
        case_sensitive: false,
        secret: encrypted.then_some(NewSecret {
            secret: b"password",
            user: [9; 16],
            random: |buf| buf.fill(7),
        }),
    };
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    assert_eq!(fs.create_volume(&new, NOW), Ok(1));
    for step in 0..2500_u64 {
        for volume in 0..2 {
            let name = format!("file {step}");
            let id = fs.create(volume, 2, &name, &file(0o100644), NOW).unwrap();
            fs.write(volume, id, 0, &[(step as u8).wrapping_add(1); 4096], NOW)
                .unwrap();
        }
        if step % 1000 == 500 {
            fs.create_snapshot(1, &format!("snapshot {step}"), NOW)
                .unwrap();
        }
        if step % 100 == 0 {
            fs.commit().unwrap();
        }
    }
    let kept = digest(&fs.volume(0).unwrap());
    let doomed = digest(&fs.volume(1).unwrap());
    fs.close().unwrap();
    let old_state = Container::open(Disk(&disk)).unwrap().transaction();
    drop(fs);

    let mut base = disk.borrow().clone();
    save(&image.path, &base);
    let mut options = fs::File::options();
    let on_disk = options.read(true).write(true).open(&image.path).unwrap();
    let log = RefCell::new(Log::default());
    let mut fs = Filesystem::open(Logged(Disk(&disk), &log)).unwrap();
    if encrypted {
        fs.unlock(1, None, b"password").unwrap();
    }
    fs.delete_volume(1, NOW).unwrap();
    let free = fs.free_blocks();
    let mut states = BTreeMap::from([(old_state, kept)]);
    let mut remember = || {
        let container = Container::open(Disk(&disk)).unwrap();
        states.insert(
            container.transaction(),
            digest(&container.volume(0).unwrap()),
        );
    };
    remember();
    for round in 0..3 {
        let name = format!("new {round}");
        let id = fs.create(0, 2, &name, &file(0o100644), NOW).unwrap();
        fs.write(0, id, 0, &vec![round + 1; 8 << 20], NOW).unwrap();
        fs.commit().unwrap();
        remember();
    }
    fs.close().unwrap();
    let log = log.borrow();
    let mut random = Random(0x7777_0002);
    let (mut start, mut before, mut after, mut most_lost) = (0, 0, 0, 0);
    let mut complaints = BTreeMap::<String, usize>::new();
    for end in &log.flushes {
        let writes = &log.writes[start..*end];
        let attempts = if writes.len() == 1 { 16 } else { 6 };
        for attempt in 0..attempts {
            let torn = Torn {
                base: &base,
                sectors: RefCell::default(),
            };
            for (offset, data) in writes {
                let whole = random.below(3);
                for (index, sector) in data.chunks(SECTOR).enumerate() {
                    let written = whole == 0 || (whole == 1 && random.below(2) == 0);
                    if attempt == 1 || (attempt > 1 && written) {
                        let at = offset + (index * SECTOR) as u64;
                        (&torn).write_at(at, sector).unwrap();
                    }
                }
            }
            let what = format!("write {start}, attempt {attempt}");
            let mut fs = Filesystem::open(&torn).unwrap();
            let state = Container::open(&torn).unwrap().transaction();
            let kept = states.get(&state).expect(&what);
            assert!(digest(&fs.volume(0).unwrap()) == *kept, "{what}");
            let present = fs.volume(1).is_ok();
            if present {
                before += 1;
                if encrypted {
                    fs.unlock(1, None, b"password").expect(&what);
                }
                assert!(digest(&fs.volume(1).unwrap()) == doomed, "{what}");
                fs.delete_volume(1, NOW).expect(&what);
            } else {
                after += 1;
            }
            let id = fs.create(0, 2, "after", &file(0o100644), NOW).unwrap();
            fs.write(0, id, 0, &[1; 5000], NOW).unwrap();
            fs.close().unwrap();
            let used = 2060 * states.range(..=state).count().saturating_sub(2) as u64;
            most_lost = most_lost.max(free.saturating_sub(fs.free_blocks() + used));
            let result = torn.check(&on_disk, &image.path);
            *complaints.entry(result).or_default() += 1;
        }
        for (offset, data) in writes {
            let at = *offset as usize;
            base[at..at + data.len()].copy_from_slice(data);
            on_disk.write_all_at(data, *offset).unwrap();
        }
        start = *end;
    }
    println!(
        "{name}: {} flushes, {before} cuts before and {after} after the deletion, \
         at most {most_lost} blocks lost, checks: {complaints:?}",
        log.flushes.len()
    );
    assert!(before > 5 && after > 5);
    assert!(complaints.keys().all(String::is_empty), "{complaints:?}");
    assert!(most_lost < 20, "{most_lost} blocks lost");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn deleting_a_volume_survives_power_loss() {
    deletion_survives_power_loss("crash-delete", false);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn deleting_an_encrypted_volume_survives_power_loss() {
    deletion_survives_power_loss("crash-delete-encrypted", true);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn fills_up_and_empties() {
    let (image, disk) = Image::new("full", 24, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let before = fs.free_blocks();
    let mut ids = Vec::new();
    let error = loop {
        let name = format!("file {}", ids.len());
        let made = fs.create(0, 2, &name, &file(0o100644), NOW).and_then(|id| {
            ids.push(name.clone());
            fs.write(0, id, 0, &[5; 50_000], NOW)
        });
        if let Err(error) = made {
            break error;
        }
    };
    assert_eq!(error, Error::NoSpace);
    assert!(ids.len() > 300, "{}", ids.len());
    fs.close().unwrap();
    image.check(&disk, "full");
    for name in ids {
        fs.remove(0, 2, &name, false, NOW).unwrap();
    }
    fs.close().unwrap();
    image.check(&disk, "empty again");
    assert!(fs.free_blocks() + 100 > before);
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn a_hole_can_be_larger_than_the_disk() {
    const FAR: u64 = 10_000_000_012;
    let (image, disk) = Image::new("far", 16, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "far", &file(0o100644), NOW).unwrap();
    for (offset, data) in [
        (0, b"near"),
        (FAR, b"far."),
        (FAR / 2, b"half"),
        (FAR, b"last"),
    ] {
        fs.write(0, id, offset, data, NOW).unwrap();
        fs.commit().unwrap();
        let volume = fs.volume(0).unwrap();
        let mut read = [0; 4];
        let inode = volume.inode(id).unwrap();
        assert_eq!(volume.read(&inode, offset, &mut read).unwrap(), 4);
        assert_eq!(&read, data);
    }
    for end in [i64::MAX as u64, u64::MAX] {
        assert_eq!(fs.write(0, id, end, b"x", NOW), Err(Error::TooLarge));
        assert_eq!(fs.resize(0, id, end, NOW), Err(Error::TooLarge));
    }
    fs.punch_hole(0, id, 0, FAR / 4096 * 4096, NOW).unwrap();
    fs.resize(0, id, 5, NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "far");
    fs.remove(0, 2, "far", false, NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "far removed");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn files_in_many_pieces_can_leave_a_full_disk() {
    const BLOCK: u64 = 4096;
    let (image, disk) = Image::new("pieces", 256, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let names = ["removed", "cut", "punched"];
    let ids = names.map(|name| fs.create(0, 2, name, &file(0o100644), NOW).unwrap());
    let mut pieces = 0;
    while ids
        .iter()
        .all(|id| fs.write(0, *id, pieces * BLOCK, &[7; 4096], NOW).is_ok())
    {
        pieces += 1;
    }
    assert_eq!(fs.failure(), None);
    assert!(pieces > 15_000, "{pieces}");
    fs.commit().unwrap();
    fs.remove(0, 2, names[0], false, NOW).unwrap();
    fs.resize(0, ids[1], 5, NOW).unwrap();
    fs.punch_hole(0, ids[2], BLOCK, pieces * BLOCK, NOW)
        .unwrap();
    fs.close().unwrap();
    image.check(&disk, "pieces removed");
    assert!(fs.free_blocks() > pieces * 2, "{}", fs.free_blocks());
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn holes_can_be_punched_while_the_disk_stays_full() {
    const BLOCK: u64 = 4096;
    let (image, disk) = Image::new("holes", 256, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "holes", &file(0o100644), NOW).unwrap();
    let data = [5; 3 * 4096];
    for index in 0..500 {
        fs.write(0, id, index * 3 * BLOCK, &data, NOW).unwrap();
    }
    let mut files = 0;
    let mut fill = |fs: &mut Filesystem<Disk>| {
        loop {
            files += 1;
            let name = format!("fill-{files}");
            let Ok(new) = fs.create(0, 2, &name, &file(0o100644), NOW) else {
                break;
            };
            let mut at = 0;
            while fs.write(0, new, at, &[9; 1 << 16], NOW).is_ok() {
                at += 1 << 16;
            }
            if fs.write(0, new, at, &[9; 4096], NOW).is_err() && at == 0 {
                break;
            }
        }
    };
    fill(&mut fs);
    for index in 0..500 {
        let at = index * 3 * BLOCK;
        let punched = fs.punch_hole(0, id, at, at + 2 * BLOCK, NOW);
        assert_eq!(punched, Ok(()), "{index}, {} blocks left", fs.free_blocks());
        fill(&mut fs);
    }
    fs.close().unwrap();
    image.check(&disk, "holes punched");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn a_full_disk_can_be_emptied_again_and_again() {
    let (image, disk) = Image::new("refill", 24, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    for round in 0..6 {
        let size = [3000, 9000, 300_000][round % 3];
        let mut names = Vec::new();
        loop {
            let name = format!("a longer name to fill the tree {}", names.len());
            let made = fs.create(0, 2, &name, &file(0o100644), NOW);
            if made.is_ok() {
                names.push(name);
            }
            match made.and_then(|id| fs.write(0, id, 0, &vec![5; size], NOW)) {
                Ok(()) => {}
                Err(error) => {
                    assert_eq!(error, Error::NoSpace, "round {round}");
                    break;
                }
            }
            if names.len() % 700 == 0 && round % 3 == 0 {
                fs.commit().unwrap();
            }
        }
        for (index, name) in names.iter().enumerate() {
            let left = fs.free_blocks();
            let removed = fs.remove(0, 2, name, false, NOW).map(|_| ());
            assert_eq!(
                removed,
                Ok(()),
                "round {round}, file {index}, {left} blocks left, {:?}",
                fs.failure()
            );
            if index % 50 == 0 && round % 2 == 0 {
                fs.commit().unwrap();
            }
        }
        fs.close().unwrap();
        image.check(&disk, &format!("emptied {round}"));
    }
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn many_commits_keep_the_free_queues_small() {
    let path = std::env::temp_dir().join(format!("apfs-write-queues-{}", std::process::id()));
    let image = Image { path };
    let disk = fs::File::create_new(&image.path).unwrap();
    disk.set_len(16 << 30).unwrap();
    let run = |tool: &str, options: &[&str]| {
        let tool = std::env::var(tool).unwrap();
        let output = Command::new(tool)
            .args(options)
            .arg(&image.path)
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&text)
        );
    };
    run("MKAPFS", &[]);
    let open = || {
        let options = fs::File::options().read(true).write(true).open(&image.path);
        OnFile(options.unwrap())
    };
    let mut fs = Filesystem::open(open()).unwrap();
    for number in 0..400 {
        let name = format!("file {number}");
        let id = fs.create(0, 2, &name, &file(0o100644), NOW).unwrap();
        fs.write(0, id, 0, &[7; 5000], NOW).unwrap();
        fs.commit().unwrap();
        if number % 100 == 99 {
            fs.close().unwrap();
            run("APFSCK", &["-cuw"]);
            fs = Filesystem::open(open()).unwrap();
        }
    }
}

struct OnFile(fs::File);

impl Device for OnFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        self.0.read_exact_at(buf, offset).map_err(|_| ReadError)
    }
}

impl DeviceMut for OnFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        self.0.write_all_at(data, offset).map_err(|_| WriteError)
    }

    fn flush(&self) -> Result<(), WriteError> {
        Ok(())
    }
}

fn walk<D: Device>(volume: &Volume<'_, D>, mut visit: impl FnMut(u64, DirEntry)) {
    let mut pending = vec![2];
    while let Some(directory) = pending.pop() {
        for entry in volume.read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.kind == FileKind::Directory {
                pending.push(entry.inode);
            }
            visit(directory, entry);
        }
    }
}

fn digest<D: Device>(volume: &Volume<'_, D>) -> BTreeMap<(u64, String), u64> {
    let mut found = BTreeMap::new();
    walk(volume, |directory, entry| {
        let mut hasher = DefaultHasher::new();
        let inode = volume.inode(entry.inode).unwrap();
        (inode.mode, inode.size, inode.uid, inode.flags).hash(&mut hasher);
        if entry.kind == FileKind::Regular {
            let mut data = vec![0; inode.size as usize];
            volume.read(&inode, 0, &mut data).unwrap();
            hasher.write(&data);
        }
        found.insert((directory, entry.name), hasher.finish());
    });
    found
}

fn word(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

fn half(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([data[at], data[at + 1]]))
}

fn checksum(block: &[u8]) -> u64 {
    const MOD: u64 = 0xffff_ffff;
    let (mut lo, mut hi) = (0, 0);
    for part in block[8..].chunks(4) {
        lo = (lo + u64::from(u32::from_le_bytes(part.try_into().unwrap()))) % MOD;
        hi = (hi + lo) % MOD;
    }
    let first = MOD - (lo + hi) % MOD;
    (MOD - (lo + first) % MOD) << 32 | first
}

fn seal(block: &mut [u8]) {
    let sum = checksum(block);
    block[..8].copy_from_slice(&sum.to_le_bytes());
}

fn is_node(block: &[u8], subtype: u8) -> bool {
    matches!(block[24], 2 | 3) && block[28] == subtype && word(block, 0) == checksum(block)
}

fn node_records(node: &[u8]) -> Vec<(usize, usize)> {
    let flags = half(node, 32);
    let table = 56 + half(node, 40);
    let keys = table + half(node, 42);
    let end = node.len() - if flags & 1 != 0 { 40 } else { 0 };
    let count = u32::from_le_bytes(node[36..40].try_into().unwrap()) as usize;
    (0..count)
        .map(|index| match flags & 4 {
            0 => (
                half(node, table + index * 8),
                half(node, table + index * 8 + 4),
            ),
            _ => (
                half(node, table + index * 4),
                half(node, table + index * 4 + 2),
            ),
        })
        .map(|(key, val)| (keys + key, end - val))
        .collect()
}

const TEST_KEY: [u8; 32] = [
    0xce, 0x58, 0x7f, 0xcc, 0x04, 0x60, 0x32, 0xbc, 0xd7, 0x33, 0x6a, 0x84, 0x46, 0x60, 0x8f, 0xa8,
    0x6b, 0xe4, 0xa5, 0x6f, 0x08, 0x43, 0x68, 0xd0, 0xbe, 0xaa, 0xa5, 0xf6, 0x74, 0xd2, 0x23, 0x28,
];

fn decrypt_block(key: &[u8], number: usize, block: &mut [u8]) {
    let data = aes::Aes128::new_from_slice(&key[..16]).unwrap();
    let tweak = aes::Aes128::new_from_slice(&key[16..]).unwrap();
    for (unit, part) in block.chunks_mut(512).enumerate() {
        let start = (number * 8 + unit) as u128;
        let mut mask = start.to_le_bytes().into();
        tweak.encrypt_block(&mut mask);
        let mut mask = u128::from_le_bytes(mask.into());
        for cell in part.as_chunks_mut::<16>().0 {
            let mut state = (u128::from_le_bytes(*cell) ^ mask).to_le_bytes().into();
            data.decrypt_block(&mut state);
            *cell = (u128::from_le_bytes(state.into()) ^ mask).to_le_bytes();
            mask = mask << 1 ^ if mask >> 127 == 1 { 0x87 } else { 0 };
        }
    }
}

fn put_half(data: &mut [u8], at: usize, value: usize) {
    data[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
}

fn cut_record(node: &mut [u8], index: usize, key_len: usize, val_len: usize) {
    let (key, val) = node_records(node)[index];
    let entry = 56 + half(node, 40) + index * 8;
    let count = half(node, 36);
    for (list, chunk, from, len) in [(48, key, entry, key_len), (52, val, entry + 4, val_len)] {
        let (first, total, at) = (half(node, list), half(node, list + 2), half(node, from));
        put_half(node, chunk, first);
        put_half(node, chunk + 2, len);
        put_half(node, list, at);
        put_half(node, list + 2, total + len);
    }
    let end = 56 + half(node, 40) + count * 8;
    node.copy_within(entry + 8..end, entry);
    node[end - 8..end].fill(0);
    put_half(node, 36, count - 1);
}

fn stream_field(node: &[u8], fields: usize) -> Option<usize> {
    let count = half(node, fields);
    let mut at = fields + 4 + count * 4;
    for entry in (0..count).map(|index| fields + 4 + index * 4) {
        if node[entry] == 8 {
            return Some(at);
        }
        at += half(node, entry + 2).next_multiple_of(8);
    }
    None
}

fn without_encryption(disk: &RefCell<Vec<u8>>, volume_key: &[u8]) -> RefCell<Vec<u8>> {
    let mut data = disk.borrow().clone();
    let mut nodes = Vec::new();
    let uuid = [&data[72..88], &data[72..88]].concat();
    let place = word(&data, 1296) as usize;
    let keybag = &mut data[place * 4096..][..4096];
    decrypt_block(&uuid, place, keybag);
    assert_eq!(
        (word(keybag, 0), half(keybag, 48 + 16)),
        (checksum(keybag), 3)
    );
    keybag[34] = 1;
    keybag[36] = 64;
    keybag[96..].fill(0);
    seal(keybag);
    for block in data.chunks_mut(4096) {
        if &block[32..36] == b"APSB" && word(block, 0) == checksum(block) {
            block[264] = 1;
            seal(block);
        } else if &block[32..36] == b"NXSB" && word(block, 0) == checksum(block) {
            block[1264] &= !4;
            seal(block);
        } else if is_node(block, 0x0b) && half(block, 34) == 0 {
            for (_, val) in node_records(block) {
                if block[val] & 4 != 0 {
                    block[val] &= !4;
                    nodes.push(word(block, val + 8) as usize);
                }
            }
            seal(block);
        }
    }
    nodes.sort_unstable();
    nodes.dedup();
    for number in nodes {
        let node = &mut data[number * 4096..][..4096];
        let old = node.to_vec();
        decrypt_block(volume_key, number, node);
        if !is_node(node, 0x0e) {
            node.copy_from_slice(&old);
            continue;
        }
        assert_eq!(node[27], 0x10);
        node[27] = 0;
        if half(node, 34) == 0 {
            for (key, val) in node_records(node) {
                let crypto = match word(node, key) >> 60 {
                    3 => stream_field(node, val + 92).map(|at| (at + 16, 4)),
                    4 if node[val] & 1 != 0 => Some((val + 28, 4)),
                    8 => Some((val + 16, word(node, val + 8))),
                    _ => None,
                };
                if let Some((at, want)) = crypto {
                    assert_eq!(word(node, at), want);
                    node[at..at + 8].fill(0);
                    if word(node, key) >> 60 == 8 {
                        assert_eq!(node[val + 7], u8::from(want != 0));
                        node[val + 7] = 0;
                    }
                }
            }
            let state = node_records(node)
                .iter()
                .position(|(key, _)| word(node, *key) >> 60 == 7);
            if let Some(index) = state {
                cut_record(node, index, 8, 24);
            }
        }
        if half(node, 32) & 1 != 0 {
            let records = word(node, 4096 - 16) - 1;
            node[4096 - 16..4096 - 8].copy_from_slice(&records.to_le_bytes());
        }
        seal(node);
    }
    RefCell::new(data)
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn volumes_can_be_deleted() {
    let (image, disk) = Image::new("delete", 600, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let old = digest(&fs.volume(0).unwrap());
    let free = {
        fs.commit().unwrap();
        fs.free_blocks()
    };
    for round in 0..3_u8 {
        let new = NewVolume {
            name: "Short",
            role: 0,
            uuid: [round + 1; 16],
            group: [0; 16],
            case_sensitive: round == 2,
            secret: (round == 1).then_some(NewSecret {
                secret: b"password",
                user: [2; 16],
                random: |buf| buf.fill(7),
            }),
        };
        let index = fs.create_volume(&new, NOW).unwrap();
        let dir = fs
            .create(index, 2, "directory", &file(0o040755), NOW)
            .unwrap();
        for step in 0..300_u64 {
            let id = fs.create(index, dir, &format!("file {step}"), &file(0o100644), NOW);
            let data = vec![step as u8; (step as usize * 37) % 9000];
            fs.write(index, id.unwrap(), step * 100, &data, NOW)
                .unwrap();
            if step % 100 == 50 {
                fs.create_snapshot(index, &format!("snapshot {step}"), NOW)
                    .unwrap();
            }
            if step % 3 == 0 {
                fs.remove(index, dir, &format!("file {}", step / 2), false, NOW)
                    .ok();
            }
        }
        if round == 1 {
            fs.lock(index).unwrap();
            assert_eq!(
                fs.volume(index).unwrap().check_supported(),
                Err(Error::Locked)
            );
        } else {
            fs.close().unwrap();
            image.check(&disk, "before a volume is deleted");
        }
        fs.delete_volume(index, NOW).unwrap();
        assert!(matches!(fs.volume(index), Err(Error::NotFound)));
        fs.close().unwrap();
        image.check(&disk, "after a volume is deleted");
        assert_eq!(digest(&fs.volume(0).unwrap()), old);
        let left = free.abs_diff(fs.free_blocks());
        assert!(left <= 4, "{left} blocks are lost");
    }
    let id = fs
        .create(0, 2, "still works", &file(0o100644), NOW)
        .unwrap();
    fs.write(0, id, 0, &[1; 5000], NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "after the last change");
}

#[test]
#[ignore = "needs FRESH_IMAGE and APFSCK"]
fn first_change_to_a_new_container() {
    let path = std::env::var("FRESH_IMAGE").expect("FRESH_IMAGE is not set");
    let disk = RefCell::new(fs::read(path).unwrap());
    let image = Image {
        path: std::env::temp_dir().join(format!("apfs-write-fresh-{}", std::process::id())),
    };
    let volume = NewVolume {
        name: "First",
        uuid: [7; 16],
        role: 0,
        group: [0; 16],
        case_sensitive: false,
        secret: None,
    };
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let index = fs.create_volume(&volume, NOW).unwrap();
    fs.commit().unwrap();
    for round in 0..20 {
        let name = format!("file {round}");
        let id = fs.create(index, 2, &name, &file(0o100644), NOW).unwrap();
        fs.write(index, id, 0, &[round; 9000], NOW).unwrap();
        fs.commit().unwrap();
    }
    fs.close().unwrap();
    image.check(&disk, "after the first changes");
}

#[test]
#[ignore = "needs ENCRYPTED_IMAGE and APFSCK"]
fn changes_an_encrypted_container() {
    let path = std::env::var("ENCRYPTED_IMAGE").expect("ENCRYPTED_IMAGE is not set");
    let disk = RefCell::new(fs::read(path).unwrap());
    let image = Image {
        path: std::env::temp_dir().join(format!("apfs-write-encrypted-{}", std::process::id())),
    };
    let open = || {
        let mut fs = Filesystem::open(Disk(&disk)).unwrap();
        fs.unlock(0, None, b"apfs-TEST").unwrap();
        fs
    };
    image.check(&without_encryption(&disk, &TEST_KEY), "encrypted before");

    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    assert!(matches!(
        fs.volume(0).unwrap().read_dir(2),
        Err(Error::Locked)
    ));
    let made = fs.create(0, 2, "file", &file(0o100644), NOW);
    assert_eq!(made, Err(Error::Locked));
    assert_eq!(fs.unlock(0, None, b"apfs-test"), Err(Error::WrongSecret));
    assert_eq!(fs.volume(0).unwrap().check_supported(), Err(Error::Locked));

    let mut fs = open();
    let old = digest(&fs.volume(0).unwrap());
    assert_eq!(old.len(), 9);
    let secret = b"this text must not be readable on the disk";
    let id = fs
        .create(0, 2, "secret name", &file(0o100644), NOW)
        .unwrap();
    fs.write(0, id, 1000, secret, NOW).unwrap();
    fs.create_snapshot(0, "one", NOW).unwrap();
    fs.write(0, id, 1010, b"is", NOW).unwrap();
    fs.close().unwrap();
    image.check(&without_encryption(&disk, &TEST_KEY), "encrypted write");
    for text in [&secret[..], b"secret name"] {
        assert!(!disk.borrow().windows(text.len()).any(|part| part == text));
    }
    let mut fs = open();
    let volume = fs.volume(0).unwrap();
    let snapshot = volume.open_snapshot("one").unwrap();
    let mut part = [0; 43];
    snapshot
        .read(&snapshot.inode(id).unwrap(), 999, &mut part)
        .unwrap();
    assert_eq!(&part[1..], secret);
    fs.delete_snapshot(0, "one", NOW).unwrap();
    fs.remove(0, 2, "secret name", false, NOW).unwrap();
    assert!(digest(&fs.volume(0).unwrap()) == old);

    let mut names: Vec<_> = Vec::new();
    walk(&fs.volume(0).unwrap(), |directory, entry| {
        names.push((directory, entry.name))
    });
    for (directory, name) in names.iter().rev() {
        fs.remove(0, *directory, name, false, NOW).unwrap();
    }
    let mut run = Run::new(0x2468_1357, 9000);
    for round in 0..10 {
        for _ in 0..120 {
            run.step(&mut fs, 0);
        }
        assert!(
            read_volume(&fs.volume(0).unwrap()) == run.model,
            "before commit {round}"
        );
        fs.close().unwrap();
        image.check(
            &without_encryption(&disk, &TEST_KEY),
            &format!("encrypted round {round}"),
        );
        fs = open();
        assert!(
            read_volume(&fs.volume(0).unwrap()) == run.model,
            "round {round}"
        );
    }
}

fn count_up(buf: &mut [u8]) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    for part in buf.chunks_mut(8) {
        let next = NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes();
        part.copy_from_slice(&next[..part.len()]);
    }
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn passwords_can_be_changed() {
    let (image, disk) = Image::new("passwords", 1100, &["-L", "First"]);
    fn secret(user: [u8; 16], secret: &[u8]) -> NewSecret<'_> {
        NewSecret {
            secret,
            user,
            random: count_up,
        }
    }
    let new = NewVolume {
        name: "Secret",
        role: 0,
        uuid: [7; 16],
        group: [0; 16],
        case_sensitive: false,
        secret: Some(secret([7; 16], b"first")),
    };
    let key: Vec<u8> = (1..5_u64).flat_map(u64::to_le_bytes).collect();
    let check = |what: &str| image.check(&without_encryption(&disk, &key), what);
    let open = |secret: &[u8]| {
        let mut fs = Filesystem::open(Disk(&disk)).unwrap();
        fs.unlock(1, None, secret).map(|()| fs)
    };
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    assert_eq!(fs.create_volume(&new, NOW), Ok(1));
    let mut run = Run::new(0x7777_1234, 9000);
    for round in 0..4 {
        for _ in 0..120 {
            run.step(&mut fs, 1);
        }
        fs.close().unwrap();
        check(&format!("new encrypted volume {round}"));
        assert!(matches!(open(b"second"), Err(Error::WrongSecret)));
        fs = open(b"first").unwrap();
        assert!(read_volume(&fs.volume(1).unwrap()) == run.model);
    }

    let place = |data: &[u8]| word(data, 1296) as usize * 4096;
    let old = place(&disk.borrow());
    let wrong = fs.set_secret(1, b"wrong", &secret([7; 16], b"second"), NOW);
    assert_eq!(wrong, Err(Error::WrongSecret));
    assert_eq!(
        fs.remove_secret(1, Some(b"first"), &[7; 16], NOW),
        Err(Error::LastSecret)
    );
    fs.set_secret(1, b"first", &secret([7; 16], b"second"), NOW)
        .unwrap();
    fs.set_secret_hint(1, &[7; 16], Some("not the first"), NOW)
        .unwrap();
    fs.close().unwrap();
    check("changed password");
    assert_ne!(place(&disk.borrow()), old);
    assert!(disk.borrow()[old..old + 4096].iter().all(|byte| *byte == 0));
    assert!(matches!(open(b"first"), Err(Error::WrongSecret)));

    let mut fs = open(b"second").unwrap();
    let recovery = b"AAAA-BBBB-CCCC-DDDD-EEEE-FFFF";
    fs.set_secret(1, b"second", &secret(RECOVERY_USER, recovery), NOW)
        .unwrap();
    for number in 0..12 {
        fs.set_secret(1, recovery, &secret([number; 16], &[number; 9]), NOW)
            .unwrap();
    }
    let mut add = |number| fs.set_secret(1, recovery, &secret([number; 16], b"more"), NOW);
    assert_eq!(
        (12..40).find_map(|number| add(number).err()),
        Some(Error::NoSpace)
    );
    for user in fs.secret_users(1).unwrap() {
        if (12..40).contains(&user[0]) && user == [user[0]; 16] {
            fs.remove_secret(1, Some(recovery), &user, NOW).unwrap();
        }
    }
    fs.close().unwrap();
    check("many users");
    assert_eq!(fs.secret_users(1).unwrap().len(), 13);
    assert_eq!(
        fs.secret_hint(1, &[7; 16]).unwrap().as_deref(),
        Some("not the first")
    );
    assert_eq!(
        fs.check_secret(1, Some(&[8; 16]), &[9; 9]),
        Err(Error::WrongSecret)
    );
    assert_eq!(fs.check_secret(1, None, &[9; 9]), Ok([9; 16]));
    for number in 0..12 {
        fs.remove_secret(1, Some(recovery), &[number; 16], NOW)
            .unwrap();
    }
    fs.close().unwrap();
    check("one user");
    assert!(matches!(open(b"second"), Err(Error::WrongSecret)));
    let fs = open(recovery).unwrap();
    assert!(read_volume(&fs.volume(1).unwrap()) == run.model);
}

#[test]
#[ignore = "needs WRITABLE_IMAGE and APFSCK"]
fn changes_a_container_made_by_macos() {
    let path = std::env::var("WRITABLE_IMAGE").expect("WRITABLE_IMAGE is not set");
    let check = |what: &str| {
        let tool = std::env::var("APFSCK").expect("APFSCK is not set");
        let output = Command::new(tool).arg("-cw").arg(&path).output().unwrap();
        let text = String::from_utf8_lossy(&output.stderr).into_owned()
            + &String::from_utf8_lossy(&output.stdout);
        let known = ["Volume group uuid: odd", "Internal pool: non-zeroed"];
        let mut lines = text.lines();
        let new = lines.find(|line| !known.iter().any(|known| line.starts_with(known)));
        assert_eq!(new, None, "{what}");
    };
    let disk = fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut fs = Filesystem::open(OnFile(disk)).unwrap();
    let old = fs.container().volume_count();
    for index in 0..old {
        let mut compressed = Vec::new();
        let volume = fs.volume(index).unwrap();
        walk(&volume, |directory, entry| {
            if volume.inode(entry.inode).unwrap().is_compressed() {
                compressed.push((directory, entry.name));
            }
        });
        eprintln!("volume {index}: {} compressed files", compressed.len());
        for (directory, name) in compressed.iter().step_by(200) {
            let id = fs
                .volume(index)
                .unwrap()
                .lookup(*directory, name)
                .unwrap()
                .inode;
            let content = |fs: &Filesystem<OnFile>| {
                let volume = fs.volume(index).unwrap();
                let inode = volume.inode(id).unwrap();
                let mut data = vec![0; inode.size as usize];
                volume.read(&inode, 0, &mut data).unwrap();
                (inode.is_compressed(), data)
            };
            let (_, mut before) = content(&fs);
            fs.write(index, id, before.len() as u64, b"more", NOW)
                .unwrap();
            before.extend(b"more");
            assert!(content(&fs) == (false, before), "{name}");
        }
        compressed.retain(|(directory, name)| {
            let volume = fs.volume(index).unwrap();
            let id = volume.lookup(*directory, name).unwrap().inode;
            volume.inode(id).unwrap().is_compressed()
        });
        for (directory, name) in compressed {
            fs.remove(index, directory, &name, false, NOW).unwrap();
        }
    }
    fs.close().unwrap();
    check("removed compressed files");
    let before: Vec<_> = (0..old)
        .map(|index| digest(&fs.volume(index).unwrap()))
        .collect();
    let new = NewVolume {
        name: "VM",
        role: 8,
        uuid: [7; 16],
        group: [0; 16],
        case_sensitive: false,
        secret: None,
    };
    let volume = fs.create_volume(&new, NOW).unwrap();
    let mut run = Run::new(0x1357_2468, 50_000);
    for _ in 0..500 {
        run.step(&mut fs, volume);
    }
    fs.close().unwrap();
    check("new volume");
    assert!(read_volume(&fs.volume(volume).unwrap()) == run.model);
    for (index, before) in before.iter().enumerate() {
        let directory = fs.create(index, 2, "openxnu", &file(0o40755), NOW).unwrap();
        fs.create_snapshot(index, "openxnu", NOW).unwrap();
        for step in 0..500 {
            let id = fs.create(index, directory, &format!("{step}"), &file(0o100644), NOW);
            fs.write(index, id.unwrap(), 0, &[1; 6000], NOW).unwrap();
        }
        fs.close().unwrap();
        check("changed volume");
        fs.delete_snapshot(index, "openxnu", NOW).unwrap();
        let mut after = digest(&fs.volume(index).unwrap());
        after.retain(|(parent, name), _| *parent != directory && name != "openxnu");
        assert!(after == *before, "volume {index}");
        eprintln!("volume {index}: {} files are unchanged", after.len());
    }
    fs.close().unwrap();
    check("deleted snapshots");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn a_compression_flag_without_its_header_is_ignored() {
    let (image, disk) = Image::new("flag", 64, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "file", &file(0o100644), NOW).unwrap();
    fs.write(0, id, 0, b"old text", NOW).unwrap();
    let flags = Attributes {
        flags: Some(0x20),
        ..Attributes::default()
    };
    fs.set_attributes(0, id, &flags, NOW).unwrap();
    assert_eq!(fs.volume(0).unwrap().inode(id).unwrap().flags, 0);
    let read = |fs: &Filesystem<Disk<'_>>| {
        let volume = fs.volume(0).unwrap();
        let inode = volume.inode(id).unwrap();
        let mut data = vec![0; inode.size as usize];
        assert_eq!(volume.read(&inode, 0, &mut data).unwrap(), data.len());
        data
    };
    assert_eq!(read(&fs), b"old text");
    fs.write(0, id, 0, b"new", NOW).unwrap();
    assert_eq!(read(&fs), b"new text");
    fs.resize(0, id, 0, NOW).unwrap();
    assert_eq!(read(&fs), b"");
    let mut header = b"fpmc\x03\0\0\0\x05\0\0\0\0\0\0\0\xff".to_vec();
    header.extend(b"small");
    fs.set_xattr(0, id, "com.apple.decmpfs", &header, NOW)
        .unwrap();
    fs.set_attributes(0, id, &flags, NOW).unwrap();
    assert_eq!(read(&fs), b"small");
    fs.write(0, id, 0, b"S", NOW).unwrap();
    assert_eq!(read(&fs), b"Small");
    fs.close().unwrap();
    image.check(&disk, "compression flag");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn attributes_can_be_written_in_parts() {
    const PART: usize = 1 << 16;
    let (image, disk) = Image::new("parts", 64, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "file", &file(0o100644), NOW).unwrap();
    let name = "com.apple.ResourceFork";
    let mut want = Vec::new();
    let mut write = |fs: &mut Filesystem<Disk<'_>>, at: usize, data: &[u8]| {
        fs.write_xattr(0, id, name, at as u64, data, NOW).unwrap();
        want.resize(want.len().max(at + data.len()), 0);
        want[at..at + data.len()].copy_from_slice(data);
        assert!(fs.volume(0).unwrap().xattr(id, name).unwrap() == want);
    };
    write(&mut fs, 10, b"small");
    write(&mut fs, 0, b"head");
    for index in 0..40 {
        let data = vec![index as u8 + 1; PART - 7];
        write(&mut fs, 260 + index * PART, &data);
        if index % 9 == 0 {
            fs.commit().unwrap();
        }
    }
    write(&mut fs, 0, b"header");
    write(&mut fs, 5 * PART + 1, &[0xee; 3 * PART]);
    fs.close().unwrap();
    image.check(&disk, "attribute parts");
    fs.remove_xattr(0, id, name, NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "attribute removed");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn finder_info_is_marked() {
    let (image, disk) = Image::new("finder", 64, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "file", &file(0o100644), NOW).unwrap();
    let name = "com.apple.FinderInfo";
    fs.set_xattr(0, id, name, &[1; 32], NOW).unwrap();
    fs.clone_file(0, id, 2, "copy", NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "finder info");
    fs.remove_xattr(0, id, name, NOW).unwrap();
    fs.close().unwrap();
    image.check(&disk, "finder info removed");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn data_written_back_later_keeps_its_time() {
    const DAY: u64 = 86_400_000_000_000;
    let (image, disk) = Image::new("times", 64, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "file", &file(0o100_644), NOW).unwrap();
    let times = |fs: &Filesystem<Disk<'_>>| {
        let inode = fs.volume(0).unwrap().inode(id).unwrap();
        (inode.modified, inode.changed)
    };
    fs.write_back(0, id, 0, b"new", NOW + DAY, NOW + 2 * DAY)
        .unwrap();
    assert_eq!(times(&fs), (NOW + DAY, NOW + DAY));
    fs.write_back(0, id, 0, b"old", NOW - DAY, NOW + 2 * DAY)
        .unwrap();
    assert_eq!(times(&fs), (NOW - DAY, NOW + DAY));
    fs.close().unwrap();
    image.check(&disk, "times");
}

#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn holes_take_no_space() {
    let (image, disk) = Image::new("holes", 64, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    let id = fs.create(0, 2, "file", &file(0o100_644), NOW).unwrap();
    fs.write(0, id, 1 << 20, &[1; 4096], NOW).unwrap();
    let inode = fs.volume(0).unwrap().inode(id).unwrap();
    assert_eq!((inode.size, inode.allocated), ((1 << 20) + 4096, 4096));
    fs.close().unwrap();
    image.check(&disk, "holes");
}

#[test]
#[ignore = "needs MKAPFS"]
fn a_used_container_reads_like_a_fresh_one() {
    let (_image, disk) = Image::new("reread", 32, &[]);
    let mut fs = Filesystem::open(Disk(&disk)).unwrap();
    for round in 0..40_u64 {
        for index in 0..60_u64 {
            let name = format!("{:x}", index.wrapping_mul(round + 7) % 97);
            let data = vec![round as u8; 5000 + index as usize * 100];
            match fs.create(0, 2, &name, &file(0o100_644), NOW) {
                Ok(id) => fs.write(0, id, 0, &data, NOW).unwrap(),
                Err(Error::Exists) => {
                    fs.remove(0, 2, &name, false, NOW).unwrap();
                }
                Err(error) => panic!("{error}"),
            }
        }
        fs.commit().unwrap();
        let fresh = Filesystem::open(Disk(&disk)).unwrap();
        let list = |fs: &Filesystem<Disk<'_>>| -> Vec<(String, Vec<u8>)> {
            let volume = fs.volume(0).unwrap();
            let entries = volume.read_dir(2).unwrap().map(|entry| {
                let entry = entry.unwrap();
                let inode = volume.inode(entry.inode).unwrap();
                let mut data = vec![0; inode.size as usize];
                volume.read(&inode, 0, &mut data).unwrap();
                (entry.name, data)
            });
            entries.collect()
        };
        assert!(list(&fs) == list(&fresh), "round {round}");
    }
}
