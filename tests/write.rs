use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;

use apfs::{
    Attributes, Container, Device, DeviceMut, DirEntry, Error, FileKind, Filesystem, NewFile,
    NewVolume, ReadError, Volume, WriteError,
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
    fs.create(0, 2, "link", &link, NOW).unwrap();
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
            (68..74, Some((_, id))) if is_file(&id, &self.model) => {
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
        if kept.len() < 2 || (kept.len() < 7 && run.random.below(2) == 0) {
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

/// Everything before a flush is on the disk, and any sectors of what came after it may be.
#[test]
#[ignore = "needs MKAPFS and APFSCK"]
fn survives_power_loss() {
    const SECTOR: usize = 512;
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

/// `WRITABLE_IMAGE` is a scratch copy of a container made by macOS.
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
    // The checker does not know all kinds of compressed files, and macOS left two oddities.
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
