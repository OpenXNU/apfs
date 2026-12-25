use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

use apfs::{
    Attributes, Container, Device, DeviceMut, Error, FileKind, Filesystem, NewFile, NewVolume,
    ReadError, Volume, WriteError,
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
    fs.rename(0, (dir, "file"), (2, "Moved"), NOW).unwrap();
    step(&mut fs, "rename");
    fs.rename(0, (2, "Moved"), (2, "moved"), NOW).unwrap();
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
        for entry in volume.read_dir(directory).unwrap() {
            let entry = entry.unwrap();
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
            (74..82, Some((old, id))) => {
                let old_name = (old.0, &old.1[..]);
                match fs.rename(volume, old_name, (parent, &name), NOW) {
                    Ok(()) => {
                        self.model.names.remove(&old);
                        self.model.names.insert((parent, name), id);
                    }
                    Err(error) => assert_eq!(error, Error::InvalidName),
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
                    self.directories.retain(|directory| *directory != id);
                    if !self.model.names.values().any(|other| *other == id) {
                        self.model.files.remove(&id);
                        self.model.xattrs.retain(|(owner, _), _| *owner != id);
                    }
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
