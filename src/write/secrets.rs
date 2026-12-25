use alloc::string::String;
use alloc::vec::Vec;

use super::space::Run;
use super::{Filesystem, NewSecret, Owner};
use crate::block::{put_u64, u64_at, zeroed};
#[cfg(not(test))]
use crate::keybag::Key;
use crate::keybag::{self, CONTAINER_BAG, Keybag, Unwrapped, VOLUME_BAG};
use crate::{DeviceMut, Error, Random, Result};

const CONTAINER_FLAGS: usize = 1264;
const SOFTWARE_ENCRYPTION: u64 = 0x4;
const KEYBAG: usize = 1296;
const MAX_SECRET: usize = 1024;
const MAX_HINT: usize = 256;

fn check_secret(secret: &[u8]) -> Result<()> {
    if secret.is_empty() || secret.len() > MAX_SECRET {
        return Err(Error::Unsupported("password length"));
    }
    Ok(())
}

#[cfg(not(test))]
fn fresh_key(random: Random) -> Unwrapped {
    let mut key = Key::default();
    random(&mut *key);
    Unwrapped::Long(key)
}

/// The unit tests make volumes that look like those from Core Storage.
#[cfg(test)]
fn fresh_key(random: Random) -> Unwrapped {
    let mut key = zeroize::Zeroizing::new([0; 16]);
    random(&mut *key);
    Unwrapped::Short(key)
}

impl<D: DeviceMut> Filesystem<D> {
    /// Makes an encrypted volume usable with a user's password or the recovery key.
    pub fn unlock(&mut self, volume: usize, user: Option<&[u8; 16]>, secret: &[u8]) -> Result<()> {
        let view = self.volume(volume)?;
        if !view.is_encrypted() {
            return Ok(());
        }
        view.check_features()?;
        let key = keybag::unlock(&self.container, view.uuid(), user, secret)?;
        let oid = self.state(volume)?.oid;
        self.container.keys.insert(oid, key);
        Ok(())
    }

    /// Forgets the key of an encrypted volume.
    pub fn lock(&mut self, volume: usize) -> Result<()> {
        if self.dirty {
            self.commit()?;
        }
        let oid = self.state(volume)?.oid;
        self.container.keys.remove(&oid);
        Ok(())
    }

    /// Whose secret it is. Nothing is unlocked.
    pub fn check_secret(
        &self,
        volume: usize,
        user: Option<&[u8; 16]>,
        secret: &[u8],
    ) -> Result<[u8; 16]> {
        let view = self.volume(volume)?;
        view.check_features()?;
        self.volume_bag(volume)?
            .open(user, secret)
            .map(|(user, _)| user)
    }

    /// The users that can open the volume.
    pub fn secret_users(&self, volume: usize) -> Result<Vec<[u8; 16]>> {
        Ok(self.volume_bag(volume)?.users())
    }

    pub fn secret_hint(&self, volume: usize, user: &[u8; 16]) -> Result<Option<String>> {
        self.volume_bag(volume)?.hint(user)
    }

    /// The volume key as it is kept for a user, wrapped with the user's secret.
    pub fn secret_record(&self, volume: usize, user: &[u8; 16]) -> Result<Vec<u8>> {
        let bag = self.volume_bag(volume)?;
        bag.record(user).map(<[u8]>::to_vec).ok_or(Error::NotFound)
    }

    /// Gives a user a secret in place of the old one, which `known` has to allow.
    pub fn set_secret(
        &mut self,
        volume: usize,
        known: &[u8],
        new: &NewSecret<'_>,
        now: u64,
    ) -> Result<()> {
        check_secret(new.secret)?;
        self.edit_bag(volume, now, |bag| {
            let key = bag.open(None, known)?.1;
            bag.set_user(new.user, new.secret, &key, new.random)
        })
    }

    /// Without a known secret the caller has to decide who may do this.
    pub fn remove_secret(
        &mut self,
        volume: usize,
        known: Option<&[u8]>,
        user: &[u8; 16],
        now: u64,
    ) -> Result<()> {
        self.edit_bag(volume, now, |bag| {
            if let Some(known) = known {
                bag.open(None, known)?;
            }
            bag.remove_user(user)
        })
    }

    pub fn set_secret_hint(
        &mut self,
        volume: usize,
        user: &[u8; 16],
        hint: Option<&str>,
        now: u64,
    ) -> Result<()> {
        if hint.is_some_and(|hint| hint.len() > MAX_HINT) {
            return Err(Error::InvalidName);
        }
        self.edit_bag(volume, now, |bag| {
            if !bag.users().contains(user) {
                return Err(Error::NotFound);
            }
            bag.set_hint(*user, hint);
            Ok(())
        })
    }

    fn container_bag(&self) -> Result<Keybag> {
        let container = &self.container;
        Keybag::load(container, container.keybag, container.uuid(), CONTAINER_BAG)
    }

    fn volume_bag(&self, volume: usize) -> Result<Keybag> {
        let view = self.volume(volume)?;
        if !view.is_encrypted() {
            return Err(Error::Unsupported("password of an unencrypted volume"));
        }
        let place = self.container_bag()?.volume_bag(view.uuid())?;
        Keybag::load(&self.container, place, view.uuid(), VOLUME_BAG)
    }

    /// Changes the users of a volume and commits, so that an old password stops to work at once.
    fn edit_bag(
        &mut self,
        volume: usize,
        now: u64,
        change: impl FnOnce(&mut Keybag) -> Result<()>,
    ) -> Result<()> {
        self.begin_container(now, 16)?;
        let mut bag = self.volume_bag(volume)?;
        change(&mut bag)?;
        bag.check_size(self.container.block_size)?;
        let uuid = *self.volume(volume)?.uuid();
        self.run(|fs| {
            let mut root = fs.container_bag()?;
            let place = fs.store_bag(&bag, root.volume_bag(&uuid)?)?;
            root.set_volume_bag(uuid, place);
            fs.store_root_bag(&root)
        })?;
        self.commit()
    }

    pub(super) fn create_key(
        &mut self,
        oid: u64,
        uuid: [u8; 16],
        new: &NewSecret<'_>,
    ) -> Result<()> {
        let (key, wrapping) = (fresh_key(new.random), fresh_key(new.random));
        let mut users = Keybag::new(VOLUME_BAG, uuid);
        users.set_user(new.user, new.secret, &wrapping, new.random)?;
        let mut root = if self.container.keybag.0 == 0 {
            Keybag::new(CONTAINER_BAG, *self.container.uuid())
        } else {
            self.container_bag()?
        };
        let place = self.store_bag(&users, (0, 0))?;
        root.set_volume_bag(uuid, place);
        root.set_volume_key(uuid, &key, &wrapping, new.random)?;
        self.store_root_bag(&root)?;
        let flags = u64_at(&self.superblock, CONTAINER_FLAGS)? | SOFTWARE_ENCRYPTION;
        put_u64(&mut self.superblock, CONTAINER_FLAGS, flags)?;
        self.container.keys.insert(oid, key.cipher(&uuid)?);
        Ok(())
    }

    /// Without its keys nobody can read what is left of an encrypted volume.
    pub(super) fn drop_key(&mut self, uuid: &[u8; 16]) -> Result<()> {
        let mut root = self.container_bag()?;
        if let Ok(place) = root.volume_bag(uuid) {
            self.retire_bag(place)?;
        }
        root.remove_volume(uuid);
        if !root.is_empty() {
            return self.store_root_bag(&root);
        }
        let old = core::mem::take(&mut self.container.keybag);
        self.retire_bag(old)?;
        put_u64(&mut self.superblock, KEYBAG, 0)?;
        put_u64(&mut self.superblock, KEYBAG + 8, 0)?;
        let flags = u64_at(&self.superblock, CONTAINER_FLAGS)? & !SOFTWARE_ENCRYPTION;
        put_u64(&mut self.superblock, CONTAINER_FLAGS, flags)
    }

    fn store_root_bag(&mut self, bag: &Keybag) -> Result<()> {
        let (block, count) = self.store_bag(bag, self.container.keybag)?;
        self.container.keybag = (block, count);
        put_u64(&mut self.superblock, KEYBAG, block)?;
        put_u64(&mut self.superblock, KEYBAG + 8, count)
    }

    fn store_bag(&mut self, bag: &Keybag, old: Run) -> Result<Run> {
        let size = self.container.block_size;
        let run = self.allocate(Owner::Container, 1)?;
        let data = bag.encode(run.0, size, self.xid)?;
        self.container.device.put(run.0, data);
        if old.0 != 0 {
            self.retire_bag(old)?;
        }
        Ok(run)
    }

    fn retire_bag(&mut self, old: Run) -> Result<()> {
        if !self.space.is_fresh(old.0) {
            self.stale.push(old);
        }
        self.free(Owner::Container, old)
    }

    /// An old password could still open the volume with an old keybag.
    pub(super) fn wipe_stale(&mut self) -> Result<()> {
        if self.stale.is_empty() {
            return Ok(());
        }
        let size = u64::from(self.container.block_size);
        let device = self.container.device.device();
        for (block, count) in self.stale.drain(..) {
            device.write_at(block * size, &zeroed((count * size) as usize)?)?;
        }
        Ok(device.flush()?)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::RefCell;
    use std::process::Command;
    use std::{env, format, fs, vec};

    use super::*;
    use crate::write::{NewFile, NewVolume};
    use crate::{Device, ReadError, WriteError};

    struct Disk<'a>(&'a RefCell<Vec<u8>>);

    impl Device for Disk<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ReadError> {
            let data = self.0.borrow();
            let data = data
                .get(offset as usize..)
                .and_then(|data| data.get(..buf.len()));
            buf.copy_from_slice(data.ok_or(ReadError)?);
            Ok(())
        }
    }

    impl DeviceMut for Disk<'_> {
        fn write_at(&self, offset: u64, data: &[u8]) -> core::result::Result<(), WriteError> {
            let mut disk = self.0.borrow_mut();
            let place = disk.get_mut(offset as usize..);
            let place = place.and_then(|place| place.get_mut(..data.len()));
            place.ok_or(WriteError)?.copy_from_slice(data);
            Ok(())
        }

        fn flush(&self) -> core::result::Result<(), WriteError> {
            Ok(())
        }
    }

    /// `FSAPFSINFO` is a reader that others wrote.
    #[test]
    #[ignore = "needs MKAPFS and FSAPFSINFO"]
    fn volumes_with_short_keys_work() {
        const NOW: u64 = 1_766_000_000_000_000_000;
        let path = env::temp_dir().join(format!("apfs-short-{}", std::process::id()));
        fs::File::create(&path).unwrap().set_len(600 << 20).unwrap();
        let made = Command::new(env::var("MKAPFS").unwrap())
            .arg(&path)
            .status();
        assert!(made.unwrap().success());
        let disk = RefCell::new(fs::read(&path).unwrap());
        let random = |buf: &mut [u8]| {
            for (index, byte) in buf.iter_mut().enumerate() {
                *byte = (index as u8).wrapping_mul(29) ^ 0x5b;
            }
        };
        let secret = |secret| NewSecret {
            secret,
            user: [7; 16],
            random,
        };
        let new = NewVolume {
            name: "Converted",
            role: 0,
            uuid: [7; 16],
            group: [0; 16],
            case_sensitive: false,
            secret: Some(secret(&b"first"[..])),
        };
        let mut fs = Filesystem::open(Disk(&disk)).unwrap();
        assert_eq!(fs.create_volume(&new, NOW), Ok(1));
        let file = NewFile {
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            device: 0,
            link: None,
        };
        let content = |index: usize| vec![index as u8 + 1; 3000 * index + 5];
        for index in 0..40 {
            let id = fs
                .create(1, 2, &format!("file {index}"), &file, NOW)
                .unwrap();
            fs.write(1, id, 0, &content(index), NOW).unwrap();
        }
        fs.set_secret(1, b"first", &secret(b"second"), NOW).unwrap();
        fs.close().unwrap();

        let mut fs = Filesystem::open(Disk(&disk)).unwrap();
        assert_eq!(fs.unlock(1, None, b"first"), Err(Error::WrongSecret));
        fs.unlock(1, None, b"second").unwrap();
        let view = fs.volume(1).unwrap();
        for index in 0..40 {
            let id = view.lookup(2, &format!("file {index}")).unwrap().inode;
            let mut data = vec![0; content(index).len()];
            let done = view.read(&view.inode(id).unwrap(), 0, &mut data).unwrap();
            assert_eq!((done, &data), (data.len(), &content(index)));
        }

        fs::write(&path, &*disk.borrow()).unwrap();
        let sums = path.with_extension("sums");
        let read = |password: &str| {
            let _ = fs::remove_file(&sums);
            let mut command = Command::new(env::var("FSAPFSINFO").unwrap());
            let command = command.args(["-H", "-d", "-p", password, "-B"]);
            command.arg(&sums).arg(&path).output().unwrap();
            fs::read_to_string(&sums).unwrap()
        };
        let (good, bad) = (read("second"), read("first"));
        for index in 0..40 {
            fs::write(&sums, content(index)).unwrap();
            let sum = Command::new("md5sum").arg(&sums).output().unwrap().stdout;
            let sum = String::from_utf8(sum).unwrap();
            let line = good
                .lines()
                .find(|line| line.contains(&format!("/file {index}|")));
            assert_eq!(line.unwrap().get(..32), sum.get(..32), "file {index}");
        }
        assert!(!bad.contains("/file "));
        fs::remove_file(&sums).unwrap();
        fs::remove_file(&path).unwrap();
    }
}
