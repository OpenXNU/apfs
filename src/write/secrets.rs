use alloc::string::String;
use alloc::vec::Vec;

use super::space::Run;
use super::{Filesystem, NewSecret, Owner};
use crate::block::{put_u64, u64_at, zeroed};
use crate::keybag::{self, CONTAINER_BAG, Key, Keybag, VOLUME_BAG};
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
            let key = bag.open(None, known)?.1.long()?;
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
        let fresh = |random: Random| {
            let mut key = Key::default();
            random(&mut *key);
            key
        };
        let (key, wrapping) = (fresh(new.random), fresh(new.random));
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
        self.container.keys.insert(oid, keybag::cipher(&key)?);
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
