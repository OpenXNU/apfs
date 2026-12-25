use super::edit::{Edit, Target};
use super::node::Order;
use super::records::{EntryRecord, InodeRecord, entry_key, key};
use super::streams::SOFTWARE_KEY;
use super::{Filesystem, MAX_VOLUME_NAME, Owner, VolumeState, WRITER};
use crate::block::{ObjectType, PHYSICAL, put, put_u16, put_u32, put_u64, u32_at, u64_at, zeroed};
use crate::volume::{ONE_KEY, RecordKey, UNENCRYPTED};
use crate::{DeviceMut, Error, ROOT_INODE, Random, Result};

const PRIVATE_DIR: u64 = 3;
const FIRST_FREE_ID: u64 = 16;
/// Where the system volume of a group starts numbering its files.
const SYSTEM_IDS: u64 = 0x0800_0000_0000_0000;
const ROLE_SYSTEM: u16 = 1;
const TREE: u32 = ObjectType::TreeRoot as u32;
const HARDLINK_MAP: u64 = 0x2;
const VOLUME_GROUP: u64 = 0x10;
/// One user of software encryption, format 5, protection class 3, key revision 1.
const SOFTWARE_STATE: [u8; 24] = [
    1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
];

pub struct NewVolume<'a> {
    pub name: &'a str,
    pub role: u16,
    pub uuid: [u8; 16],
    pub group: [u8; 16],
    pub case_sensitive: bool,
    /// Makes the volume encrypted.
    pub secret: Option<NewSecret<'a>>,
}

pub struct NewSecret<'a> {
    pub secret: &'a [u8],
    /// The volume's own number stands for the first user.
    pub user: [u8; 16],
    pub random: Random,
}

impl<D: DeviceMut> Filesystem<D> {
    /// Adds a volume and returns its index.
    pub fn create_volume(&mut self, new: &NewVolume<'_>, now: u64) -> Result<usize> {
        self.begin_container(now, 16)?;
        if new.name.is_empty() || new.name.len() > MAX_VOLUME_NAME || new.name.contains('\0') {
            return Err(Error::InvalidName);
        }
        let slots = u32_at(&self.superblock, 180)? as usize;
        let taken = |slot: &usize| u64_at(&self.superblock, 184 + slot * 8) == Ok(0);
        let slot = (0..slots).find(taken).ok_or(Error::NoSpace)?;
        self.run(|fs| fs.build_volume(new, slot, now))
    }

    fn build_volume(&mut self, new: &NewVolume<'_>, slot: usize, now: u64) -> Result<usize> {
        let block = self.container.block_size as usize;
        let mut map = zeroed(block)?;
        put_u32(&mut map, 40, PHYSICAL | TREE)?;
        put_u32(&mut map, 44, PHYSICAL | TREE)?;
        let mut data = zeroed(block)?;
        put(&mut data, 32, *b"APSB")?;
        put_u32(&mut data, 36, slot as u32)?;
        let grouped = new.group != [0; 16];
        let features = HARDLINK_MAP | if grouped { VOLUME_GROUP } else { 0 };
        put_u64(&mut data, 40, features)?;
        put_u64(&mut data, 56, if new.case_sensitive { 8 } else { 1 })?;
        for (at, value) in [(96, 5), (104, 6), (112, 1)] {
            put_u16(&mut data, at, value)?;
        }
        put_u32(&mut data, 116, TREE)?;
        put_u32(&mut data, 120, PHYSICAL | TREE)?;
        put_u32(&mut data, 124, PHYSICAL | TREE)?;
        let system = grouped && new.role == ROLE_SYSTEM;
        let first = FIRST_FREE_ID + if system { SYSTEM_IDS } else { 0 };
        put_u64(&mut data, 176, first)?;
        put(&mut data, 240, new.uuid)?;
        let encrypted = new.secret.is_some();
        put_u64(
            &mut data,
            264,
            if encrypted { ONE_KEY } else { UNENCRYPTED },
        )?;
        data.get_mut(272..272 + WRITER.len())
            .ok_or(Error::Failed)?
            .copy_from_slice(WRITER);
        put_u64(&mut data, 304, now)?;
        put_u64(&mut data, 312, self.xid)?;
        data.get_mut(704..704 + new.name.len())
            .ok_or(Error::Failed)?
            .copy_from_slice(new.name.as_bytes());
        put_u32(&mut data, 960, 3)?;
        put_u16(&mut data, 964, new.role)?;
        put(&mut data, 1008, new.group)?;

        let oid = self.next_oid()?;
        let index = self.volumes.len();
        self.volumes.push(VolumeState {
            oid,
            data,
            map,
            dirty: true,
        });
        if let Some(secret) = &new.secret {
            self.create_key(oid, new.uuid, secret)?;
        }
        let owner = Owner::Volume(index);
        let mut target = Target {
            root: 0,
            physical: true,
            owner,
            order: Order::Pairs,
            subtype: ObjectType::Omap,
        };
        let root = self.new_tree(&target)?;
        put_u64(&mut self.state_mut(index)?.map, 48, root)?;
        for (at, subtype) in [
            (136, ObjectType::Records),
            (144, ObjectType::ExtentRefs),
            (152, ObjectType::SnapshotMeta),
        ] {
            target.subtype = subtype;
            target.physical = subtype != ObjectType::Records;
            let root = self.new_tree(&target)?;
            put_u64(&mut self.state_mut(index)?.data, at, root)?;
        }
        for (id, name) in [(ROOT_INODE, "root"), (PRIVATE_DIR, "private-dir")] {
            let inode = InodeRecord::new(id, 1, name, 0o40755, now)?;
            let entry = entry_key(1, name, true, !new.case_sensitive)?;
            self.edit_records(
                index,
                &key(id, RecordKey::INODE),
                Edit::Insert(&inode.encode()),
            )?;
            let val = EntryRecord::new(id, now, 0o40755).encode();
            self.edit_records(index, &entry, Edit::Insert(&val))?;
        }
        if encrypted {
            let state = key(SOFTWARE_KEY, RecordKey::CRYPTO_STATE);
            self.edit_records(index, &state, Edit::Insert(&SOFTWARE_STATE))?;
        }
        put_u64(&mut self.superblock, 184 + slot * 8, oid)?;
        self.container.volumes.push(oid);
        Ok(index)
    }
}
