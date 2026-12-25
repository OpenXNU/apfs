use aes_kw::cipher::{Array, KeyInit};
use aes_kw::{KwAes128, KwAes256};
use alloc::string::String;
use alloc::vec::Vec;
use pbkdf2::hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::block::{
    array_at, checksum_valid, finish, owned_str, put, put_u16, put_u32, u16_at, u32_at, u64_at,
    zeroed,
};
use crate::crypto::{Xts, first_unit};
use crate::{Container, Device, Error, Result};

pub(crate) const CONTAINER_BAG: u32 = u32::from_be_bytes(*b"keys");
pub(crate) const VOLUME_BAG: u32 = u32::from_be_bytes(*b"recs");
const VERSION: u16 = 2;
const MAX_BLOCKS: u64 = 64;
const MAX_ROUNDS: u64 = 10_000_000;
const HEADER: usize = 48;
const ENTRY_HEADER: usize = 24;

const VOLUME_KEY: u16 = 2;
const UNLOCK_RECORDS: u16 = 3;
const HINT: u16 = 4;

/// Fills a buffer with random bytes that are good enough for keys.
pub type Random = fn(&mut [u8]);

/// The user of the recovery key.
pub const RECOVERY_USER: [u8; 16] = 0xebc6_c064_0000_11aa_aa11_0030_6543_ecac_u128.to_be_bytes();

const ROUNDS: u32 = 200_000;
/// What the checksum of a wrapped key starts with.
const MAC_PREFIX: [u8; 6] = [0x01, 0x16, 0x20, 0x17, 0x15, 0x05];
const VOLUME_KEY_FLAGS: [u8; 8] = [0, 0, 0, 0, 1, 0, 0xa9, 0xab];
const UNLOCK_FLAGS: [u8; 8] = [0, 0, 0, 0, 2, 0, 0xa9, 0xab];

const BAD: Error = Error::Corrupt("keybag");
const NO_KEY: Error = Error::Unsupported("volume without a stored key");

/// The attributes inside a wrapped key, in the encoding of ASN.1.
mod tag {
    pub const RECORD: u8 = 0x30;
    pub const KEY: u8 = 0xa3;
    pub const VERSION: u8 = 0x80;
    pub const MAC: u8 = 0x81;
    pub const MAC_SALT: u8 = 0x82;
    pub const UUID: u8 = 0x81;
    pub const FLAGS: u8 = 0x82;
    pub const DATA: u8 = 0x83;
    pub const ROUNDS: u8 = 0x84;
    pub const SALT: u8 = 0x85;
}

const SHORT_KEYS: u32 = 0x2;

struct Entry {
    user: [u8; 16],
    kind: u16,
    data: Vec<u8>,
}

pub(crate) struct Keybag {
    kind: u32,
    uuid: [u8; 16],
    entries: Vec<Entry>,
}

impl Keybag {
    pub fn new(kind: u32, uuid: [u8; 16]) -> Self {
        Self {
            kind,
            uuid,
            entries: Vec::new(),
        }
    }

    pub fn load<D: Device>(
        container: &Container<D>,
        (block, count): (u64, u64),
        uuid: &[u8; 16],
        kind: u32,
    ) -> Result<Self> {
        if block == 0 || !(1..=MAX_BLOCKS).contains(&count) {
            return Err(BAD);
        }
        let size = u64::from(container.block_size);
        let mut data = zeroed((count * size) as usize)?;
        container.read_bytes(block, 0, &mut data)?;
        let unit = first_unit(block, container.block_size);
        Xts::new(uuid, uuid).decrypt(unit, &mut data)?;
        if !checksum_valid(&data) || u32_at(&data, 24)? != kind {
            return Err(BAD);
        }
        if u16_at(&data, 32)? != VERSION {
            return Err(Error::Unsupported("keybag version"));
        }
        let mut bag = Self::new(kind, *uuid);
        let mut at = HEADER;
        for _ in 0..u16_at(&data, 34)? {
            let len = usize::from(u16_at(&data, at + 18)?);
            let value = data
                .get(at + ENTRY_HEADER..)
                .and_then(|tail| tail.get(..len));
            bag.entries.push(Entry {
                user: array_at(&data, at)?,
                kind: u16_at(&data, at + 16)?,
                data: value.ok_or(BAD)?.to_vec(),
            });
            at += (ENTRY_HEADER + len).next_multiple_of(16);
        }
        Ok(bag)
    }

    fn len(&self) -> usize {
        let entry = |entry: &Entry| (ENTRY_HEADER + entry.data.len()).next_multiple_of(16);
        HEADER + self.entries.iter().map(entry).sum::<usize>()
    }

    /// Keybags of more than one block are read, but never made.
    pub fn check_size(&self, block_size: u32) -> Result<()> {
        if self.len() > block_size as usize {
            return Err(Error::NoSpace);
        }
        Ok(())
    }

    /// The encrypted form for a place on the disk.
    pub fn encode(&self, block: u64, block_size: u32, xid: u64) -> Result<Vec<u8>> {
        self.check_size(block_size)?;
        let mut data = zeroed(block_size as usize)?;
        put_u16(&mut data, 32, VERSION)?;
        put_u16(&mut data, 34, self.entries.len() as u16)?;
        put_u32(&mut data, 36, (self.len() - 32) as u32)?;
        let mut at = HEADER;
        for entry in &self.entries {
            let end = at + ENTRY_HEADER + entry.data.len();
            let space = data.get_mut(at..end).ok_or(BAD)?;
            put(space, 0, entry.user)?;
            put_u16(space, 16, entry.kind)?;
            put_u16(space, 18, entry.data.len() as u16)?;
            let (_, value) = space.split_at_mut_checked(ENTRY_HEADER).ok_or(BAD)?;
            value.copy_from_slice(&entry.data);
            at = end.next_multiple_of(16);
        }
        finish(&mut data, 0, xid, self.kind, 0)?;
        let unit = first_unit(block, block_size);
        Xts::new(&self.uuid, &self.uuid).encrypt(unit, &mut data)?;
        Ok(data)
    }

    fn find(&self, kind: u16, user: &[u8; 16]) -> Option<&[u8]> {
        let matches = |entry: &&Entry| (entry.kind, &entry.user) == (kind, user);
        self.entries
            .iter()
            .find(matches)
            .map(|entry| &entry.data[..])
    }

    fn remove(&mut self, kind: u16, user: &[u8; 16]) {
        self.entries
            .retain(|entry| (entry.kind, &entry.user) != (kind, user));
    }

    fn set(&mut self, kind: u16, user: [u8; 16], data: Vec<u8>) {
        let same = |entry: &&mut Entry| (entry.kind, entry.user) == (kind, user);
        match self.entries.iter_mut().find(same) {
            Some(entry) => entry.data = data,
            None => self.entries.push(Entry { user, kind, data }),
        }
    }

    pub fn users(&self) -> Vec<[u8; 16]> {
        let unlocks = self.entries.iter().filter(|e| e.kind == UNLOCK_RECORDS);
        unlocks.map(|entry| entry.user).collect()
    }

    pub fn hint(&self, user: &[u8; 16]) -> Result<Option<String>> {
        self.find(HINT, user).map(owned_str).transpose()
    }

    pub fn set_hint(&mut self, user: [u8; 16], hint: Option<&str>) {
        match hint {
            Some(hint) => self.set(HINT, user, hint.as_bytes().to_vec()),
            None => self.remove(HINT, &user),
        }
    }

    pub fn record(&self, user: &[u8; 16]) -> Option<&[u8]> {
        self.find(UNLOCK_RECORDS, user)
    }

    pub fn remove_user(&mut self, user: &[u8; 16]) -> Result<()> {
        if self.find(UNLOCK_RECORDS, user).is_none() {
            return Err(Error::NotFound);
        }
        if self.users().len() == 1 {
            return Err(Error::LastSecret);
        }
        self.remove(UNLOCK_RECORDS, user);
        self.remove(HINT, user);
        Ok(())
    }

    /// Where the keybag of a volume is.
    pub fn volume_bag(&self, volume: &[u8; 16]) -> Result<(u64, u64)> {
        let place = self.find(UNLOCK_RECORDS, volume).ok_or(NO_KEY)?;
        Ok((u64_at(place, 0)?, u64_at(place, 8)?))
    }

    pub fn set_volume_bag(&mut self, volume: [u8; 16], (block, count): (u64, u64)) {
        let place = [block.to_le_bytes(), count.to_le_bytes()].concat();
        self.set(UNLOCK_RECORDS, volume, place);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn remove_volume(&mut self, volume: &[u8; 16]) {
        self.entries.retain(|entry| entry.user != *volume);
    }

    pub fn set_volume_key(
        &mut self,
        volume: [u8; 16],
        key: &Unwrapped,
        wrapping: &Unwrapped,
        random: Random,
    ) -> Result<()> {
        let data = wrap(&volume, VOLUME_KEY_FLAGS, key, wrapping, None, random)?;
        self.set(VOLUME_KEY, volume, data);
        Ok(())
    }

    /// Adds a user, or replaces what the user knows.
    pub fn set_user(
        &mut self,
        user: [u8; 16],
        secret: &[u8],
        key: &Unwrapped,
        random: Random,
    ) -> Result<()> {
        let mut salt = [0; 16];
        random(&mut salt);
        let mut wrapping = Key::default();
        pbkdf2::pbkdf2_hmac::<Sha256>(secret, &salt, ROUNDS, &mut *wrapping);
        let wrapping = Unwrapped::Long(wrapping);
        let data = wrap(&user, UNLOCK_FLAGS, key, &wrapping, Some(&salt), random)?;
        self.set(UNLOCK_RECORDS, user, data);
        Ok(())
    }

    /// The key that a secret opens, for one user or for any, and whose secret it is.
    pub fn open(&self, user: Option<&[u8; 16]>, secret: &[u8]) -> Result<([u8; 16], Unwrapped)> {
        let mut skipped = None;
        for entry in &self.entries {
            if entry.kind != UNLOCK_RECORDS || user.is_some_and(|user| *user != entry.user) {
                continue;
            }
            let found = WrappedKey::parse(&entry.data).and_then(|key| key.unwrap_secret(secret));
            match found {
                Ok(Some(key)) => return Ok((entry.user, key)),
                Ok(None) => {}
                Err(error) => skipped = Some(error),
            }
        }
        Err(skipped.unwrap_or(Error::WrongSecret))
    }
}

fn append(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    match value.len() {
        len @ ..0x80 => out.push(len as u8),
        len @ ..0x100 => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(value);
}

fn wrap(
    uuid: &[u8; 16],
    mut flags: [u8; 8],
    key: &Unwrapped,
    wrapping: &Unwrapped,
    salt: Option<&[u8; 16]>,
    random: Random,
) -> Result<Vec<u8>> {
    // Shorter keys leave the rest of the space empty.
    let mut wrapped = [0; 40];
    let done = match (key, wrapping) {
        (Unwrapped::Long(key), Unwrapped::Long(wrapping)) => {
            KwAes256::new(&Array(**wrapping)).wrap_key(&**key, &mut wrapped)
        }
        (Unwrapped::Short(key), _) => {
            let wrapping = wrapping.bytes().first_chunk().ok_or(BAD)?;
            flags[0] |= SHORT_KEYS as u8;
            KwAes128::new(&Array(*wrapping)).wrap_key(&**key, &mut wrapped)
        }
        (Unwrapped::Long(_), Unwrapped::Short(_)) => return Err(BAD),
    };
    done.map_err(|_| BAD)?;
    let mut fields = Vec::new();
    append(&mut fields, tag::VERSION, &[0]);
    append(&mut fields, tag::UUID, uuid);
    append(&mut fields, tag::FLAGS, &flags);
    append(&mut fields, tag::DATA, &wrapped);
    if let Some(salt) = salt {
        let [_, rounds @ ..] = ROUNDS.to_be_bytes();
        append(&mut fields, tag::ROUNDS, &rounds);
        append(&mut fields, tag::SALT, salt);
    }
    let mut inner = Vec::new();
    append(&mut inner, tag::KEY, &fields);

    let mut mac_salt = [0; 8];
    random(&mut mac_salt);
    let mut record = Vec::new();
    append(&mut record, tag::VERSION, &[0]);
    append(&mut record, tag::MAC, &checksum(&mac_salt, &inner)?);
    append(&mut record, tag::MAC_SALT, &mac_salt);
    record.extend(inner);
    let mut out = Vec::new();
    append(&mut out, tag::RECORD, &record);
    Ok(out)
}

fn checksum(salt: &[u8; 8], inner: &[u8]) -> Result<[u8; 32]> {
    let key = Sha256::new().chain_update(MAC_PREFIX).chain_update(salt);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.finalize()).map_err(|_| BAD)?;
    mac.update(inner);
    Ok(mac.finalize().into_bytes().into())
}

fn split_value(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let [tag, len, rest @ ..] = data else {
        return Err(BAD);
    };
    let (len, rest) = if len & 0x80 == 0 {
        (usize::from(*len), rest)
    } else {
        let (digits, rest) = rest.split_at_checked(usize::from(len & 0x7f)).ok_or(BAD)?;
        (number(digits)? as usize, rest)
    };
    let (value, rest) = rest.split_at_checked(len).ok_or(BAD)?;
    Ok((*tag, value, rest))
}

fn number(digits: &[u8]) -> Result<u64> {
    if digits.len() > 4 {
        return Err(BAD);
    }
    Ok(digits
        .iter()
        .fold(0, |sum, digit| sum << 8 | u64::from(*digit)))
}

fn field(mut data: &[u8], want: u8) -> Result<&[u8]> {
    while !data.is_empty() {
        let (tag, value, rest) = split_value(data)?;
        if tag == want {
            return Ok(value);
        }
        data = rest;
    }
    Err(BAD)
}

pub(crate) type Key = Zeroizing<[u8; 32]>;

/// Volumes converted from Core Storage keep its shorter keys.
pub(crate) enum Unwrapped {
    Long(Key),
    Short(Zeroizing<[u8; 16]>),
}

struct WrappedKey<'a> {
    fields: &'a [u8],
    data: &'a [u8],
    short: bool,
}

impl<'a> WrappedKey<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self> {
        let fields = field(field(raw, tag::RECORD)?, tag::KEY)?;
        Ok(Self {
            fields,
            data: field(fields, tag::DATA)?,
            short: u32_at(field(fields, tag::FLAGS)?, 0)? & SHORT_KEYS != 0,
        })
    }

    /// Nothing if `key` is not the right one.
    fn unwrap(&self, key: &[u8]) -> Result<Option<Unwrapped>> {
        const SIZE: Error = Error::Unsupported("key size");
        if self.short {
            let data = self.data.first_chunk::<24>().ok_or(SIZE)?;
            let wrapping = KwAes128::new(&Array(*key.first_chunk().ok_or(SIZE)?));
            let mut out = Zeroizing::new([0; 16]);
            let done = wrapping.unwrap_key(data, &mut *out).is_ok();
            return Ok(done.then_some(Unwrapped::Short(out)));
        }
        if self.data.len() != 40 {
            return Err(SIZE);
        }
        let wrapping = KwAes256::new(&Array(*key.first_chunk().ok_or(SIZE)?));
        let mut out = Key::default();
        let done = wrapping.unwrap_key(self.data, &mut *out).is_ok();
        Ok(done.then_some(Unwrapped::Long(out)))
    }

    fn unwrap_secret(&self, secret: &[u8]) -> Result<Option<Unwrapped>> {
        let rounds = number(field(self.fields, tag::ROUNDS)?)?;
        if !(1..=MAX_ROUNDS).contains(&rounds) {
            return Err(BAD);
        }
        let salt = field(self.fields, tag::SALT)?;
        let mut key = Key::default();
        pbkdf2::pbkdf2_hmac::<Sha256>(secret, salt, rounds as u32, &mut *key);
        self.unwrap(&*key)
    }
}

impl Unwrapped {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Long(key) => &**key,
            Self::Short(key) => &**key,
        }
    }

    /// What a volume with this key and number is encrypted with.
    pub fn cipher(&self, id: &[u8]) -> Result<Xts> {
        match self {
            Self::Long(key) => {
                let (data, tweak) = key.split_first_chunk().ok_or(BAD)?;
                Ok(Xts::new(data, tweak.first_chunk().ok_or(BAD)?))
            }
            Self::Short(key) => {
                let tweak = Sha256::new()
                    .chain_update(**key)
                    .chain_update(id)
                    .finalize();
                Ok(Xts::new(key, tweak.first_chunk().ok_or(BAD)?))
            }
        }
    }
}

/// Finds the key of a volume with a user's password or the recovery key.
pub(crate) fn unlock<D: Device>(
    container: &Container<D>,
    volume: &[u8; 16],
    user: Option<&[u8; 16]>,
    secret: &[u8],
) -> Result<Xts> {
    let bag = Keybag::load(container, container.keybag, container.uuid(), CONTAINER_BAG)?;
    let wrapped = WrappedKey::parse(bag.find(VOLUME_KEY, volume).ok_or(NO_KEY)?)?;
    let users = Keybag::load(container, bag.volume_bag(volume)?, volume, VOLUME_BAG)?;
    let (_, key) = users.open(user, secret)?;
    let key = wrapped.unwrap(key.bytes())?.ok_or(BAD)?;
    key.cipher(field(wrapped.fields, tag::UUID)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_split_by_length() {
        assert_eq!(field(&[0x80, 1, 7, 0x81, 2, 8, 9], 0x81), Ok(&[8, 9][..]));
        assert_eq!(field(&[0x80, 0x81, 1, 7], 0x80), Ok(&[7][..]));
        assert_eq!(field(&[0x80, 0x82, 0, 1, 7], 0x80), Ok(&[7][..]));
        for bad in [
            &[0x80][..],
            &[0x80, 2, 1],
            &[0x80, 0x85, 1, 1, 1, 1, 1],
            &[0x80, 0x82, 1],
        ] {
            assert!(field(bad, 0x81).is_err());
        }
    }
}
