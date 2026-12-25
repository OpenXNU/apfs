use aes_kw::KwAes256;
use aes_kw::cipher::{Array, KeyInit};
use alloc::vec::Vec;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::block::{array_at, checksum_valid, u16_at, u32_at, u64_at, zeroed};
use crate::crypto::{Xts, first_unit};
use crate::{Container, Device, Error, Result};

const CONTAINER_BAG: u32 = u32::from_be_bytes(*b"keys");
const VOLUME_BAG: u32 = u32::from_be_bytes(*b"recs");
const VERSION: u16 = 2;
const MAX_BLOCKS: u64 = 64;
const MAX_ROUNDS: u64 = 10_000_000;
const HEADER: usize = 48;
const ENTRY_HEADER: usize = 24;

const VOLUME_KEY: u16 = 2;
const UNLOCK_RECORDS: u16 = 3;

const BAD: Error = Error::Corrupt("keybag");

/// The attributes inside a wrapped key, in the encoding of ASN.1.
mod tag {
    pub const RECORD: u8 = 0x30;
    pub const KEY: u8 = 0xa3;
    pub const FLAGS: u8 = 0x82;
    pub const DATA: u8 = 0x83;
    pub const ROUNDS: u8 = 0x84;
    pub const SALT: u8 = 0x85;
}

const SHORT_KEYS: u32 = 0x2;

struct Keybag(Vec<u8>);

impl Keybag {
    fn load<D: Device>(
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
        Ok(Self(data))
    }

    fn entries(&self) -> impl Iterator<Item = Result<(u16, [u8; 16], &[u8])>> {
        let count = u16_at(&self.0, 34).unwrap_or(0);
        let mut at = HEADER;
        (0..count).map(move |_| {
            let len = usize::from(u16_at(&self.0, at + 18)?);
            let data = self
                .0
                .get(at + ENTRY_HEADER..)
                .and_then(|tail| tail.get(..len));
            let entry = (
                u16_at(&self.0, at + 16)?,
                array_at(&self.0, at)?,
                data.ok_or(BAD)?,
            );
            at += (ENTRY_HEADER + len).next_multiple_of(16);
            Ok(entry)
        })
    }

    fn find(&self, kind: u16, uuid: &[u8; 16]) -> Result<&[u8]> {
        for entry in self.entries() {
            let (tag, id, data) = entry?;
            if (tag, &id) == (kind, uuid) {
                return Ok(data);
            }
        }
        Err(Error::Unsupported("volume without a stored key"))
    }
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

type Key = Zeroizing<[u8; 32]>;

struct WrappedKey<'a> {
    fields: &'a [u8],
    data: &'a [u8; 40],
}

impl<'a> WrappedKey<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self> {
        let fields = field(field(raw, tag::RECORD)?, tag::KEY)?;
        let data = field(fields, tag::DATA)?;
        if u32_at(field(fields, tag::FLAGS)?, 0)? & SHORT_KEYS != 0 {
            return Err(Error::Unsupported("volume converted from Core Storage"));
        }
        let data = data
            .try_into()
            .map_err(|_| Error::Unsupported("key size"))?;
        Ok(Self { fields, data })
    }

    /// Nothing if `key` is not the right one.
    fn unwrap(&self, key: &Key) -> Option<Key> {
        let mut out = Zeroizing::new([0; 32]);
        let wrapping = KwAes256::new(&Array(**key));
        wrapping.unwrap_key(self.data, &mut *out).ok()?;
        Some(out)
    }

    fn unwrap_with_secret(&self, secret: &[u8]) -> Result<Option<Key>> {
        let rounds = number(field(self.fields, tag::ROUNDS)?)?;
        if !(1..=MAX_ROUNDS).contains(&rounds) {
            return Err(BAD);
        }
        let salt = field(self.fields, tag::SALT)?;
        let mut key = Zeroizing::new([0; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(secret, salt, rounds as u32, &mut *key);
        Ok(self.unwrap(&key))
    }
}

/// Finds the key of a volume with a user's password or the recovery key.
pub(crate) fn unlock<D: Device>(
    container: &Container<D>,
    place: (u64, u64),
    volume: &[u8; 16],
    secret: &[u8],
) -> Result<Xts> {
    let bag = Keybag::load(container, place, container.uuid(), CONTAINER_BAG)?;
    let volume_key = WrappedKey::parse(bag.find(VOLUME_KEY, volume)?)?;
    let place = bag.find(UNLOCK_RECORDS, volume)?;
    let place = (u64_at(place, 0)?, u64_at(place, 8)?);
    let bag = Keybag::load(container, place, volume, VOLUME_BAG)?;
    let mut skipped = None;
    for entry in bag.entries() {
        let (UNLOCK_RECORDS, _, data) = entry? else {
            continue;
        };
        let found = WrappedKey::parse(data).and_then(|key| key.unwrap_with_secret(secret));
        match found {
            Ok(Some(key)) => {
                let key = volume_key.unwrap(&key).ok_or(BAD)?;
                let (data, tweak) = key.split_first_chunk().ok_or(BAD)?;
                return Ok(Xts::new(data, tweak.first_chunk().ok_or(BAD)?));
            }
            Ok(None) => {}
            Err(error) => skipped = Some(error),
        }
    }
    Err(skipped.unwrap_or(Error::WrongSecret))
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
