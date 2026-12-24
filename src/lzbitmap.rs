//! LZBITMAP decoder, after the format implemented by Corellium's MIT-licensed libzbitmap.

use crate::block::array_at;
use crate::{Error, Result};

const MAGIC: [u8; 4] = *b"ZBM\x09";
const MAX_CHUNK: usize = 0x8000;
const PLAIN_HEADER: usize = 6;
const HEADER: usize = 15;
const MAPS: usize = 12;
const MAPS_SIZE: usize = 17;
const FIRST_MAP: u8 = 3;
const REPEAT: u8 = 15;
const BAD: Error = Error::Corrupt("LZBITMAP data");

#[derive(Clone, Copy, Default)]
struct Map {
    literals: u8,
    distance_bytes: u8,
}

struct Bytes<'a>(core::slice::Iter<'a, u8>);

impl<'a> Bytes<'a> {
    fn at(chunk: &'a [u8], start: usize) -> Result<Self> {
        Ok(Self(chunk.get(start..).ok_or(BAD)?.iter()))
    }

    fn next(&mut self) -> Result<u8> {
        self.0.next().copied().ok_or(BAD)
    }
}

struct Nibbles<'a> {
    bytes: Bytes<'a>,
    high: Option<u8>,
    peeked: Option<u8>,
}

impl Nibbles<'_> {
    fn next(&mut self) -> Result<u8> {
        if let Some(nibble) = self.peeked.take().or_else(|| self.high.take()) {
            return Ok(nibble);
        }
        let byte = self.bytes.next()?;
        self.high = Some(byte >> 4);
        Ok(byte & 15)
    }

    fn repeats(&mut self) -> Result<usize> {
        let next = self.next()?;
        if next != REPEAT {
            self.peeked = Some(next);
            return Ok(1);
        }
        let mut total = 4;
        loop {
            let more = self.next()?;
            total += usize::from(more);
            if more != REPEAT {
                return Ok(total);
            }
        }
    }
}

fn u24_at(data: &[u8], at: usize) -> Result<usize> {
    let [low, mid, high] = array_at(data, at)?;
    Ok(u32::from_le_bytes([low, mid, high, 0]) as usize)
}

fn read_maps(chunk: &[u8]) -> Result<[Map; MAPS]> {
    let start = chunk.len().checked_sub(MAPS_SIZE).ok_or(BAD)?;
    let mut maps = [Map::default(); MAPS];
    for (index, map) in maps.iter_mut().enumerate() {
        let bit = index * 10;
        let at = start + bit / 8;
        let low = *chunk.get(at).ok_or(BAD)?;
        let high = chunk.get(at + 1).copied().unwrap_or(0);
        let bits = u16::from_le_bytes([low, high]) >> (bit % 8);
        *map = Map {
            literals: bits as u8,
            distance_bytes: (bits >> 8 & 3) as u8,
        };
        if map.distance_bytes == 3 {
            return Err(BAD);
        }
    }
    Ok(maps)
}

fn unpack_chunk(chunk: &[u8], out: &mut [u8], start: usize) -> Result<()> {
    let maps = read_maps(chunk)?;
    let mut literals = Bytes::at(chunk, HEADER)?;
    let mut distances = Bytes::at(chunk, u24_at(chunk, 6)?)?;
    let mut extra_maps = Bytes::at(chunk, u24_at(chunk, 9)?)?;
    let mut numbers = Nibbles {
        bytes: Bytes::at(chunk, u24_at(chunk, 12)?)?,
        high: None,
        peeked: None,
    };
    let mut distance = 8;
    let mut at = start;
    while at < out.len() {
        let number = numbers.next()?;
        let count = if out.len() - at <= 8 {
            1
        } else {
            numbers.repeats()?
        };
        for _ in 0..count {
            let map = match number.checked_sub(FIRST_MAP) {
                Some(index) => *maps.get(usize::from(index)).ok_or(BAD)?,
                None => Map {
                    literals: extra_maps.next()?,
                    distance_bytes: number,
                },
            };
            distance = match map.distance_bytes {
                0 => distance,
                1 => usize::from(distances.next()?),
                _ => usize::from(u16::from_le_bytes([distances.next()?, distances.next()?])),
            };
            if distance == 0 {
                return Err(BAD);
            }
            for bit in 0..8 {
                if at == out.len() {
                    break;
                }
                let byte = if map.literals >> bit & 1 != 0 {
                    literals.next()?
                } else {
                    let from = at.checked_sub(distance).ok_or(BAD)?;
                    *out.get(from).ok_or(BAD)?
                };
                *out.get_mut(at).ok_or(BAD)? = byte;
                at += 1;
            }
        }
    }
    Ok(())
}

pub(crate) fn unpack_lzbitmap(packed: &[u8], out: &mut [u8]) -> Result<()> {
    let mut rest = packed.strip_prefix(&MAGIC).ok_or(BAD)?;
    let mut done = 0;
    loop {
        let len = u24_at(rest, 0)?;
        let plain_len = u24_at(rest, 3)?;
        if plain_len == 0 {
            return if done == out.len() { Ok(()) } else { Err(BAD) };
        }
        if plain_len > MAX_CHUNK {
            return Err(BAD);
        }
        let (chunk, tail) = rest.split_at_checked(len).ok_or(BAD)?;
        let end = done + plain_len;
        let known = out.get_mut(..end).ok_or(BAD)?;
        if len == plain_len + PLAIN_HEADER {
            let plain = chunk.get(PLAIN_HEADER..).ok_or(BAD)?;
            known.get_mut(done..).ok_or(BAD)?.copy_from_slice(plain);
        } else {
            unpack_chunk(chunk, known, done)?;
        }
        done = end;
        rest = tail;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::zeroed;
    use std::path::Path;

    extern crate std;

    #[test]
    #[ignore = "needs LZBITMAP, the test/files directory of libzbitmap"]
    fn matches_libzbitmap_samples() {
        let samples = std::env::var("LZBITMAP").unwrap();
        for number in 1..=19 {
            let read = |kind| {
                std::fs::read(Path::new(&samples).join(std::format!("{number:03}-{kind}"))).unwrap()
            };
            let (mut packed, plain) = (read("compressed"), read("original"));
            let mut out = zeroed(plain.len()).unwrap();
            assert_eq!(unpack_lzbitmap(&packed, &mut out), Ok(()), "{number}");
            assert!(out == plain, "{number}");
            if packed.len() > 100_000 {
                continue;
            }
            for bit in (0..packed.len() * 8).step_by(7) {
                packed[bit / 8] ^= 1 << (bit % 8);
                let _ = unpack_lzbitmap(&packed, &mut out);
                packed[bit / 8] ^= 1 << (bit % 8);
            }
        }
    }
}
