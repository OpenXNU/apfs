use alloc::vec::Vec;

use crate::block::{array_at, u32_at, u64_at, zeroed};
use crate::{Error, Result};

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const SYMBOLS: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS;
const L_STATES: u32 = 64;
const M_STATES: u32 = 64;
const D_STATES: u32 = 256;
const LITERAL_STATES: u32 = 1024;
const MAX_MATCHES: u32 = 10000;
const MAX_LITERALS: u32 = 4 * MAX_MATCHES;
const HEADER: usize = 32;

const L_EXTRA: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const M_EXTRA: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];

const CORRUPT: Error = Error::Corrupt("compressed data");

struct Output<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Output<'_> {
    fn literal(&mut self, data: &[u8]) -> Result<()> {
        let room = self.buf.get_mut(self.at..).unwrap_or_default();
        room.get_mut(..data.len())
            .ok_or(CORRUPT)?
            .copy_from_slice(data);
        self.at += data.len();
        Ok(())
    }

    fn repeat(&mut self, distance: usize, mut len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if distance == 0 || distance > self.at || len > self.buf.len() - self.at {
            return Err(CORRUPT);
        }
        while len > 0 {
            let from = self.at - distance;
            let step = len.min(distance);
            self.buf.copy_within(from..from + step, self.at);
            self.at += step;
            len -= step;
        }
        Ok(())
    }
}

fn split<'a>(src: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = src.split_at_checked(len).ok_or(CORRUPT)?;
    *src = tail;
    Ok(head)
}

fn byte(src: &mut &[u8]) -> Result<usize> {
    let (head, tail) = src.split_first().ok_or(CORRUPT)?;
    *src = tail;
    Ok(usize::from(*head))
}

fn lzvn(mut src: &[u8], out: &mut Output<'_>) -> Result<()> {
    let mut distance = 0;
    loop {
        let op = byte(&mut src)?;
        let (mut literal, mut length) = (op >> 6, ((op >> 3) & 7) + 3);
        match op {
            0x06 => return Ok(()),
            0x0e | 0x16 => continue,
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => return Err(CORRUPT),
            0xa0..=0xbf => {
                let low = byte(&mut src)?;
                let high = byte(&mut src)?;
                literal = (op >> 3) & 3;
                length = (((op & 7) << 2) | (low & 3)) + 3;
                distance = (high << 6) | (low >> 2);
            }
            0xe0 => (literal, length) = (byte(&mut src)? + 16, 0),
            0xe1..=0xef => (literal, length) = (op & 15, 0),
            0xf0 => (literal, length) = (0, byte(&mut src)? + 16),
            0xf1..=0xff => (literal, length) = (0, op & 15),
            _ if op & 7 == 6 => {}
            _ if op & 7 == 7 => distance = byte(&mut src)? | (byte(&mut src)? << 8),
            _ => distance = ((op & 7) << 8) | byte(&mut src)?,
        }
        out.literal(split(&mut src, literal)?)?;
        out.repeat(distance, length)?;
    }
}

struct Bits<'a> {
    data: &'a [u8],
    left: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], unused: u64) -> Result<Self> {
        let left = (data.len() * 8).checked_sub(7 - unused as usize);
        Ok(Self {
            data,
            left: left.ok_or(CORRUPT)?,
        })
    }

    fn pull(&mut self, count: u8) -> Result<u32> {
        self.left = self.left.checked_sub(usize::from(count)).ok_or(CORRUPT)?;
        let tail = self.data.get(self.left / 8..).unwrap_or_default();
        let word = match tail.first_chunk() {
            Some(word) => u64::from_le_bytes(*word),
            None => tail
                .iter()
                .rev()
                .fold(0, |word, byte| (word << 8) | u64::from(*byte)),
        };
        Ok((word >> (self.left % 8)) as u32 & ((1 << count) - 1))
    }
}

#[derive(Clone, Copy)]
struct Entry {
    bits: u8,
    extra: u8,
    delta: u16,
    base: u32,
}

struct Decoder {
    table: Vec<Entry>,
    states: u32,
}

impl Decoder {
    fn new(states: u32) -> Result<Self> {
        let mut table = Vec::new();
        table
            .try_reserve_exact(states as usize)
            .map_err(|_| Error::OutOfMemory)?;
        Ok(Self { table, states })
    }

    fn fill(&mut self, symbols: impl Iterator<Item = (u16, u8, u32)>) -> Result<()> {
        self.table.clear();
        for (count, extra, base) in symbols {
            let count = u32::from(count);
            if count == 0 {
                continue;
            }
            if self.table.len() as u32 + count > self.states {
                return Err(CORRUPT);
            }
            let shift = count.leading_zeros() - self.states.leading_zeros();
            let wide = ((2 * self.states) >> shift) - count;
            self.table.extend((0..count).map(|index| {
                let (bits, delta) = if index < wide {
                    (shift, ((count + index) << shift) - self.states)
                } else {
                    (shift - 1, (index - wide) << (shift - 1))
                };
                Entry {
                    bits: bits as u8 + extra,
                    extra,
                    delta: delta as u16,
                    base,
                }
            }));
        }
        Ok(())
    }

    fn next(&self, state: &mut u32, bits: &mut Bits<'_>) -> Result<u32> {
        let entry = self.table.get(*state as usize).ok_or(CORRUPT)?;
        let raw = bits.pull(entry.bits)?;
        *state = u32::from(entry.delta) + (raw >> entry.extra);
        Ok(entry.base + (raw & ((1 << entry.extra) - 1)))
    }
}

fn read_counts(mut src: &[u8], counts: &mut [u16; SYMBOLS]) -> Result<()> {
    const WIDTH: [u8; 16] = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14];
    let mut word = 0;
    let mut have = 0u32;
    for count in counts {
        while have + 8 <= 32 {
            let Some((head, tail)) = src.split_first() else {
                break;
            };
            word |= u32::from(*head) << have;
            have += 8;
            src = tail;
        }
        let width = u32::from(*WIDTH.get(word as usize & 15).ok_or(CORRUPT)?);
        *count = match (width, word & 7) {
            (8, _) => 8 + ((word >> 4) & 0xf),
            (14, _) => 24 + ((word >> 4) & 0x3ff),
            (5, _) => 4 + ((word >> 3) & 3),
            (3, 1) => 2,
            (3, _) => 3,
            (_, low) => (low & 3) >> 1,
        } as u16;
        have = have.checked_sub(width).ok_or(CORRUPT)?;
        word >>= width;
    }
    if have >= 8 || !src.is_empty() {
        return Err(CORRUPT);
    }
    Ok(())
}

fn with_base(extra: &[u8]) -> impl Iterator<Item = (u8, u32)> {
    extra.iter().scan(0, |next, extra| {
        let base = *next;
        *next += 1 << *extra;
        Some((*extra, base))
    })
}

struct Decoders {
    literal: Decoder,
    l: Decoder,
    m: Decoder,
    d: Decoder,
    literals: Vec<u8>,
}

fn field(word: u64, at: u32, width: u32) -> u32 {
    ((word >> at) & ((1 << width) - 1)) as u32
}

impl Decoders {
    fn new() -> Result<Self> {
        Ok(Self {
            literal: Decoder::new(LITERAL_STATES)?,
            l: Decoder::new(L_STATES)?,
            m: Decoder::new(M_STATES)?,
            d: Decoder::new(D_STATES)?,
            literals: zeroed(MAX_LITERALS as usize)?,
        })
    }

    fn fill(&mut self, counts: &[u16; SYMBOLS]) -> Result<()> {
        let mut counts = counts.iter().copied();
        let l = counts.by_ref().take(L_SYMBOLS).zip(with_base(&L_EXTRA));
        self.l
            .fill(l.map(|(count, (extra, base))| (count, extra, base)))?;
        let m = counts.by_ref().take(M_SYMBOLS).zip(with_base(&M_EXTRA));
        self.m
            .fill(m.map(|(count, (extra, base))| (count, extra, base)))?;
        let mut distances = [0; D_SYMBOLS];
        distances
            .iter_mut()
            .enumerate()
            .for_each(|(symbol, extra)| *extra = (symbol / 4) as u8);
        let d = counts.by_ref().take(D_SYMBOLS).zip(with_base(&distances));
        self.d
            .fill(d.map(|(count, (extra, base))| (count, extra, base)))?;
        self.literal
            .fill(counts.zip(0..).map(|(count, symbol)| (count, 0, symbol)))
    }

    fn block(&mut self, src: &mut &[u8], out: &mut Output<'_>) -> Result<()> {
        let head = *src;
        let [v0, v1, v2] = [u64_at(head, 8)?, u64_at(head, 16)?, u64_at(head, 24)?];
        let header = split(src, v2 as u32 as usize)?;
        let packed = header.get(HEADER..).ok_or(CORRUPT)?;
        let mut counts = [0; SYMBOLS];
        if !packed.is_empty() {
            read_counts(packed, &mut counts)?;
        }
        self.fill(&counts)?;

        let literal_count = field(v0, 0, 20);
        let matches = field(v0, 40, 20);
        if literal_count > MAX_LITERALS || !literal_count.is_multiple_of(4) || matches > MAX_MATCHES
        {
            return Err(CORRUPT);
        }
        let literal_data = split(src, field(v0, 20, 20) as usize)?;
        let match_data = split(src, field(v1, 40, 20) as usize)?;

        let literals = self.literals.get_mut(..literal_count as usize);
        let literals = literals.ok_or(CORRUPT)?;
        if literal_count > 0 {
            let mut bits = Bits::new(literal_data, v0 >> 60 & 7)?;
            let mut states = [0, 10, 20, 30].map(|at| field(v1, at, 10));
            for group in literals.chunks_mut(4) {
                for (literal, state) in group.iter_mut().zip(&mut states) {
                    *literal = self.literal.next(state, &mut bits)? as u8;
                }
            }
        }

        let mut literals = &*literals;
        let mut distance = 0;
        if matches > 0 {
            let mut bits = Bits::new(match_data, v1 >> 60 & 7)?;
            let [mut l, mut m, mut d] = [32, 42, 52].map(|at| field(v2, at, 10));
            for _ in 0..matches {
                let literal = self.l.next(&mut l, &mut bits)?;
                let length = self.m.next(&mut m, &mut bits)?;
                match self.d.next(&mut d, &mut bits)? {
                    0 => {}
                    next => distance = next,
                }
                out.literal(split(&mut literals, literal as usize)?)?;
                out.repeat(distance as usize, length as usize)?;
            }
        }
        Ok(())
    }
}

fn finish(out: &Output<'_>) -> Result<()> {
    if out.at == out.buf.len() {
        Ok(())
    } else {
        Err(CORRUPT)
    }
}

pub(crate) fn unpack_lzvn(src: &[u8], buf: &mut [u8]) -> Result<()> {
    let mut out = Output { buf, at: 0 };
    lzvn(src, &mut out)?;
    finish(&out)
}

pub(crate) fn unpack_lzfse(mut src: &[u8], buf: &mut [u8]) -> Result<()> {
    let mut out = Output { buf, at: 0 };
    let mut decoders = None;
    loop {
        let magic: [u8; 4] = array_at(src, 0)?;
        if magic == *b"bvx$" {
            return finish(&out);
        }
        let end = out.at + u32_at(src, 4)? as usize;
        match &magic {
            b"bvx-" => {
                split(&mut src, 8)?;
                out.literal(split(&mut src, end - out.at)?)?;
            }
            b"bvxn" => {
                let len = u32_at(src, 8)? as usize;
                split(&mut src, 12)?;
                lzvn(split(&mut src, len)?, &mut out)?;
            }
            b"bvx2" => {
                if decoders.is_none() {
                    decoders = Some(Decoders::new()?);
                }
                decoders
                    .as_mut()
                    .ok_or(CORRUPT)?
                    .block(&mut src, &mut out)?;
            }
            b"bvx1" => return Err(Error::Unsupported("compression block")),
            _ => return Err(CORRUPT),
        }
        if out.at != end {
            return Err(CORRUPT);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::vec::Vec;
    use std::{env, fs, vec};

    use super::*;

    fn pack(data: &[u8]) -> Vec<u8> {
        let mut child = Command::new(env::var("LZFSE").unwrap())
            .arg("-encode")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let data = data.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data).unwrap());
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap();
        output.stdout
    }

    #[test]
    fn unpacks_lzvn() {
        let packed = b"\xe3abc\xf6\x06\0\0\0\0\0\0\0";
        assert!(unpack_lzvn(packed, &mut [0; 9]).is_err());
        let packed = b"\xc8\x03abc\x06\0\0\0\0\0\0\0";
        let mut out = [0; 7];
        assert_eq!(unpack_lzvn(packed, &mut out), Ok(()));
        assert_eq!(&out, b"abcabca");
        assert!(unpack_lzvn(&packed[..4], &mut out).is_err());
        assert!(unpack_lzvn(packed, &mut [0; 6]).is_err());
    }

    #[test]
    #[ignore = "needs LZFSE"]
    fn matches_the_reference_encoder() {
        let source = fs::read(env::current_exe().unwrap()).unwrap();
        let text = include_bytes!("lzfse.rs");
        let mut seed = 1u32;
        let noise: Vec<u8> = (0..65536)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect();
        let mut kinds = [0; 3];
        let mut samples = vec![&b"a"[..], &[0; 65536], &noise, &source[..1 << 20]];
        samples.extend((1..40).map(|len| &text[..len * 97]));
        samples.extend(source.chunks(65536).take(200));
        for sample in samples {
            let mut packed = pack(sample);
            for (kind, magic) in kinds.iter_mut().zip([b"bvx2", b"bvxn", b"bvx-"]) {
                *kind += usize::from(packed.starts_with(magic));
            }
            let mut out = vec![0; sample.len()];
            assert_eq!(unpack_lzfse(&packed, &mut out), Ok(()));
            assert!(out == sample);
            for round in 0..20 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let at = (seed >> 8) as usize % packed.len();
                let old = packed[at];
                packed[at] ^= 1 << (round % 8);
                let _ = unpack_lzfse(&packed, &mut out);
                let _ = unpack_lzvn(packed.get(12..).unwrap_or_default(), &mut out);
                packed[at] = old;
            }
        }
        assert!(kinds.iter().all(|kind| *kind > 0), "{kinds:?}");
    }
}
