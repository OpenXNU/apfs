use alloc::vec::Vec;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::{
    TINFL_FLAG_PARSE_ZLIB_HEADER, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
};
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};

use crate::block::{array_at, u32_at, u64_at, zeroed};
use crate::file::XattrData;
use crate::lzbitmap::unpack_lzbitmap;
use crate::lzfse::{unpack_lzfse, unpack_lzvn};
use crate::{Device, Error, Result, Volume};

pub(crate) const HEADER_XATTR: &str = "com.apple.decmpfs";
pub(crate) const FORK_XATTR: &str = "com.apple.ResourceFork";
const MAGIC: [u8; 4] = *b"fpmc";
const HEADER: usize = 16;
const CHUNK: usize = 65536;
const MAX_PACKED_CHUNK: usize = CHUNK + 4096;
const ZLIB_RAW_MARK: u8 = 0x0f;
const LZVN_RAW_MARK: u8 = 0x06;
const LZFSE_FIRST_BYTE: u8 = b'b';
const LZBITMAP_FIRST_BYTE: u8 = b'Z';

const INLINE_ZLIB: u32 = 3;
const FORK_ZLIB: u32 = 4;
const INLINE_LZVN: u32 = 7;
const FORK_LZVN: u32 = 8;
const INLINE_RAW: u32 = 9;
const INLINE_LZFSE: u32 = 11;
const FORK_LZFSE: u32 = 12;
const INLINE_LZBITMAP: u32 = 13;
const FORK_LZBITMAP: u32 = 14;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Codec {
    Zlib,
    Lzvn,
    Lzfse,
    Lzbitmap,
}

#[derive(Debug, Clone)]
pub(crate) struct Compressed {
    pub size: u64,
    kind: u32,
}

impl Compressed {
    pub fn parse(header: &[u8]) -> Result<Self> {
        if array_at(header, 0)? != MAGIC {
            return Err(Error::Corrupt("compression header"));
        }
        Ok(Self {
            kind: u32_at(header, 4)?,
            size: u64_at(header, 8)?,
        })
    }
}

fn inflate(packed: &[u8], out: &mut [u8]) -> Result<()> {
    let mut state = Vec::new();
    state.try_reserve_exact(1).map_err(|_| Error::OutOfMemory)?;
    state.push(DecompressorOxide::new());
    let state = state.first_mut().ok_or(Error::OutOfMemory)?;
    let flags = TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    match decompress(state, packed, out, 0, flags) {
        (TINFLStatus::Done, _, len) if len == out.len() => Ok(()),
        _ => Err(Error::Corrupt("compressed data")),
    }
}

impl Codec {
    fn unpack(self, packed: &[u8], out: &mut [u8]) -> Result<()> {
        let (mark, raw) = packed
            .split_first()
            .ok_or(Error::Corrupt("compressed data"))?;
        let is_raw = match self {
            Self::Zlib => mark & ZLIB_RAW_MARK == ZLIB_RAW_MARK,
            Self::Lzvn => *mark == LZVN_RAW_MARK,
            Self::Lzfse => *mark != LZFSE_FIRST_BYTE,
            Self::Lzbitmap => *mark != LZBITMAP_FIRST_BYTE,
        };
        if is_raw {
            let raw = raw
                .get(..out.len())
                .ok_or(Error::Corrupt("compressed data"))?;
            out.copy_from_slice(raw);
            return Ok(());
        }
        match self {
            Self::Zlib => inflate(packed, out),
            Self::Lzvn => unpack_lzvn(packed, out),
            Self::Lzfse => unpack_lzfse(packed, out),
            Self::Lzbitmap => unpack_lzbitmap(packed, out),
        }
    }
}

fn copy_from(data: &[u8], offset: usize, buf: &mut [u8]) -> usize {
    let data = data.get(offset..).unwrap_or_default();
    let len = data.len().min(buf.len());
    buf.iter_mut().zip(data).for_each(|(to, from)| *to = *from);
    len
}

impl<D: Device> Volume<'_, D> {
    pub(crate) fn read_compressed(
        &self,
        id: u64,
        file: &Compressed,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= file.size || buf.is_empty() {
            return Ok(0);
        }
        let codec = match file.kind {
            INLINE_ZLIB | FORK_ZLIB => Some(Codec::Zlib),
            INLINE_LZVN | FORK_LZVN => Some(Codec::Lzvn),
            INLINE_LZFSE | FORK_LZFSE => Some(Codec::Lzfse),
            INLINE_LZBITMAP | FORK_LZBITMAP => Some(Codec::Lzbitmap),
            INLINE_RAW => None,
            _ => return Err(Error::Unsupported("compression type")),
        };
        if let (Some(codec), FORK_ZLIB | FORK_LZVN | FORK_LZFSE | FORK_LZBITMAP) =
            (codec, file.kind)
        {
            let fork = self.xattr_source(id, FORK_XATTR)?;
            return self.read_fork(&fork, codec, file.size, offset, buf);
        }
        let xattr = self.xattr(id, HEADER_XATTR)?;
        let data = xattr.get(HEADER..).unwrap_or_default();
        let size = usize::try_from(file.size)
            .ok()
            .filter(|size| *size <= CHUNK)
            .ok_or(Error::Corrupt("inline file size"))?;
        if let Some(codec) = codec {
            let mut plain = zeroed(size)?;
            codec.unpack(data, &mut plain)?;
            return Ok(copy_from(&plain, offset as usize, buf));
        }
        let plain = data.get(1..).and_then(|data| data.get(..size));
        let plain = plain.ok_or(Error::Corrupt("inline file size"))?;
        Ok(copy_from(plain, offset as usize, buf))
    }

    fn read_fork(
        &self,
        fork: &XattrData,
        codec: Codec,
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let mut table = 0;
        if codec == Codec::Zlib {
            let mut head = [0; 4];
            self.read_exact(fork, 0, &mut head)?;
            table = u64::from(u32::from_be_bytes(head)) + 4;
            self.read_exact(fork, table, &mut head)?;
            if u64::from(u32::from_le_bytes(head)) != size.div_ceil(CHUNK as u64) {
                return Err(Error::Corrupt("compressed chunk count"));
            }
        }
        let mut packed = Vec::new();
        let mut plain = Vec::new();
        let mut done = 0;
        while let Some(rest) = buf.get_mut(done..).filter(|rest| !rest.is_empty()) {
            let at = offset + done as u64;
            if at >= size {
                break;
            }
            let index = at / CHUNK as u64;
            let start = index * CHUNK as u64;
            let len = (size - start).min(CHUNK as u64) as usize;
            let mut entry = [0; 8];
            let packed_len = if codec == Codec::Zlib {
                self.read_exact(fork, table + 4 + index * 8, &mut entry)?;
                u32_at(&entry, 4)?
            } else {
                self.read_exact(fork, index * 4, &mut entry)?;
                u32_at(&entry, 4)?
                    .checked_sub(u32_at(&entry, 0)?)
                    .ok_or(Error::Corrupt("compressed chunk size"))?
            } as usize;
            if packed_len > MAX_PACKED_CHUNK {
                return Err(Error::Corrupt("compressed chunk size"));
            }
            if packed.is_empty() {
                packed = zeroed(MAX_PACKED_CHUNK)?;
            }
            let input = packed.get_mut(..packed_len).unwrap_or_default();
            self.read_exact(fork, table + u64::from(u32_at(&entry, 0)?), input)?;
            match rest.get_mut(..len) {
                Some(out) if at == start => {
                    codec.unpack(input, out)?;
                    done += len;
                }
                _ => {
                    if plain.is_empty() {
                        plain = zeroed(CHUNK)?;
                    }
                    let out = plain.get_mut(..len).unwrap_or_default();
                    codec.unpack(input, out)?;
                    done += copy_from(out, (at - start) as usize, rest);
                }
            }
        }
        Ok(done)
    }

    fn read_exact(&self, source: &XattrData, offset: u64, buf: &mut [u8]) -> Result<()> {
        let len = match source {
            XattrData::Embedded(data) => {
                copy_from(data, usize::try_from(offset).unwrap_or(usize::MAX), buf)
            }
            XattrData::Stream { id, size } => self.read_stream(*id, *size, offset, buf)?,
        };
        if len == buf.len() {
            Ok(())
        } else {
            Err(Error::Corrupt("resource fork"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_deflated_and_raw_chunks() {
        let packed = [
            0x78, 0x9c, 0x4b, 0x4c, 0x4a, 0x06, 0x00, 0x02, 0x4d, 0x01, 0x27,
        ];
        let mut out = [0; 3];
        assert_eq!(Codec::Zlib.unpack(&packed, &mut out), Ok(()));
        assert_eq!(&out, b"abc");
        assert_eq!(Codec::Zlib.unpack(b"\xffxyz", &mut out), Ok(()));
        assert_eq!(&out, b"xyz");
        assert!(Codec::Zlib.unpack(&packed, &mut [0; 2]).is_err());
        assert!(Codec::Zlib.unpack(&packed, &mut [0; 4]).is_err());
        assert!(Codec::Zlib.unpack(&packed[..6], &mut out).is_err());
        assert!(Codec::Zlib.unpack(b"\xffx", &mut out).is_err());
        assert!(Codec::Zlib.unpack(&[], &mut out).is_err());
    }
}
