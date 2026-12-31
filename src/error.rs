use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Read,
    OutOfMemory,
    NotApfs,
    Corrupt(&'static str),
    Unsupported(&'static str),
    NotFound,
    Write,
    Exists,
    NotEmpty,
    NotDirectory,
    IsDirectory,
    InvalidName,
    NoSpace,
    TooLarge,
    ReadOnly,
    Locked,
    WrongSecret,
    LastSecret,
    Failed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => f.write_str("device read failed"),
            Self::OutOfMemory => f.write_str("out of memory"),
            Self::NotApfs => f.write_str("not an APFS container"),
            Self::Corrupt(what) => write!(f, "corrupt file system: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::NotFound => f.write_str("not found"),
            Self::Write => f.write_str("device write failed"),
            Self::Exists => f.write_str("already exists"),
            Self::NotEmpty => f.write_str("directory is not empty"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::InvalidName => f.write_str("invalid name"),
            Self::NoSpace => f.write_str("no space left"),
            Self::TooLarge => f.write_str("file is too large"),
            Self::ReadOnly => f.write_str("read-only volume"),
            Self::Locked => f.write_str("encrypted volume, it needs a password"),
            Self::WrongSecret => f.write_str("wrong password"),
            Self::LastSecret => f.write_str("the last password of a volume has to stay"),
            Self::Failed => {
                f.write_str("an earlier change failed, the container has to be reopened")
            }
        }
    }
}

impl core::error::Error for Error {}
