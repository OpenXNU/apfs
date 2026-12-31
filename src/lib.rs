#![no_std]
#![cfg_attr(
    not(test),
    warn(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]

extern crate alloc;

mod block;
mod compression;
mod container;
mod crypto;
mod error;
mod file;
mod keybag;
mod lzbitmap;
mod lzfse;
mod nodes;
mod omap;
mod seal;
mod tree;
mod volume;
mod write;

pub use block::{Device, DeviceMut, ReadError, WriteError};
pub use container::Container;
pub use error::{Error, Result};
pub use file::{DirEntry, FileKind, Inode, ReadDir, Xattrs};
pub use keybag::{RECOVERY_USER, Random};
pub use seal::SealReport;
pub use volume::{Snapshot, Snapshots, Volume};
pub use write::{Attributes, Filesystem, NewFile, NewSecret, NewVolume, Overlay};

pub const ROOT_INODE: u64 = 2;
