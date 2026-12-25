#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, c_int, c_void};
use core::mem::ManuallyDrop;
use core::{ptr, slice, str};

use apfs::{Container, Device, Error, Inode, ReadError, Volume};

const ENOENT: c_int = 2;
const EIO: c_int = 5;
const ENOMEM: c_int = 12;
const EINVAL: c_int = 22;
const ENOTSUP: c_int = 45;
const EILSEQ: c_int = 92;

const ALLOC_ALIGN: usize = 16;
const ROLE_SYSTEM: u16 = 1;

unsafe extern "C" {
    fn apfs_alloc(size: usize) -> *mut c_void;
    fn apfs_free(data: *mut c_void, size: usize);
    fn apfs_panic() -> !;
}

struct KernelAllocator;

// SAFETY: apfs_alloc returns 16-byte aligned blocks or null, and larger alignments are refused.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > ALLOC_ALIGN {
            return ptr::null_mut();
        }
        unsafe { apfs_alloc(layout.size()).cast() }
    }

    unsafe fn dealloc(&self, data: *mut u8, layout: Layout) {
        unsafe { apfs_free(data.cast(), layout.size()) }
    }
}

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { apfs_panic() }
}

#[repr(C)]
pub struct RawDevice {
    read: unsafe extern "C" fn(*mut RawDevice, offset: u64, buf: *mut u8, len: usize) -> c_int,
}

struct Disk(*mut RawDevice);

impl Device for Disk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        // SAFETY: the caller keeps the device alive, and buf is writable for its length.
        match unsafe { ((*self.0).read)(self.0, offset, buf.as_mut_ptr(), buf.len()) } {
            0 => Ok(()),
            _ => Err(ReadError),
        }
    }
}

pub struct Mount {
    volume: ManuallyDrop<Volume<'static, Disk>>,
    container: *mut Container<Disk>,
}

impl Drop for Mount {
    fn drop(&mut self) {
        // SAFETY: the volume borrows the container, so it goes first; both are dropped once.
        unsafe {
            ManuallyDrop::drop(&mut self.volume);
            drop(Box::from_raw(self.container));
        }
    }
}

#[repr(C)]
pub struct Info {
    blocks: u64,
    used: u64,
    files: u64,
    directories: u64,
    block_size: u32,
    index: u32,
    role: u16,
    case_insensitive: bool,
    sealed: bool,
    encrypted: bool,
    uuid: [u8; 16],
    group: [u8; 16],
    container: [u8; 16],
    name: [u8; 256],
}

impl Info {
    fn of_container(container: &Container<Disk>) -> Self {
        Self {
            blocks: container.block_count(),
            used: 0,
            files: 0,
            directories: 0,
            block_size: container.block_size(),
            index: 0,
            role: 0,
            case_insensitive: false,
            sealed: false,
            encrypted: false,
            uuid: [0; 16],
            group: [0; 16],
            container: *container.uuid(),
            name: [0; 256],
        }
    }

    fn of_volume(container: &Container<Disk>, index: usize, volume: &Volume<'_, Disk>) -> Self {
        let mut info = Self {
            used: volume.used_blocks(),
            files: volume.file_count(),
            directories: volume.directory_count(),
            index: index as u32,
            role: volume.role(),
            case_insensitive: volume.is_case_insensitive(),
            sealed: volume.is_sealed(),
            encrypted: volume.is_encrypted(),
            uuid: *volume.uuid(),
            group: *volume.group(),
            ..Self::of_container(container)
        };
        info.name
            .iter_mut()
            .take(255)
            .zip(volume.name().bytes())
            .for_each(|(to, from)| *to = from);
        info
    }
}

#[repr(C)]
pub struct Attributes {
    id: u64,
    parent: u64,
    size: u64,
    created: u64,
    modified: u64,
    changed: u64,
    accessed: u64,
    links: u32,
    flags: u32,
    uid: u32,
    gid: u32,
    device: u32,
    mode: u16,
    compressed: bool,
}

type EntryCallback = unsafe extern "C" fn(
    context: *mut c_void,
    name: *const u8,
    len: usize,
    id: u64,
    kind: u8,
) -> bool;
type NameCallback = unsafe extern "C" fn(context: *mut c_void, name: *const u8, len: usize) -> bool;

fn errno(error: Error) -> c_int {
    match error {
        Error::OutOfMemory => ENOMEM,
        Error::NotApfs => EINVAL,
        Error::Unsupported(_) => ENOTSUP,
        Error::NotFound => ENOENT,
        _ => EIO,
    }
}

fn status(result: Result<(), c_int>) -> c_int {
    result.err().unwrap_or(0)
}

/// # Safety
/// `name` must be readable for `len` bytes.
unsafe fn text<'a>(name: *const c_char, len: usize) -> Result<&'a str, c_int> {
    str::from_utf8(unsafe { slice::from_raw_parts(name.cast(), len) }).map_err(|_| EILSEQ)
}

fn open(device: *mut RawDevice, wanted: Option<usize>, info: &mut Info) -> Result<Box<Mount>, c_int> {
    let container = Box::into_raw(Box::new(Container::open(Disk(device)).map_err(errno)?));
    // SAFETY: the container stays allocated until Mount is dropped or the error path below runs.
    let shared: &'static Container<Disk> = unsafe { &*container };
    let found = match wanted {
        Some(index) => shared.volume(index).map(|volume| (index, volume)),
        None => pick(shared),
    };
    let (index, volume) = match found.and_then(|found| found.1.check_supported().map(|()| found)) {
        Ok(found) => found,
        Err(error) => {
            // SAFETY: every volume borrowing the container is gone.
            drop(unsafe { Box::from_raw(container) });
            return Err(errno(error));
        }
    };
    *info = Info::of_volume(shared, index, &volume);
    Ok(Box::new(Mount {
        volume: ManuallyDrop::new(volume),
        container,
    }))
}

fn pick(container: &'static Container<Disk>) -> apfs::Result<(usize, Volume<'static, Disk>)> {
    let mut first = Err(Error::NotFound);
    for index in 0..container.volume_count() {
        let volume = match container.volume(index) {
            Ok(volume) => volume,
            Err(Error::NotFound) => continue,
            Err(error) => return Err(error),
        };
        if volume.role() == ROLE_SYSTEM {
            return Ok((index, volume));
        }
        if first.is_err() {
            first = Ok((index, volume));
        }
    }
    first
}

/// # Safety
/// `device` must be valid, `info` writable, and `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_scan(
    device: *mut RawDevice,
    info: *mut Info,
    callback: unsafe extern "C" fn(context: *mut c_void, info: *const Info),
    context: *mut c_void,
) -> c_int {
    let container = match Container::open(Disk(device)) {
        Ok(container) => container,
        Err(error) => return errno(error),
    };
    unsafe { info.write(Info::of_container(&container)) };
    for index in 0..container.volume_count() {
        if let Ok(volume) = container.volume(index) {
            unsafe { callback(context, &Info::of_volume(&container, index, &volume)) };
        }
    }
    0
}

/// # Safety
/// `device` must stay valid until `apfs_close`; `info` and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_open(
    device: *mut RawDevice,
    index: c_int,
    info: *mut Info,
    out: *mut *mut Mount,
) -> c_int {
    let result = open(device, usize::try_from(index).ok(), unsafe { &mut *info });
    status(result.map(|mount| unsafe { *out = Box::into_raw(mount) }))
}

/// # Safety
/// `mount` must come from `apfs_open` and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_close(mount: *mut Mount) {
    drop(unsafe { Box::from_raw(mount) });
}

/// # Safety
/// `mount` must be open; `out` and `attributes` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_inode_open(
    mount: &Mount,
    id: u64,
    attributes: *mut Attributes,
    out: *mut *mut Inode,
) -> c_int {
    status(mount.volume.inode(id).map_err(errno).map(|inode| unsafe {
        *attributes = Attributes {
            id,
            parent: inode.parent,
            size: inode.size,
            created: inode.created,
            modified: inode.modified,
            changed: inode.changed,
            accessed: inode.accessed,
            links: inode.links,
            flags: inode.flags,
            uid: inode.uid,
            gid: inode.gid,
            device: inode.device,
            mode: inode.mode,
            compressed: inode.is_compressed(),
        };
        *out = Box::into_raw(Box::new(inode));
    }))
}

/// # Safety
/// `inode` must come from `apfs_inode_open` and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_inode_close(inode: *mut Inode) {
    drop(unsafe { Box::from_raw(inode) });
}

/// # Safety
/// `name` must be readable for `len` bytes and `id` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_lookup(
    mount: &Mount,
    directory: u64,
    name: *const c_char,
    len: usize,
    id: *mut u64,
) -> c_int {
    let entry = unsafe { text(name, len) }
        .and_then(|name| mount.volume.lookup(directory, name).map_err(errno));
    status(entry.map(|entry| unsafe { *id = entry.inode }))
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read_dir(
    mount: &Mount,
    directory: u64,
    skip: u64,
    callback: EntryCallback,
    context: *mut c_void,
) -> c_int {
    let list = || -> Result<(), Error> {
        for entry in mount.volume.read_dir(directory)?.skip(skip as usize) {
            let entry = entry?;
            let kind = entry.kind as u8;
            let name = entry.name.as_bytes();
            if !unsafe { callback(context, name.as_ptr(), name.len(), entry.inode, kind) } {
                break;
            }
        }
        Ok(())
    };
    status(list().map_err(errno))
}

/// # Safety
/// `buf` must be writable for `len` bytes and `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read(
    mount: &Mount,
    inode: &Inode,
    offset: u64,
    buf: *mut u8,
    len: usize,
    done: *mut usize,
) -> c_int {
    let buf = unsafe { slice::from_raw_parts_mut(buf, len) };
    let read = mount.volume.read(inode, offset, buf).map_err(errno);
    status(read.map(|len| unsafe { *done = len }))
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read_link(
    mount: &Mount,
    id: u64,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    status(mount.volume.read_link(id).map_err(errno).map(|target| {
        unsafe { callback(context, target.as_ptr(), target.len()) };
    }))
}

/// # Safety
/// `name` must be readable for `len` bytes; `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_xattr(
    mount: &Mount,
    id: u64,
    name: *const c_char,
    len: usize,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let data =
        unsafe { text(name, len) }.and_then(|name| mount.volume.xattr(id, name).map_err(errno));
    status(data.map(|data| {
        unsafe { callback(context, data.as_ptr(), data.len()) };
    }))
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_xattrs(
    mount: &Mount,
    id: u64,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let list = || -> Result<(), Error> {
        for name in mount.volume.xattrs(id)? {
            let name = name?;
            if !unsafe { callback(context, name.as_ptr(), name.len()) } {
                break;
            }
        }
        Ok(())
    };
    status(list().map_err(errno))
}
