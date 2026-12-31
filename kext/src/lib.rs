#![no_std]
#![allow(clippy::too_many_arguments)]

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, c_int, c_void};
use core::{ptr, slice, str};

use apfs::{
    Device, DeviceMut, Error, Filesystem, Inode, NewFile, NewSecret, NewVolume, Overlay, ReadError,
    Volume, WriteError,
};

const EPERM: c_int = 1;
const ENOENT: c_int = 2;
const EIO: c_int = 5;
const ENOMEM: c_int = 12;
const EEXIST: c_int = 17;
const ENOTDIR: c_int = 20;
const EISDIR: c_int = 21;
const EINVAL: c_int = 22;
const EFBIG: c_int = 27;
const ENOSPC: c_int = 28;
const EROFS: c_int = 30;
const ENOTSUP: c_int = 45;
const ENOTEMPTY: c_int = 66;
const EAUTH: c_int = 80;
const ENEEDAUTH: c_int = 81;
const EILSEQ: c_int = 92;

const ALLOC_ALIGN: usize = 16;
const ROLE_SYSTEM: u16 = 1;

unsafe extern "C" {
    fn apfs_alloc(size: usize) -> *mut c_void;
    fn apfs_free(data: *mut c_void, size: usize);
    fn apfs_panic() -> !;
    fn apfs_log_error(text: *const u8, len: usize);
    fn read_random(data: *mut u8, len: u32);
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
pub struct RawWriteReq {
    offset: u64,
    buf: *const u8,
    len: usize,
}

#[repr(C)]
pub struct RawDevice {
    read: unsafe extern "C" fn(*mut RawDevice, offset: u64, buf: *mut u8, len: usize) -> c_int,
    write: unsafe extern "C" fn(*mut RawDevice, offset: u64, buf: *const u8, len: usize) -> c_int,
    flush: unsafe extern "C" fn(*mut RawDevice) -> c_int,
    write_many: Option<unsafe extern "C" fn(*mut RawDevice, reqs: *const RawWriteReq, count: usize) -> c_int>,
}

pub struct Disk(*mut RawDevice);

impl Device for Disk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        // SAFETY: the caller keeps the device alive, and buf is writable for its length.
        match unsafe { ((*self.0).read)(self.0, offset, buf.as_mut_ptr(), buf.len()) } {
            0 => Ok(()),
            _ => Err(ReadError),
        }
    }
}

impl DeviceMut for Disk {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        // SAFETY: the caller keeps the device alive, and data is readable for its length.
        match unsafe { ((*self.0).write)(self.0, offset, data.as_ptr(), data.len()) } {
            0 => Ok(()),
            _ => Err(WriteError),
        }
    }

    fn flush(&self) -> Result<(), WriteError> {
        // SAFETY: the caller keeps the device alive.
        match unsafe { ((*self.0).flush)(self.0) } {
            0 => Ok(()),
            _ => Err(WriteError),
        }
    }

    fn write_runs(&self, runs: &[(u64, &[u8])]) -> Result<(), WriteError> {
        if runs.len() <= 1 {
            for &(offset, data) in runs {
                self.write_at(offset, data)?;
            }
            return Ok(());
        }
        // SAFETY: the caller keeps the device alive.
        let Some(write_many) = (unsafe { (*self.0).write_many }) else {
            for &(offset, data) in runs {
                self.write_at(offset, data)?;
            }
            return Ok(());
        };
        let mut reqs = alloc::vec::Vec::with_capacity(runs.len());
        for &(offset, data) in runs {
            reqs.push(RawWriteReq {
                offset,
                buf: data.as_ptr(),
                len: data.len(),
            });
        }
        // SAFETY: reqs and all referenced slices stay alive for the duration of the call.
        match unsafe { write_many(self.0, reqs.as_ptr(), reqs.len()) } {
            0 => Ok(()),
            _ => Err(WriteError),
        }
    }
}

// SAFETY: the functions of the device may be called by several threads at once.
unsafe impl Sync for Disk {}

pub type Fs = Filesystem<Disk>;

const _: () = {
    const fn shared<T: Sync>() {}
    shared::<Fs>();
    shared::<Inode>();
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Target {
    snapshot: u64,
    index: u32,
}

impl Target {
    fn view<'a>(&self, fs: &'a Fs) -> Result<Volume<'a, Overlay<Disk>>, c_int> {
        let volume = fs.volume(self.index as usize).map_err(errno)?;
        match self.snapshot {
            0 => Ok(volume),
            snapshot => volume.open_snapshot_at(snapshot).map_err(errno),
        }
    }

    fn change(&self) -> Result<usize, c_int> {
        match self.snapshot {
            0 => Ok(self.index as usize),
            _ => Err(EROFS),
        }
    }
}

#[repr(C)]
pub struct Info {
    blocks: u64,
    free: u64,
    used: u64,
    files: u64,
    directories: u64,
    root_snapshot: u64,
    block_size: u32,
    index: u32,
    role: u16,
    case_insensitive: bool,
    sealed: bool,
    encrypted: bool,
    writable: bool,
    uuid: [u8; 16],
    group: [u8; 16],
    container: [u8; 16],
    name: [u8; 256],
}

impl Info {
    fn of_container(fs: &Fs) -> Self {
        let container = fs.container();
        Self {
            blocks: container.block_count(),
            free: fs.free_blocks(),
            used: 0,
            files: 0,
            directories: 0,
            root_snapshot: 0,
            block_size: container.block_size(),
            index: 0,
            role: 0,
            case_insensitive: false,
            sealed: false,
            encrypted: false,
            writable: fs.read_only().is_none(),
            uuid: [0; 16],
            group: [0; 16],
            container: *container.uuid(),
            name: [0; 256],
        }
    }

    fn of_volume(fs: &Fs, target: &Target) -> Result<Self, c_int> {
        let volume = target.view(fs)?;
        let writable = target.snapshot == 0 && fs.check_writable(target.index as usize).is_ok();
        let mut info = Self {
            used: volume.used_blocks(),
            files: volume.file_count(),
            directories: volume.directory_count(),
            root_snapshot: volume.root_snapshot(),
            index: target.index,
            role: volume.role(),
            case_insensitive: volume.is_case_insensitive(),
            sealed: volume.is_sealed(),
            encrypted: volume.is_encrypted(),
            writable,
            uuid: *volume.uuid(),
            group: *volume.group(),
            ..Self::of_container(fs)
        };
        info.name
            .iter_mut()
            .take(255)
            .zip(volume.name().bytes())
            .for_each(|(to, from)| *to = from);
        Ok(info)
    }
}

#[repr(C)]
pub struct Attributes {
    id: u64,
    parent: u64,
    size: u64,
    allocated: u64,
    created: u64,
    modified: u64,
    changed: u64,
    accessed: u64,
    links: u32,
    flags: u32,
    uid: u32,
    gid: u32,
    device: u32,
    protection: u32,
    mode: u16,
    compressed: bool,
}

type EntryCallback = unsafe extern "C" fn(
    context: *mut c_void,
    name: *const u8,
    len: usize,
    id: u64,
    kind: u8,
    next: u64,
) -> bool;
type NameCallback = unsafe extern "C" fn(context: *mut c_void, name: *const u8, len: usize) -> bool;

fn errno(error: Error) -> c_int {
    match error {
        Error::OutOfMemory => ENOMEM,
        Error::NotApfs => EINVAL,
        Error::Unsupported(_) => ENOTSUP,
        Error::NotFound => ENOENT,
        Error::Exists => EEXIST,
        Error::NotEmpty => ENOTEMPTY,
        Error::NotDirectory => ENOTDIR,
        Error::IsDirectory => EISDIR,
        Error::InvalidName => EINVAL,
        Error::NoSpace => ENOSPC,
        Error::TooLarge => EFBIG,
        Error::ReadOnly => EROFS,
        Error::Locked => ENEEDAUTH,
        Error::WrongSecret => EAUTH,
        Error::LastSecret => EPERM,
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

/// # Safety
/// `device` must stay valid until `apfs_close`; `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_open(
    device: *mut RawDevice,
    writable: bool,
    out: *mut *mut Fs,
) -> c_int {
    let result = Filesystem::open(Disk(device)).map_err(errno);
    status(result.map(|mut fs| {
        if !writable {
            fs.set_read_only();
        }
        unsafe { *out = Box::into_raw(Box::new(fs)) }
    }))
}

/// # Safety
/// `fs` must come from `apfs_open` and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_close(fs: *mut Fs) -> c_int {
    let mut fs = unsafe { Box::from_raw(fs) };
    status(fs.close().map_err(errno))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_commit(fs: &mut Fs, clean: bool) -> c_int {
    let result = if clean { fs.close() } else { fs.commit() };
    if let (Err(_), Some(cause)) = (&result, fs.failure()) {
        let text = alloc::format!("{cause}");
        // SAFETY: the text is only read during the call.
        unsafe { apfs_log_error(text.as_ptr(), text.len()) }
    }
    status(result.map_err(errno))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_has_changes(fs: &Fs) -> bool {
    fs.has_changes()
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_free_blocks(fs: &Fs) -> u64 {
    fs.free_blocks()
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_volume_count(fs: &Fs) -> u32 {
    fs.container().volume_count() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_default_volume(fs: &Fs) -> u32 {
    let is_system = |index: &usize| {
        let volume = fs.volume(*index);
        volume.is_ok_and(|volume| volume.role() == ROLE_SYSTEM)
    };
    let found = (0..fs.container().volume_count()).find(is_system);
    found.unwrap_or(0) as u32
}

/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_container_info(fs: &Fs, info: *mut Info) {
    unsafe { info.write(Info::of_container(fs)) };
}

/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_volume_info(fs: &Fs, target: &Target, info: *mut Info) -> c_int {
    let result = Info::of_volume(fs, target);
    status(result.map(|found| unsafe { info.write(found) }))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_volume_check(fs: &Fs, target: &Target) -> c_int {
    let check = |volume: Volume<'_, _>| volume.check_supported().map_err(errno);
    status(target.view(fs).and_then(check))
}

/// # Safety
/// `secret` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_unlock(
    fs: &mut Fs,
    index: u32,
    secret: *const u8,
    len: usize,
) -> c_int {
    let secret = unsafe { slice::from_raw_parts(secret, len) };
    status(fs.unlock(index as usize, None, secret).map_err(errno))
}

fn random(buf: &mut [u8]) {
    unsafe { read_random(buf.as_mut_ptr(), buf.len() as u32) };
}

/// # Safety
/// `user` must be null or readable for 16 bytes, `secret` readable for `len` bytes and `found` writable for 16.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_check_secret(
    fs: &Fs,
    index: u32,
    user: Option<&[u8; 16]>,
    secret: *const u8,
    len: usize,
    found: *mut [u8; 16],
) -> c_int {
    let secret = unsafe { slice::from_raw_parts(secret, len) };
    let user = fs.check_secret(index as usize, user, secret);
    status(user.map(|user| unsafe { *found = user }).map_err(errno))
}

/// # Safety
/// `known` must be readable for `known_len` bytes and `secret` for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_set_secret(
    fs: &mut Fs,
    index: u32,
    known: *const u8,
    known_len: usize,
    user: &[u8; 16],
    secret: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let known = unsafe { slice::from_raw_parts(known, known_len) };
    let new = NewSecret {
        secret: unsafe { slice::from_raw_parts(secret, len) },
        user: *user,
        random,
    };
    status(
        fs.set_secret(index as usize, known, &new, now)
            .map_err(errno),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_remove_secret(fs: &mut Fs, index: u32, user: &[u8; 16], now: u64) -> c_int {
    status(
        fs.remove_secret(index as usize, None, user, now)
            .map_err(errno),
    )
}

/// # Safety
/// `context` has to be what the callback expects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_secret_users(
    fs: &Fs,
    index: u32,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let users = fs.secret_users(index as usize).map_err(errno);
    status(users.map(|users| {
        for user in users {
            unsafe { callback(context, user.as_ptr(), user.len()) };
        }
    }))
}

/// # Safety
/// `context` has to be what the callback expects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_secret_hint(
    fs: &Fs,
    index: u32,
    user: &[u8; 16],
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let hint = fs.secret_hint(index as usize, user).map_err(errno);
    status(hint.and_then(|hint| {
        let hint = hint.ok_or(ENOENT)?;
        unsafe { callback(context, hint.as_ptr(), hint.len()) };
        Ok(())
    }))
}

/// # Safety
/// `context` has to be what the callback expects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_secret_record(
    fs: &Fs,
    index: u32,
    user: &[u8; 16],
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let record = fs.secret_record(index as usize, user).map_err(errno);
    status(record.map(|record| {
        unsafe { callback(context, record.as_ptr(), record.len()) };
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_lock(fs: &mut Fs, index: u32) -> c_int {
    status(fs.lock(index as usize).map_err(errno))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_delete_volume(fs: &mut Fs, index: u32, now: u64) -> c_int {
    status(fs.delete_volume(index as usize, now).map_err(errno))
}

/// # Safety
/// `hint` must be readable for `len` bytes. An empty hint removes the old one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_set_secret_hint(
    fs: &mut Fs,
    index: u32,
    user: &[u8; 16],
    hint: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let hint = if len == 0 {
        Ok("")
    } else {
        str::from_utf8(unsafe { slice::from_raw_parts(hint, len) })
    };
    status(hint.map_err(|_| EILSEQ).and_then(|hint| {
        let hint = (!hint.is_empty()).then_some(hint);
        fs.set_secret_hint(index as usize, user, hint, now)
            .map_err(errno)
    }))
}

/// # Safety
/// `secret` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_create_volume(
    fs: &mut Fs,
    info: &mut Info,
    secret: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let secret = (len != 0).then(|| NewSecret {
        secret: unsafe { slice::from_raw_parts(secret, len) },
        user: info.uuid,
        random,
    });
    let len = info.name.iter().position(|byte| *byte == 0).unwrap_or(0);
    let made = match str::from_utf8(info.name.get(..len).unwrap_or_default()) {
        Ok(name) => {
            let new = NewVolume {
                name,
                role: info.role,
                uuid: info.uuid,
                group: info.group,
                case_sensitive: !info.case_insensitive,
                secret,
            };
            fs.create_volume(&new, now).map_err(errno)
        }
        Err(_) => Err(EILSEQ),
    };
    status(made.map(|index| info.index = index as u32))
}

/// # Safety
/// `out` and `attributes` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_inode_open(
    fs: &Fs,
    target: &Target,
    id: u64,
    attributes: *mut Attributes,
    out: *mut *mut Inode,
) -> c_int {
    let inode = target
        .view(fs)
        .and_then(|volume| volume.inode(id).map_err(errno));
    status(inode.map(|inode| unsafe {
        *attributes = Attributes {
            id,
            parent: inode.parent,
            size: inode.size,
            allocated: inode.allocated,
            created: inode.created,
            modified: inode.modified,
            changed: inode.changed,
            accessed: inode.accessed,
            links: inode.links,
            flags: inode.flags,
            protection: inode.protection,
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
    fs: &Fs,
    target: &Target,
    directory: u64,
    name: *const c_char,
    len: usize,
    id: *mut u64,
) -> c_int {
    let find = |name| target.view(fs)?.lookup(directory, name).map_err(errno);
    let entry = unsafe { text(name, len) }.and_then(find);
    status(entry.map(|entry| unsafe { *id = entry.inode }))
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read_dir(
    fs: &Fs,
    target: &Target,
    directory: u64,
    position: u64,
    callback: EntryCallback,
    context: *mut c_void,
) -> c_int {
    let list = || -> Result<(), c_int> {
        let volume = target.view(fs)?;
        for entry in volume.read_dir_from(directory, position).map_err(errno)? {
            let entry = entry.map_err(errno)?;
            let kind = entry.kind as u8;
            let name = entry.name.as_bytes();
            let next = entry.position;
            if !unsafe { callback(context, name.as_ptr(), name.len(), entry.inode, kind, next) } {
                break;
            }
        }
        Ok(())
    };
    status(list())
}

/// # Safety
/// `buf` must be writable for `len` bytes and `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read(
    fs: &Fs,
    target: &Target,
    inode: &Inode,
    offset: u64,
    buf: *mut u8,
    len: usize,
    done: *mut usize,
) -> c_int {
    let buf = unsafe { slice::from_raw_parts_mut(buf, len) };
    let read = |volume: Volume<'_, _>| volume.read(inode, offset, buf).map_err(errno);
    status(
        target
            .view(fs)
            .and_then(read)
            .map(|len| unsafe { *done = len }),
    )
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_read_link(
    fs: &Fs,
    target: &Target,
    id: u64,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let read = |volume: Volume<'_, _>| volume.read_link(id).map_err(errno);
    status(target.view(fs).and_then(read).map(|link| {
        unsafe { callback(context, link.as_ptr(), link.len()) };
    }))
}

/// # Safety
/// `name` must be readable for `len` bytes; `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_xattr(
    fs: &Fs,
    target: &Target,
    id: u64,
    name: *const c_char,
    len: usize,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let read = |name| target.view(fs)?.xattr(id, name).map_err(errno);
    let data = unsafe { text(name, len) }.and_then(read);
    status(data.map(|data| {
        unsafe { callback(context, data.as_ptr(), data.len()) };
    }))
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_xattrs(
    fs: &Fs,
    target: &Target,
    id: u64,
    callback: NameCallback,
    context: *mut c_void,
) -> c_int {
    let list = || -> Result<(), c_int> {
        for name in target.view(fs)?.xattrs(id).map_err(errno)? {
            let name = name.map_err(errno)?;
            if !unsafe { callback(context, name.as_ptr(), name.len()) } {
                break;
            }
        }
        Ok(())
    };
    status(list())
}

#[repr(C)]
pub struct Changes {
    created: u64,
    modified: u64,
    accessed: u64,
    uid: u32,
    gid: u32,
    flags: u32,
    device: u32,
    protection: u32,
    mode: u16,
    set: u16,
}

const SET_CREATED: u16 = 0x01;
const SET_MODIFIED: u16 = 0x02;
const SET_ACCESSED: u16 = 0x04;
const SET_UID: u16 = 0x08;
const SET_GID: u16 = 0x10;
const SET_FLAGS: u16 = 0x20;
const SET_MODE: u16 = 0x40;
const SET_PROTECTION: u16 = 0x80;

#[repr(C)]
pub struct Place {
    directory: u64,
    name: *const c_char,
    len: usize,
}

impl Place {
    fn get(&self) -> Result<(u64, &str), c_int> {
        // SAFETY: the C side points `name` at `len` bytes for the length of the call.
        Ok((self.directory, unsafe { text(self.name, self.len) }?))
    }
}

/// # Safety
/// `link` must be null or readable for `link_len` bytes, and `id` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_create(
    fs: &mut Fs,
    target: &Target,
    place: &Place,
    new: &Changes,
    link: *const c_char,
    link_len: usize,
    now: u64,
    id: *mut u64,
) -> c_int {
    let mut make = || -> Result<u64, c_int> {
        let (directory, name) = place.get()?;
        let link = if link.is_null() {
            None
        } else {
            Some(unsafe { text(link, link_len) }?)
        };
        let file = NewFile {
            mode: new.mode,
            uid: new.uid,
            gid: new.gid,
            device: new.device,
            link,
        };
        let volume = target.change()?;
        fs.create(volume, directory, name, &file, now)
            .map_err(errno)
    };
    status(make().map(|made| unsafe { *id = made }))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_remove(
    fs: &mut Fs,
    target: &Target,
    place: &Place,
    keep: bool,
    now: u64,
) -> c_int {
    let mut remove = || {
        let (directory, name) = place.get()?;
        let volume = target.change()?;
        let removed = fs.remove(volume, directory, name, keep, now);
        removed.map(|_| ()).map_err(errno)
    };
    status(remove())
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_reclaim(fs: &mut Fs, target: &Target, id: u64, now: u64) -> c_int {
    let reclaim = |volume| fs.reclaim(volume, id, now).map_err(errno);
    status(target.change().and_then(reclaim))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_reclaim_all(fs: &mut Fs, target: &Target, now: u64) -> c_int {
    let reclaim = |volume| fs.reclaim_all(volume, now).map(|_| ()).map_err(errno);
    status(target.change().and_then(reclaim))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_rename(
    fs: &mut Fs,
    target: &Target,
    from: &Place,
    to: &Place,
    now: u64,
) -> c_int {
    let mut rename = || {
        let volume = target.change()?;
        let renamed = fs.rename(volume, from.get()?, to.get()?, true, now);
        renamed.map(|_| ()).map_err(errno)
    };
    status(rename())
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_exchange(
    fs: &mut Fs,
    target: &Target,
    from: &Place,
    to: &Place,
    now: u64,
) -> c_int {
    let mut exchange = || {
        let volume = target.change()?;
        fs.exchange(volume, from.get()?, to.get()?, now)
            .map_err(errno)
    };
    status(exchange())
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_link(fs: &mut Fs, target: &Target, id: u64, to: &Place, now: u64) -> c_int {
    let mut link = || {
        let (directory, name) = to.get()?;
        let volume = target.change()?;
        fs.link(volume, id, directory, name, now).map_err(errno)
    };
    status(link())
}

/// # Safety
/// `made` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_clone(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    to: &Place,
    now: u64,
    made: *mut u64,
) -> c_int {
    let mut clone = || {
        let volume = target.change()?;
        let (directory, name) = to.get()?;
        fs.clone_file(volume, id, directory, name, now)
            .map_err(errno)
    };
    status(clone().map(|id| unsafe { *made = id }))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_remove_tree(fs: &mut Fs, target: &Target, place: &Place, now: u64) -> c_int {
    let mut remove = || {
        let (directory, name) = place.get()?;
        let volume = target.change()?;
        fs.remove_tree(volume, directory, name, now).map_err(errno)
    };
    status(remove())
}

/// # Safety
/// `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_write_back(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    offset: u64,
    data: *const u8,
    len: usize,
    modified: u64,
    now: u64,
) -> c_int {
    let data = unsafe { slice::from_raw_parts(data, len) };
    let write = |volume| {
        fs.write_back(volume, id, offset, data, modified, now)
            .map_err(errno)
    };
    status(target.change().and_then(write))
}

/// # Safety
/// `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_write(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    offset: u64,
    data: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let data = unsafe { slice::from_raw_parts(data, len) };
    let write = |volume| fs.write(volume, id, offset, data, now).map_err(errno);
    status(target.change().and_then(write))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_resize(fs: &mut Fs, target: &Target, id: u64, size: u64, now: u64) -> c_int {
    let resize = |volume| fs.resize(volume, id, size, now).map_err(errno);
    status(target.change().and_then(resize))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_punch_hole(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    from: u64,
    to: u64,
    now: u64,
) -> c_int {
    let punch = |volume| fs.punch_hole(volume, id, from, to, now).map_err(errno);
    status(target.change().and_then(punch))
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_set_attributes(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    changes: &Changes,
    now: u64,
) -> c_int {
    let has = |bit: u16| changes.set & bit != 0;
    let new = apfs::Attributes {
        mode: has(SET_MODE).then_some(changes.mode),
        uid: has(SET_UID).then_some(changes.uid),
        gid: has(SET_GID).then_some(changes.gid),
        flags: has(SET_FLAGS).then_some(changes.flags),
        protection: has(SET_PROTECTION).then_some(changes.protection),
        created: has(SET_CREATED).then_some(changes.created),
        modified: has(SET_MODIFIED).then_some(changes.modified),
        accessed: has(SET_ACCESSED).then_some(changes.accessed),
    };
    let set = |volume| fs.set_attributes(volume, id, &new, now).map_err(errno);
    status(target.change().and_then(set))
}

/// # Safety
/// `name` and `data` must be readable for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_set_xattr(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    name: *const c_char,
    name_len: usize,
    data: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let mut set = || {
        let volume = target.change()?;
        let name = unsafe { text(name, name_len) }?;
        if data.is_null() {
            return fs.remove_xattr(volume, id, name, now).map_err(errno);
        }
        let data = unsafe { slice::from_raw_parts(data, len) };
        fs.set_xattr(volume, id, name, data, now).map_err(errno)
    };
    status(set())
}

/// # Safety
/// `name` and `data` must be readable for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_write_xattr(
    fs: &mut Fs,
    target: &Target,
    id: u64,
    name: *const c_char,
    name_len: usize,
    offset: u64,
    data: *const u8,
    len: usize,
    now: u64,
) -> c_int {
    let mut write = || {
        let volume = target.change()?;
        let name = unsafe { text(name, name_len) }?;
        let data = unsafe { slice::from_raw_parts(data, len) };
        fs.write_xattr(volume, id, name, offset, data, now)
            .map_err(errno)
    };
    status(write())
}

/// # Safety
/// `callback` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_snapshots(
    fs: &Fs,
    target: &Target,
    callback: EntryCallback,
    context: *mut c_void,
) -> c_int {
    let list = || -> Result<(), c_int> {
        let volume = fs.volume(target.index as usize).map_err(errno)?;
        for (index, snapshot) in volume.snapshots().map_err(errno)?.enumerate() {
            let snapshot = snapshot.map_err(errno)?;
            let (name, next) = (snapshot.name.as_bytes(), index as u64 + 1);
            let kind = apfs::FileKind::Regular as u8;
            let id = snapshot.transaction;
            if !unsafe { callback(context, name.as_ptr(), name.len(), id, kind, next) } {
                break;
            }
        }
        Ok(())
    };
    status(list())
}

/// # Safety
/// `name` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_create_snapshot(
    fs: &mut Fs,
    target: &Target,
    name: *const c_char,
    len: usize,
    now: u64,
) -> c_int {
    let mut create = || {
        let name = unsafe { text(name, len) }?;
        fs.create_snapshot(target.change()?, name, now)
            .map_err(errno)
    };
    status(create().map(|_| ()))
}

/// # Safety
/// `name` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_delete_snapshot(
    fs: &mut Fs,
    target: &Target,
    name: *const c_char,
    len: usize,
    now: u64,
) -> c_int {
    let mut delete = || {
        let name = unsafe { text(name, len) }?;
        fs.delete_snapshot(target.change()?, name, now)
            .map_err(errno)
    };
    status(delete())
}

/// # Safety
/// `name` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_request_revert(
    fs: &mut Fs,
    target: &Target,
    name: *const c_char,
    len: usize,
    now: u64,
) -> c_int {
    let mut request = || {
        let name = unsafe { text(name, len) }?;
        fs.request_revert(target.change()?, name, now)
            .map_err(errno)
    };
    status(request())
}

#[unsafe(no_mangle)]
pub extern "C" fn apfs_finish_revert(fs: &mut Fs, target: &Target, now: u64) -> c_int {
    let revert = |volume| fs.finish_revert(volume, now).map(|_| ()).map_err(errno);
    status(target.change().and_then(revert))
}

/// # Safety
/// `name` must be readable for `len` bytes. An empty name stands for the current state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_set_root_snapshot(
    fs: &mut Fs,
    target: &Target,
    name: *const c_char,
    len: usize,
    now: u64,
) -> c_int {
    let mut set = || {
        let name = Some(unsafe { text(name, len) }?).filter(|name| !name.is_empty());
        fs.set_root_snapshot(target.change()?, name, now)
            .map_err(errno)
    };
    status(set())
}
