#include <kern/debug.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/buf.h>
#include <sys/dirent.h>
#include <sys/disk.h>
#include <sys/errno.h>
#include <sys/mount.h>
#include <sys/fcntl.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/ubc.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <sys/xattr.h>
#include <IOKit/IOLib.h>

#include "apfs.h"

void memset_pattern16(void *data, const void *pattern, size_t len);

#define ROOT_ID 2
#define PARENT_OF_ROOT 1
#define META_SIZE 4096
#define CHUNK_SIZE (64 * 1024)
#define HASH_SIZE 1024
#define DOT_ENTRIES 2

struct volume {
	struct apfs_device disk;
	struct apfs_mount *fs;
	struct apfs_info info;
	vnode_t device;
	uint32_t device_block;
	uint32_t fsid;
	dev_t dev;
};

struct node {
	struct node *next;
	struct volume *volume;
	vnode_t vp;
	uint32_t vid;
	bool busy;
	bool wanted;
	struct apfs_inode *inode;
	struct apfs_attributes attributes;
};

static struct node *nodes[HASH_SIZE];
static lck_grp_t *lock_group;
static lck_mtx_t *nodes_lock;
static vfstable_t registration;
static int (**vnode_ops)(void *);

void *
apfs_alloc(size_t size)
{
	return IOMalloc(size);
}

void
apfs_free(void *data, size_t size)
{
	IOFree(data, size);
}

void
apfs_panic(void)
{
	panic("apfs: internal error");
}

void
memset_pattern16(void *data, const void *pattern, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		((volatile char *)data)[i] = ((const char *)pattern)[i % 16];
	}
}

static int
read_large(struct volume *volume, uint64_t offset, void *data, uint32_t len)
{
	buf_t bp = buf_alloc(volume->device);
	if (bp == NULL) {
		return ENOMEM;
	}
	buf_setflags(bp, B_READ);
	buf_setcount(bp, len);
	buf_setsize(bp, len);
	buf_setblkno(bp, (daddr64_t)(offset / volume->device_block));
	buf_setlblkno(bp, (daddr64_t)(offset / volume->device_block));
	buf_setdataptr(bp, (uintptr_t)data);
	int error = VNOP_STRATEGY(bp);
	if (error == 0) {
		error = buf_biowait(bp);
	}
	if (error == 0 && buf_resid(bp) != 0) {
		error = EIO;
	}
	buf_free(bp);
	return error;
}

static int
read_device(struct apfs_device *device, uint64_t offset, void *data, size_t len)
{
	struct volume *volume = (struct volume *)device;
	while (len > 0) {
		size_t skip = offset % META_SIZE;
		size_t step;
		if (skip == 0 && len > META_SIZE) {
			step = MIN(len - len % META_SIZE, CHUNK_SIZE);
			int error = read_large(volume, offset, data, (uint32_t)step);
			if (error) {
				return error;
			}
		} else {
			buf_t bp = NULL;
			step = MIN(META_SIZE - skip, len);
			int error = buf_meta_bread(volume->device, (daddr64_t)((offset - skip) / volume->device_block),
			    META_SIZE, NOCRED, &bp);
			if (error == 0 && buf_resid(bp) != 0) {
				error = EIO;
			}
			if (error == 0) {
				memcpy(data, (const char *)buf_dataptr(bp) + skip, step);
			}
			if (bp != NULL) {
				buf_brelse(bp);
			}
			if (error) {
				return error;
			}
		}
		offset += step;
		data = (char *)data + step;
		len -= step;
	}
	return 0;
}

static struct node **
bucket(struct volume *volume, uint64_t id)
{
	return &nodes[(id ^ ((uintptr_t)volume >> 8)) % HASH_SIZE];
}

static void
unlink_node(struct node *node)
{
	struct node **link = bucket(node->volume, node->attributes.id);
	while (*link != node) {
		link = &(*link)->next;
	}
	*link = node->next;
}

static void
free_node(struct node *node)
{
	if (node->inode != NULL) {
		apfs_inode_close(node->inode);
	}
	IOFree(node, sizeof(*node));
}

static enum vtype
node_type(const struct node *node)
{
	switch (node->attributes.mode & S_IFMT) {
	case S_IFREG:
		return VREG;
	case S_IFDIR:
		return VDIR;
	case S_IFLNK:
		return VLNK;
	case S_IFIFO:
		return VFIFO;
	case S_IFSOCK:
		return VSOCK;
	default:
		return VNON;
	}
}

static int
make_vnode(struct node *node, mount_t mp, vnode_t parent, struct componentname *name)
{
	int error = apfs_inode_open(node->volume->fs, node->attributes.id, &node->attributes, &node->inode);
	if (error) {
		return error;
	}
	enum vtype type = node_type(node);
	if (type == VNON) {
		return ENOTSUP;
	}
	struct vnode_fsparam param = {
		.vnfs_mp = mp,
		.vnfs_vtype = type,
		.vnfs_str = "apfs",
		.vnfs_dvp = parent,
		.vnfs_fsnode = node,
		.vnfs_vops = vnode_ops,
		.vnfs_markroot = node->attributes.id == ROOT_ID,
		.vnfs_filesize = type == VREG ? (off_t)node->attributes.size : 0,
		.vnfs_cnp = name,
		.vnfs_flags = VNFS_ADDFSREF,
	};
	if (name == NULL || !(name->cn_flags & MAKEENTRY)) {
		param.vnfs_flags |= VNFS_NOCACHE;
	}
	return vnode_create(VNCREATE_FLAVOR, VCREATESIZE, &param, &node->vp);
}

static int
get_vnode(struct volume *volume, mount_t mp, uint64_t id, vnode_t parent, struct componentname *name, vnode_t *out)
{
	struct node *fresh = NULL;
	struct node *node;

	lck_mtx_lock(nodes_lock);
again:
	for (node = *bucket(volume, id); node != NULL; node = node->next) {
		if (node->volume == volume && node->attributes.id == id) {
			break;
		}
	}
	if (node != NULL && node->busy) {
		node->wanted = true;
		msleep(node, nodes_lock, PINOD, "apfs_node", NULL);
		goto again;
	}
	if (node != NULL) {
		vnode_t vp = node->vp;
		uint32_t vid = node->vid;
		lck_mtx_unlock(nodes_lock);
		if (vnode_getwithvid(vp, vid) != 0) {
			lck_mtx_lock(nodes_lock);
			goto again;
		}
		if (fresh != NULL) {
			free_node(fresh);
		}
		if (name != NULL && (name->cn_flags & MAKEENTRY)) {
			cache_enter(parent, vp, name);
		}
		*out = vp;
		return 0;
	}
	if (fresh == NULL) {
		lck_mtx_unlock(nodes_lock);
		fresh = IOMalloc(sizeof(*fresh));
		if (fresh == NULL) {
			return ENOMEM;
		}
		bzero(fresh, sizeof(*fresh));
		fresh->volume = volume;
		fresh->attributes.id = id;
		fresh->busy = true;
		lck_mtx_lock(nodes_lock);
		goto again;
	}
	fresh->next = *bucket(volume, id);
	*bucket(volume, id) = fresh;
	lck_mtx_unlock(nodes_lock);

	int error = make_vnode(fresh, mp, parent, name);

	lck_mtx_lock(nodes_lock);
	fresh->busy = false;
	if (fresh->wanted) {
		wakeup(fresh);
	}
	if (error) {
		fresh->attributes.id = id;
		unlink_node(fresh);
		lck_mtx_unlock(nodes_lock);
		free_node(fresh);
		return error;
	}
	fresh->vid = vnode_vid(fresh->vp);
	*out = fresh->vp;
	lck_mtx_unlock(nodes_lock);
	return 0;
}

static int
op_lookup(struct vnop_lookup_args *ap)
{
	struct node *dir = vnode_fsnode(ap->a_dvp);
	struct componentname *name = ap->a_cnp;
	bool changes = (name->cn_flags & ISLASTCN) && name->cn_nameiop != LOOKUP;

	*ap->a_vpp = NULLVP;
	if (name->cn_namelen == 1 && name->cn_nameptr[0] == '.') {
		int error = vnode_get(ap->a_dvp);
		if (error == 0) {
			*ap->a_vpp = ap->a_dvp;
		}
		return error;
	}
	if (name->cn_flags & ISDOTDOT) {
		uint64_t parent = dir->attributes.parent;
		return get_vnode(dir->volume, vnode_mount(ap->a_dvp), parent == PARENT_OF_ROOT ? ROOT_ID : parent,
		    NULLVP, NULL, ap->a_vpp);
	}
	int cached = cache_lookup(ap->a_dvp, ap->a_vpp, name);
	if (cached == -1) {
		return 0;
	}
	if (cached != 0) {
		return changes ? EROFS : cached;
	}
	uint64_t id;
	int error = apfs_lookup(dir->volume->fs, dir->attributes.id, name->cn_nameptr, (size_t)name->cn_namelen, &id);
	if (error == ENOENT) {
		if (changes) {
			return EROFS;
		}
		if (name->cn_flags & MAKEENTRY) {
			cache_enter(ap->a_dvp, NULLVP, name);
		}
		return ENOENT;
	}
	if (error) {
		return error;
	}
	return get_vnode(dir->volume, vnode_mount(ap->a_dvp), id, ap->a_dvp, name, ap->a_vpp);
}

static int
op_success(__unused void *ap)
{
	return 0;
}

static int
op_read_only(__unused void *ap)
{
	return EROFS;
}

static int
op_open(struct vnop_open_args *ap)
{
	return (ap->a_mode & FWRITE) ? EROFS : 0;
}

static struct timespec
to_time(uint64_t nanoseconds)
{
	return (struct timespec){
		.tv_sec = (time_t)(nanoseconds / NSEC_PER_SEC),
		.tv_nsec = (long)(nanoseconds % NSEC_PER_SEC),
	};
}

static int
op_getattr(struct vnop_getattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct apfs_attributes *from = &node->attributes;
	struct vnode_attr *va = ap->a_vap;
	uint32_t block = node->volume->info.block_size;
	bool directory = vnode_isdir(ap->a_vp);

	VATTR_RETURN(va, va_mode, from->mode);
	VATTR_RETURN(va, va_uid, from->uid);
	VATTR_RETURN(va, va_gid, from->gid);
	VATTR_RETURN(va, va_flags, from->flags);
	VATTR_RETURN(va, va_rdev, (dev_t)from->device);
	VATTR_RETURN(va, va_nlink, directory ? from->links + 2 : from->links);
	VATTR_RETURN(va, va_data_size, from->size);
	VATTR_RETURN(va, va_data_alloc, roundup(from->size, block));
	VATTR_RETURN(va, va_total_size, from->size);
	VATTR_RETURN(va, va_total_alloc, roundup(from->size, block));
	VATTR_RETURN(va, va_iosize, CHUNK_SIZE);
	VATTR_RETURN(va, va_create_time, to_time(from->created));
	VATTR_RETURN(va, va_modify_time, to_time(from->modified));
	VATTR_RETURN(va, va_change_time, to_time(from->changed));
	VATTR_RETURN(va, va_access_time, to_time(from->accessed));
	VATTR_RETURN(va, va_fileid, from->id);
	VATTR_RETURN(va, va_linkid, from->id);
	VATTR_RETURN(va, va_parentid, from->parent);
	VATTR_RETURN(va, va_fsid, node->volume->fsid);
	VATTR_RETURN(va, va_gen, 0);
	VATTR_RETURN(va, va_filerev, 0);
	VATTR_RETURN(va, va_encoding, 0);
	if (directory) {
		VATTR_RETURN(va, va_nchildren, from->links);
		VATTR_RETURN(va, va_dirlinkcount, 1);
	}
	return 0;
}

static int
read_pages(struct node *node, uint64_t offset, char *pages, size_t len)
{
	size_t size = MIN(len, CHUNK_SIZE);
	void *bounce = IOMalloc(size);
	int error = bounce == NULL ? ENOMEM : 0;
	while (error == 0 && len > 0) {
		size_t step = MIN(len, size);
		size_t done = 0;
		error = apfs_read(node->volume->fs, node->inode, offset, bounce, step, &done);
		if (error == 0) {
			memcpy(pages, bounce, done);
			bzero(pages + done, step - done);
			offset += step;
			pages += step;
			len -= step;
		}
	}
	if (bounce != NULL) {
		IOFree(bounce, size);
	}
	return error;
}

static int
fill_cache(vnode_t vp, uint64_t offset, uint32_t len)
{
	upl_t upl;
	upl_page_info_t *info;
	vm_offset_t pages = 0;

	if (ubc_create_upl(vp, (off_t)offset, (int)len, &upl, &info, UPL_SET_LITE) != KERN_SUCCESS) {
		return EIO;
	}
	int error = ubc_upl_map(upl, &pages) == KERN_SUCCESS ? 0 : EIO;
	if (error == 0) {
		error = read_pages(vnode_fsnode(vp), offset, (char *)pages, len);
		ubc_upl_unmap(upl);
	}
	if (error) {
		ubc_upl_abort_range(upl, 0, len, UPL_ABORT_FREE_ON_EMPTY);
	} else {
		ubc_upl_commit_range(upl, 0, len, UPL_COMMIT_FREE_ON_EMPTY | UPL_COMMIT_CLEAR_DIRTY |
		    UPL_COMMIT_INACTIVATE | UPL_COMMIT_WRITTEN_BY_KERNEL);
	}
	return error;
}

static int
op_read(struct vnop_read_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	uint64_t size = node->attributes.size;
	uio_t uio = ap->a_uio;

	if (vnode_isdir(ap->a_vp)) {
		return EISDIR;
	}
	if (!vnode_isreg(ap->a_vp)) {
		return EPERM;
	}
	if (uio_offset(uio) < 0) {
		return EINVAL;
	}
	bool filled = false;
	while (uio_resid(uio) > 0 && (uint64_t)uio_offset(uio) < size) {
		uint64_t offset = (uint64_t)uio_offset(uio);
		uint64_t start = offset - offset % CHUNK_SIZE;
		uint64_t end = MIN(start + CHUNK_SIZE, size);
		int want = (int)MIN((uint64_t)uio_resid(uio), end - offset);
		int left = want;
		int error = cluster_copy_ubc_data(ap->a_vp, uio, &left, 0);
		if (error) {
			return error;
		}
		if (left != want) {
			filled = false;
			continue;
		}
		if (!filled) {
			error = fill_cache(ap->a_vp, start, (uint32_t)round_page_64(end - start));
			if (error) {
				return error;
			}
			filled = true;
			continue;
		}
		void *bounce = IOMalloc((size_t)want);
		if (bounce == NULL) {
			return ENOMEM;
		}
		size_t done = 0;
		error = apfs_read(node->volume->fs, node->inode, offset, bounce, (size_t)want, &done);
		if (error == 0) {
			error = done == 0 ? EIO : uiomove(bounce, (int)done, uio);
		}
		IOFree(bounce, (size_t)want);
		if (error) {
			return error;
		}
		filled = false;
	}
	return 0;
}

static int
op_pagein(struct vnop_pagein_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	upl_size_t size = (upl_size_t)ap->a_size;
	upl_size_t valid = 0;
	vm_offset_t pages = 0;
	int error = EINVAL;

	if (ap->a_pl == NULL) {
		return EINVAL;
	}
	if (ap->a_f_offset >= 0 && (uint64_t)ap->a_f_offset < node->attributes.size) {
		valid = (upl_size_t)MIN((uint64_t)size, round_page_64(node->attributes.size - (uint64_t)ap->a_f_offset));
		error = ubc_upl_map(ap->a_pl, &pages) == KERN_SUCCESS ? 0 : EIO;
	}
	if (error == 0) {
		error = read_pages(node, (uint64_t)ap->a_f_offset, (char *)pages + ap->a_pl_offset, valid);
		ubc_upl_unmap(ap->a_pl);
	}
	if (ap->a_flags & UPL_NOCOMMIT) {
		return error;
	}
	if (error) {
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset, size, UPL_ABORT_FREE_ON_EMPTY | UPL_ABORT_ERROR);
		return error;
	}
	ubc_upl_commit_range(ap->a_pl, ap->a_pl_offset, valid,
	    UPL_COMMIT_FREE_ON_EMPTY | UPL_COMMIT_CLEAR_DIRTY | UPL_COMMIT_WRITTEN_BY_KERNEL);
	if (valid < size) {
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset + valid, size - valid,
		    UPL_ABORT_FREE_ON_EMPTY | UPL_ABORT_ERROR);
	}
	return 0;
}

static int
op_pageout(struct vnop_pageout_args *ap)
{
	if (ap->a_pl != NULL && !(ap->a_flags & UPL_NOCOMMIT)) {
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset, (upl_size_t)ap->a_size, UPL_ABORT_FREE_ON_EMPTY);
	}
	return EROFS;
}

struct listing {
	uio_t uio;
	uint64_t index;
	int count;
	int error;
	bool extended;
	bool full;
	union {
		struct dirent small;
		struct direntry large;
	} entry;
};

static bool
emit_entry(void *context, const char *name, size_t len, uint64_t id, uint8_t kind)
{
	struct listing *listing = context;
	size_t size;

	if (listing->extended) {
		struct direntry *entry = &listing->entry.large;
		len = MIN(len, sizeof(entry->d_name) - 1);
		size = roundup(offsetof(struct direntry, d_name) + len + 1, 8);
		bzero(entry, size);
		entry->d_ino = id;
		entry->d_seekoff = listing->index + 1;
		entry->d_reclen = (uint16_t)size;
		entry->d_namlen = (uint16_t)len;
		entry->d_type = kind;
		memcpy(entry->d_name, name, len);
	} else {
		struct dirent *entry = &listing->entry.small;
		len = MIN(len, sizeof(entry->d_name) - 1);
		size = roundup(offsetof(struct dirent, d_name) + len + 1, 4);
		bzero(entry, size);
		entry->d_ino = (ino_t)id;
		entry->d_reclen = (uint16_t)size;
		entry->d_namlen = (uint8_t)len;
		entry->d_type = kind;
		memcpy(entry->d_name, name, len);
	}
	if ((user_ssize_t)size > uio_resid(listing->uio)) {
		listing->full = true;
		return false;
	}
	listing->error = uiomove((const char *)&listing->entry, (int)size, listing->uio);
	if (listing->error) {
		return false;
	}
	listing->index++;
	listing->count++;
	return true;
}

static int
op_readdir(struct vnop_readdir_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct apfs_attributes *dir = &node->attributes;

	if (!vnode_isdir(ap->a_vp)) {
		return ENOTDIR;
	}
	if (uio_offset(ap->a_uio) < 0) {
		return EINVAL;
	}
	struct listing *listing = IOMalloc(sizeof(*listing));
	if (listing == NULL) {
		return ENOMEM;
	}
	bzero(listing, sizeof(*listing));
	listing->uio = ap->a_uio;
	listing->index = (uint64_t)uio_offset(ap->a_uio);
	listing->extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0;

	uint64_t parent = dir->parent == PARENT_OF_ROOT ? ROOT_ID : dir->parent;
	bool more = true;
	if (listing->index == 0) {
		more = emit_entry(listing, ".", 1, dir->id, DT_DIR);
	}
	if (more && listing->index == 1) {
		more = emit_entry(listing, "..", 2, parent, DT_DIR);
	}
	int error = 0;
	if (more) {
		error = apfs_read_dir(node->volume->fs, dir->id, listing->index - DOT_ENTRIES, emit_entry, listing);
	}
	if (error == 0) {
		error = listing->error;
	}
	if (error == 0 && listing->full && listing->count == 0) {
		error = EINVAL;
	}
	uio_setoffset(ap->a_uio, (off_t)listing->index);
	if (ap->a_eofflag != NULL) {
		*ap->a_eofflag = error == 0 && !listing->full;
	}
	if (ap->a_numdirent != NULL) {
		*ap->a_numdirent = listing->count;
	}
	IOFree(listing, sizeof(*listing));
	return error;
}

struct transfer {
	uio_t uio;
	size_t size;
	int error;
	bool compressed;
	bool show;
};

static bool
hidden(const struct transfer *transfer, const char *name, size_t len)
{
	static const char *const names[] = { "com.apple.fs.symlink", "com.apple.decmpfs", "com.apple.ResourceFork" };
	size_t count = transfer->compressed && !transfer->show ? 3 : 1;
	for (size_t i = 0; i < count; i++) {
		if (strlen(names[i]) == len && memcmp(names[i], name, len) == 0) {
			return true;
		}
	}
	return false;
}

static bool
emit_link(void *context, const char *data, size_t len)
{
	struct transfer *transfer = context;
	transfer->error = uiomove(data, (int)MIN((user_ssize_t)len, uio_resid(transfer->uio)), transfer->uio);
	return true;
}

static bool
emit_xattr(void *context, const char *data, size_t len)
{
	struct transfer *transfer = context;
	transfer->size = len;
	if (transfer->uio == NULL) {
		return true;
	}
	size_t offset = (size_t)uio_offset(transfer->uio);
	if (offset >= len) {
		return true;
	}
	size_t left = len - offset;
	if (offset == 0 && (user_ssize_t)left > uio_resid(transfer->uio)) {
		transfer->error = ERANGE;
		return true;
	}
	transfer->error = uiomove(data + offset, (int)MIN((user_ssize_t)left, uio_resid(transfer->uio)), transfer->uio);
	return true;
}

static bool
emit_xattr_name(void *context, const char *name, size_t len)
{
	static const char end = 0;
	struct transfer *transfer = context;
	if (hidden(transfer, name, len)) {
		return true;
	}
	transfer->size += len + 1;
	if (transfer->uio == NULL) {
		return true;
	}
	if ((user_ssize_t)len + 1 > uio_resid(transfer->uio)) {
		transfer->error = ERANGE;
		return false;
	}
	transfer->error = uiomove(name, (int)len, transfer->uio);
	if (transfer->error == 0) {
		transfer->error = uiomove(&end, 1, transfer->uio);
	}
	return transfer->error == 0;
}

static int
op_readlink(struct vnop_readlink_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = { .uio = ap->a_uio };

	if (!vnode_islnk(ap->a_vp)) {
		return EINVAL;
	}
	int error = apfs_read_link(node->volume->fs, node->attributes.id, emit_link, &transfer);
	return error ? error : transfer.error;
}

static int
op_getxattr(struct vnop_getxattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = {
		.uio = ap->a_uio,
		.compressed = node->attributes.compressed,
		.show = (ap->a_options & XATTR_SHOWCOMPRESSION) != 0,
	};
	size_t len = strlen(ap->a_name);

	if (hidden(&transfer, ap->a_name, len)) {
		return ENOATTR;
	}
	int error = apfs_xattr(node->volume->fs, node->attributes.id, ap->a_name, len, emit_xattr, &transfer);
	if (error) {
		return error == ENOENT ? ENOATTR : error;
	}
	if (ap->a_size != NULL) {
		*ap->a_size = transfer.size;
	}
	return transfer.error;
}

static int
op_listxattr(struct vnop_listxattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = {
		.uio = ap->a_uio,
		.compressed = node->attributes.compressed,
		.show = (ap->a_options & XATTR_SHOWCOMPRESSION) != 0,
	};

	int error = apfs_xattrs(node->volume->fs, node->attributes.id, emit_xattr_name, &transfer);
	if (ap->a_size != NULL) {
		*ap->a_size = transfer.size;
	}
	return error ? error : transfer.error;
}

static int
op_pathconf(struct vnop_pathconf_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	switch (ap->a_name) {
	case _PC_LINK_MAX:
		*ap->a_retval = INT_MAX;
		return 0;
	case _PC_NAME_MAX:
		*ap->a_retval = NAME_MAX;
		return 0;
	case _PC_PATH_MAX:
		*ap->a_retval = PATH_MAX;
		return 0;
	case _PC_PIPE_BUF:
		*ap->a_retval = PIPE_BUF;
		return 0;
	case _PC_CHOWN_RESTRICTED:
	case _PC_NO_TRUNC:
		*ap->a_retval = 200112;
		return 0;
	case _PC_CASE_SENSITIVE:
		*ap->a_retval = !node->volume->info.case_insensitive;
		return 0;
	case _PC_CASE_PRESERVING:
		*ap->a_retval = 1;
		return 0;
	case _PC_FILESIZEBITS:
		*ap->a_retval = 64;
		return 0;
	case _PC_XATTR_SIZE_BITS:
		*ap->a_retval = 31;
		return 0;
	default:
		return EINVAL;
	}
}

static int
op_ioctl(__unused struct vnop_ioctl_args *ap)
{
	return ENOTTY;
}

static int
op_reclaim(struct vnop_reclaim_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);

	lck_mtx_lock(nodes_lock);
	unlink_node(node);
	lck_mtx_unlock(nodes_lock);
	vnode_removefsref(ap->a_vp);
	vnode_clearfsnode(ap->a_vp);
	free_node(node);
	return 0;
}

#define OP(name, function) { &name, (int (*)(void *))function }

static const struct vnodeopv_entry_desc vnode_entries[] = {
	{ &vnop_default_desc, (int (*)(void *))(void (*)(void))vn_default_error },
	OP(vnop_lookup_desc, op_lookup),
	OP(vnop_open_desc, op_open),
	OP(vnop_close_desc, op_success),
	OP(vnop_getattr_desc, op_getattr),
	OP(vnop_setattr_desc, op_read_only),
	OP(vnop_read_desc, op_read),
	OP(vnop_write_desc, op_read_only),
	OP(vnop_ioctl_desc, op_ioctl),
	OP(vnop_mmap_desc, op_success),
	OP(vnop_mnomap_desc, op_success),
	OP(vnop_fsync_desc, op_success),
	OP(vnop_readdir_desc, op_readdir),
	OP(vnop_readlink_desc, op_readlink),
	OP(vnop_inactive_desc, op_success),
	OP(vnop_reclaim_desc, op_reclaim),
	OP(vnop_pathconf_desc, op_pathconf),
	OP(vnop_pagein_desc, op_pagein),
	OP(vnop_pageout_desc, op_pageout),
	OP(vnop_getxattr_desc, op_getxattr),
	OP(vnop_listxattr_desc, op_listxattr),
	{ NULL, NULL },
};

static const struct vnodeopv_desc vnode_table = { &vnode_ops, vnode_entries };

static int
fs_mount(mount_t mp, vnode_t device, __unused user_addr_t data, vfs_context_t context)
{
	if (vfs_isupdate(mp)) {
		return vfs_iswriteupgrade(mp) ? EROFS : 0;
	}
	if (device == NULLVP) {
		return EINVAL;
	}
	struct volume *volume = IOMalloc(sizeof(*volume));
	if (volume == NULL) {
		return ENOMEM;
	}
	bzero(volume, sizeof(*volume));
	volume->disk.read = read_device;
	volume->device = device;
	volume->dev = vnode_specrdev(device);
	int error = VNOP_IOCTL(device, DKIOCGETBLOCKSIZE, (caddr_t)&volume->device_block, 0, context);
	if (error == 0 && (volume->device_block == 0 || META_SIZE % volume->device_block != 0)) {
		error = EINVAL;
	}
	if (error == 0) {
		int index = apfs_media_index((uint32_t)volume->dev);
		if (index < 0) {
			PE_parse_boot_argn("apfs-volume", &index, sizeof(index));
		}
		error = apfs_open(&volume->disk, index, &volume->info, &volume->fs);
	}
	if (error) {
		IOFree(volume, sizeof(*volume));
		return error;
	}

	struct vfsstatfs *stat = vfs_statfs(mp);
	stat->f_fsid.val[0] = (int32_t)volume->dev;
	stat->f_fsid.val[1] = vfs_typenum(mp);
	stat->f_bsize = volume->info.block_size;
	stat->f_iosize = CHUNK_SIZE;
	stat->f_blocks = volume->info.blocks;
	stat->f_files = volume->info.files + volume->info.directories;
	volume->fsid = (uint32_t)stat->f_fsid.val[0];
	vfs_setfsprivate(mp, volume);
	vfs_setflags(mp, MNT_RDONLY | MNT_LOCAL | MNT_JOURNALED);
	printf("apfs: mounted volume %u \"%s\" read-only\n", volume->info.index, volume->info.name);
	return 0;
}

static int
fs_start(__unused mount_t mp, __unused int flags, __unused vfs_context_t context)
{
	return 0;
}

static int
fs_unmount(mount_t mp, int flags, __unused vfs_context_t context)
{
	struct volume *volume = vfs_fsprivate(mp);
	int error = vflush(mp, NULLVP, (flags & MNT_FORCE) ? FORCECLOSE : 0);
	if (error) {
		return error;
	}
	vfs_setfsprivate(mp, NULL);
	apfs_close(volume->fs);
	IOFree(volume, sizeof(*volume));
	return 0;
}

static int
fs_vget(mount_t mp, ino64_t id, vnode_t *out, __unused vfs_context_t context)
{
	return get_vnode(vfs_fsprivate(mp), mp, id, NULLVP, NULL, out);
}

static int
fs_root(mount_t mp, vnode_t *out, vfs_context_t context)
{
	return fs_vget(mp, ROOT_ID, out, context);
}

static int
fs_getattr(mount_t mp, struct vfs_attr *fa, __unused vfs_context_t context)
{
	struct volume *volume = vfs_fsprivate(mp);
	struct apfs_info *info = &volume->info;

	VFSATTR_RETURN(fa, f_objcount, info->files + info->directories);
	VFSATTR_RETURN(fa, f_filecount, info->files);
	VFSATTR_RETURN(fa, f_dircount, info->directories);
	VFSATTR_RETURN(fa, f_maxobjcount, UINT64_MAX);
	VFSATTR_RETURN(fa, f_bsize, info->block_size);
	VFSATTR_RETURN(fa, f_iosize, CHUNK_SIZE);
	VFSATTR_RETURN(fa, f_blocks, info->blocks);
	VFSATTR_RETURN(fa, f_bfree, 0);
	VFSATTR_RETURN(fa, f_bavail, 0);
	VFSATTR_RETURN(fa, f_bused, info->blocks);
	VFSATTR_RETURN(fa, f_files, info->files + info->directories);
	VFSATTR_RETURN(fa, f_ffree, 0);
	VFSATTR_RETURN(fa, f_fssubtype, info->case_insensitive ? 0 : 1);
	if (VFSATTR_IS_ACTIVE(fa, f_capabilities)) {
		uint32_t format = VOL_CAP_FMT_PERSISTENTOBJECTIDS | VOL_CAP_FMT_SYMBOLICLINKS | VOL_CAP_FMT_HARDLINKS |
		    VOL_CAP_FMT_SPARSE_FILES | VOL_CAP_FMT_CASE_PRESERVING | VOL_CAP_FMT_FAST_STATFS |
		    VOL_CAP_FMT_2TB_FILESIZE | VOL_CAP_FMT_HIDDEN_FILES | VOL_CAP_FMT_DECMPFS_COMPRESSION |
		    VOL_CAP_FMT_64BIT_OBJECT_IDS;
		if (!info->case_insensitive) {
			format |= VOL_CAP_FMT_CASE_SENSITIVE;
		}
		bzero(&fa->f_capabilities, sizeof(fa->f_capabilities));
		fa->f_capabilities.capabilities[VOL_CAPABILITIES_FORMAT] = format;
		fa->f_capabilities.valid[VOL_CAPABILITIES_FORMAT] = format | VOL_CAP_FMT_CASE_SENSITIVE;
		fa->f_capabilities.capabilities[VOL_CAPABILITIES_INTERFACES] = VOL_CAP_INT_EXTENDED_ATTR;
		fa->f_capabilities.valid[VOL_CAPABILITIES_INTERFACES] = VOL_CAP_INT_EXTENDED_ATTR;
		VFSATTR_SET_SUPPORTED(fa, f_capabilities);
	}
	if (VFSATTR_IS_ACTIVE(fa, f_vol_name)) {
		strlcpy(fa->f_vol_name, info->name, MAXPATHLEN);
		VFSATTR_SET_SUPPORTED(fa, f_vol_name);
	}
	if (VFSATTR_IS_ACTIVE(fa, f_uuid)) {
		memcpy(fa->f_uuid, info->uuid, sizeof(fa->f_uuid));
		VFSATTR_SET_SUPPORTED(fa, f_uuid);
	}
	return 0;
}

static int
fs_sync(__unused mount_t mp, __unused int wait, __unused vfs_context_t context)
{
	return 0;
}

static int
fs_init(__unused struct vfsconf *config)
{
	return 0;
}

static struct vfsops fs_ops = {
	.vfs_mount = fs_mount,
	.vfs_start = fs_start,
	.vfs_unmount = fs_unmount,
	.vfs_root = fs_root,
	.vfs_getattr = fs_getattr,
	.vfs_sync = fs_sync,
	.vfs_vget = fs_vget,
	.vfs_init = fs_init,
};

int
apfs_register(void)
{
	const struct vnodeopv_desc *tables[] = { &vnode_table };
	struct vfs_fsentry entry = {
		.vfe_vfsops = &fs_ops,
		.vfe_vopcnt = 1,
		.vfe_opvdescs = (struct vnodeopv_desc **)tables,
		.vfe_fsname = "apfs",
		.vfe_flags = VFS_TBLTHREADSAFE | VFS_TBLFSNODELOCK | VFS_TBLNOTYPENUM | VFS_TBLLOCALVOL |
		    VFS_TBL64BITREADY | VFS_TBLNATIVEXATTR | VFS_TBLREADDIR_EXTENDED | VFS_TBLCANMOUNTROOT,
	};
	return registration != NULL ? 0 : vfs_fsadd(&entry, &registration);
}

static kern_return_t
apfs_start(__unused kmod_info_t *info, __unused void *data)
{
	lock_group = lck_grp_alloc_init("apfs", LCK_GRP_ATTR_NULL);
	nodes_lock = lck_mtx_alloc_init(lock_group, LCK_ATTR_NULL);
	return KERN_SUCCESS;
}

static kern_return_t
apfs_stop(__unused kmod_info_t *info, __unused void *data)
{
	if (registration != NULL && vfs_fsremove(registration) != 0) {
		return KERN_FAILURE;
	}
	lck_mtx_free(nodes_lock, lock_group);
	lck_grp_free(lock_group);
	return KERN_SUCCESS;
}

__attribute__((visibility("default"))) KMOD_EXPLICIT_DECL(org.openxnu.filesystems.apfs, "0.1.0", apfs_start, apfs_stop)
