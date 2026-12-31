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
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/fcntl.h>
#include <sys/fsctl.h>
#include <sys/kauth.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/ubc.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <sys/xattr.h>
#include <miscfs/fifofs/fifo.h>
#include <miscfs/specfs/specdev.h>
#include <IOKit/IOLib.h>
#include <libkern/OSAtomic.h>

#include "apfs.h"

void memset_pattern16(void *data, const void *pattern, size_t len);
errno_t VNOP_OPEN(vnode_t vp, int flags, vfs_context_t context);
errno_t VNOP_CLOSE(vnode_t vp, int flags, vfs_context_t context);

#define ROOT_ID 2
#define PARENT_OF_ROOT 1
#define SNAPSHOTS_ID 6
#define SNAPSHOT_ID (1ull << 63)
#define ROLE_DATA 0x40
#define FIRMLINK_FLAG 0x00800000
#define META_SIZE 4096
#define CHUNK_SIZE (64 * 1024)
#define READ_AHEAD (512 * 1024)
#define MAX_AHEAD (1024 * 1024)
#define HASH_SIZE 1024
#define DOT_ENTRIES 2
#define WRITE_SIZE (256 * 1024)

#define MAX_XATTR (64 * 1024 * 1024)
#define MAX_SECRET 512
#define LIST_SIZE (32 * 1024)

#define IOC_SET_VERY_LOW _IOW('h', 20, uint32_t)
#define IOC_SET_LOW _IOW('h', 21, uint32_t)
#define IOC_SET_DESIRED _IOW('h', 22, uint32_t)
#define IOC_GET_VERY_LOW _IOR('h', 27, uint32_t)
#define IOC_GET_LOW _IOR('h', 28, uint32_t)
#define IOC_GET_DESIRED _IOR('h', 29, uint32_t)
#define IOC_SET_NEAR_LOW _IOW('J', 17, uint32_t)
#define IOC_GET_NEAR_LOW _IOR('J', 18, uint32_t)

struct role_request {
	uint16_t options;
	uint16_t role;
	char device[256];
};

#define IOC_GET_DEV_BY_ROLE _IOWR('J', 80, struct role_request)

enum limit { VERY_LOW, LOW, NEAR_LOW, DESIRED, LIMITS };

struct volume {
	struct volume *next;
	mount_t mount;
	struct apfs_device disk;
	struct apfs_container own;
	struct apfs_container *container;
	struct apfs_target target;
	struct apfs_info info;
	vnode_t device;
	uint32_t device_block;
	uint32_t fsid;
	bool writable;
	uint32_t limits[LIMITS];
	volatile uint32_t conditions;
	_Atomic(int64_t) pending_blocks;
};

struct node {
	struct node *next;
	struct volume *volume;
	struct volume *linked;
	vnode_t vp;
	uint32_t vid;
	bool busy;
	bool wanted;
	bool orphan;
	bool gone;
	bool compress_later;
	lck_rw_t *lock;
	uint64_t next_read;
	bool mapped;
	bool mapped_writes;
	lck_mtx_t *sizes_lock;
	uint64_t pending_size;
	uint64_t written;
	struct apfs_inode *inode;
	struct apfs_attributes attributes;
};

static struct node *nodes[HASH_SIZE];
static struct volume *volumes;
static lck_grp_t *lock_group;
static lck_mtx_t *nodes_lock;
static vfstable_t registration;
static int (**vnode_ops)(void *);
static int (**snapshot_ops)(void *);
static int (**fifo_ops)(void *);
static int (**device_ops)(void *);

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
apfs_log_error(const char *text, size_t len)
{
	printf("apfs: %.*s\n", (int)len, text);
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

uint64_t
apfs_now(void)
{
	struct timespec now;
	nanotime(&now);
	return (uint64_t)now.tv_sec * NSEC_PER_SEC + (uint64_t)now.tv_nsec;
}

static struct apfs_fs *
enter(struct volume *volume)
{
	lck_rw_lock_exclusive(volume->container->lock);
	return volume->container->fs;
}

static int
leave(struct volume *volume, int error)
{
	lck_rw_unlock_exclusive(volume->container->lock);
	return error;
}

static const struct apfs_fs *
enter_shared(struct volume *volume)
{
	lck_rw_lock_shared(volume->container->lock);
	return volume->container->fs;
}

static int
leave_shared(struct volume *volume, int error)
{
	lck_rw_unlock_shared(volume->container->lock);
	return error;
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
	struct volume *volume = (struct volume *)((char *)device - offsetof(struct volume, disk));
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

static int
write_nothing(__unused struct apfs_device *device, __unused uint64_t offset, __unused const void *data,
    __unused size_t len)
{
	return EROFS;
}

static int
flush_nothing(__unused struct apfs_device *device)
{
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
	lck_rw_free(node->lock, lock_group);
	lck_mtx_free(node->sizes_lock, lock_group);
	IOFree(node, sizeof(*node));
}

/* Reads the attributes again after a change, but keeps what buffered writes did since. The container is locked. */
static int
refresh(struct node *node)
{
	struct apfs_attributes attributes;
	struct apfs_inode *inode;
	struct volume *volume = node->volume;
	int error = apfs_inode_open(volume->container->fs, &volume->target, node->attributes.id, &attributes, &inode);
	if (error) {
		return error;
	}
	lck_mtx_lock(node->sizes_lock);
	if (attributes.compressed || node->pending_size <= attributes.size) {
		node->pending_size = 0;
	} else {
		attributes.size = node->pending_size;
	}
	if (node->written != 0) {
		attributes.modified = node->written;
		attributes.changed = MAX(attributes.changed, node->written);
	}
	node->attributes = attributes;
	lck_mtx_unlock(node->sizes_lock);
	if (node->inode != NULL) {
		apfs_inode_close(node->inode);
	}
	node->inode = inode;
	return 0;
}

/* The disk has a newer size or time than the buffered writes. The container is locked. */
static void
forget_buffered(struct node *node, bool size, bool time)
{
	lck_mtx_lock(node->sizes_lock);
	if (size) {
		node->pending_size = 0;
	}
	if (time) {
		node->written = 0;
	}
	lck_mtx_unlock(node->sizes_lock);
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
	case S_IFBLK:
		return VBLK;
	case S_IFCHR:
		return VCHR;
	default:
		return VNON;
	}
}

static int
make_vnode(struct node *node, mount_t mp, vnode_t parent, struct componentname *name)
{
	uint64_t id = node->attributes.id;
	bool special = id == SNAPSHOTS_ID || (id & SNAPSHOT_ID);
	if (special) {
		node->attributes.mode = id == SNAPSHOTS_ID ? S_IFDIR | 0555 : S_IFREG;
		node->attributes.parent = id == SNAPSHOTS_ID ? ROOT_ID : SNAPSHOTS_ID;
		node->attributes.links = 1;
	} else {
		enter_shared(node->volume);
		int error = leave_shared(node->volume, refresh(node));
		if (error) {
			return error;
		}
	}
	enum vtype type = node_type(node);
	if (type == VNON) {
		return ENOTSUP;
	}
	bool device = type == VBLK || type == VCHR;
	struct vnode_fsparam param = {
		.vnfs_mp = mp,
		.vnfs_vtype = type,
		.vnfs_str = "apfs",
		.vnfs_dvp = parent,
		.vnfs_fsnode = node,
		.vnfs_vops = special ? snapshot_ops : type == VFIFO ? fifo_ops : device ? device_ops : vnode_ops,
		.vnfs_rdev = device ? (dev_t)node->attributes.device : 0,
		.vnfs_markroot = node->attributes.id == ROOT_ID,
		.vnfs_filesize = type == VREG ? (off_t)node->attributes.size : 0,
		.vnfs_cnp = name,
		.vnfs_flags = VNFS_ADDFSREF,
	};
	if (name == NULL || !(name->cn_flags & MAKEENTRY) || (node->attributes.flags & FIRMLINK_FLAG)) {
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
		if (name != NULL && (name->cn_flags & MAKEENTRY) && !(node->attributes.flags & FIRMLINK_FLAG)) {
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
		fresh->lock = lck_rw_alloc_init(lock_group, LCK_ATTR_NULL);
		fresh->sizes_lock = lck_mtx_alloc_init(lock_group, LCK_ATTR_NULL);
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

struct transfer {
	char *data;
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
collect(struct transfer *transfer, const char *data, size_t len, size_t more)
{
	size_t size = transfer->size + len + more;
	char *grown = size > MAX_XATTR ? NULL : IOMalloc(size);
	if (grown == NULL) {
		transfer->error = ENOMEM;
		return false;
	}
	if (transfer->data != NULL) {
		memcpy(grown, transfer->data, transfer->size);
		IOFree(transfer->data, transfer->size);
	}
	memcpy(grown + transfer->size, data, len);
	bzero(grown + transfer->size + len, more);
	transfer->data = grown;
	transfer->size = size;
	return true;
}

static bool
emit_data(void *context, const char *data, size_t len)
{
	return len == 0 || collect(context, data, len, 0);
}

static bool
emit_name(void *context, const char *name, size_t len)
{
	return hidden(context, name, len) || collect(context, name, len, 1);
}

static int
read_xattr(struct node *node, const char *name, struct transfer *transfer)
{
	const struct apfs_fs *fs = enter_shared(node->volume);
	int error = leave_shared(node->volume, apfs_xattr(fs, &node->volume->target, node->attributes.id, name, strlen(name),
	    emit_data, transfer));
	return error == ENOENT ? ENOATTR : error;
}

/* The mounted data volume of the same group. The nodes lock is held. */
static struct volume *
data_volume(struct volume *volume)
{
	static const uint8_t none[16];
	struct volume *found = volumes;
	if (memcmp(volume->info.group, none, sizeof(none)) == 0) {
		return NULL;
	}
	while (found != NULL && (found->container != volume->container || found->info.role != ROLE_DATA ||
	    found->target.snapshot != 0 || memcmp(found->info.group, volume->info.group, sizeof(none)) != 0)) {
		found = found->next;
	}
	return found;
}

static int
follow_firmlink(vnode_t *vpp)
{
	struct node *node = vnode_fsnode(*vpp);
	struct transfer path = { 0 };
	vnode_t root, target;

	if (!(node->attributes.flags & FIRMLINK_FLAG) || !vnode_isdir(*vpp)) {
		return 0;
	}
	if (vnode_getfirmlink(*vpp, &target) == 0) {
		vnode_put(*vpp);
		*vpp = target;
		return 0;
	}
	lck_mtx_lock(nodes_lock);
	struct volume *data = data_volume(node->volume);
	mount_t mp = data != NULL ? data->mount : NULL;
	int error = mp != NULL ? vfs_busy(mp, LK_NOWAIT) : ENOENT;
	lck_mtx_unlock(nodes_lock);
	if (error) {
		return 0;
	}
	error = read_xattr(node, "com.apple.fs.firmlink", &path);
	if (error == 0) {
		error = path.error != 0 ? path.error : collect(&path, "", 0, 1) ? 0 : ENOMEM;
	}
	if (error == 0) {
		error = get_vnode(data, mp, ROOT_ID, NULLVP, NULL, &root);
	}
	if (error == 0) {
		error = vnode_lookupat(path.data, 0, &target, vfs_context_kernel(), root);
		vnode_put(root);
	}
	if (path.data != NULL) {
		IOFree(path.data, path.size);
	}
	if (error == 0 && (!vnode_isdir(target) || vnode_mount(target) != mp)) {
		vnode_put(target);
		error = ENOENT;
	}
	if (error == 0) {
		lck_mtx_lock(nodes_lock);
		node->linked = data;
		lck_mtx_unlock(nodes_lock);
		error = vnode_setasfirmlink(*vpp, target);
		vnode_put(*vpp);
		*vpp = target;
	}
	vfs_unbusy(mp);
	return error;
}

static void
drop_firmlinks(struct volume *volume)
{
	lck_mtx_lock(nodes_lock);
again:
	for (int i = 0; i < HASH_SIZE; i++) {
		for (struct node *node = nodes[i]; node != NULL; node = node->next) {
			if (node->linked == NULL || node->busy || (node->linked != volume && node->volume != volume)) {
				continue;
			}
			vnode_t vp = node->vp;
			uint32_t vid = node->vid;
			node->linked = NULL;
			lck_mtx_unlock(nodes_lock);
			if (vnode_getwithvid(vp, vid) == 0) {
				vnode_setasfirmlink(vp, NULLVP);
				vnode_put(vp);
			}
			lck_mtx_lock(nodes_lock);
			goto again;
		}
	}
	lck_mtx_unlock(nodes_lock);
}

static int
op_lookup(struct vnop_lookup_args *ap)
{
	struct node *dir = vnode_fsnode(ap->a_dvp);
	struct componentname *name = ap->a_cnp;
	bool last = (name->cn_flags & ISLASTCN) != 0;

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
		return cached;
	}
	uint64_t id;
	const struct apfs_fs *fs = enter_shared(dir->volume);
	int error = leave_shared(dir->volume, apfs_lookup(fs, &dir->volume->target, dir->attributes.id, name->cn_nameptr,
	    (size_t)name->cn_namelen, &id));
	if (error == ENOENT) {
		if (name->cn_namelen > NAME_MAX) {
			return ENAMETOOLONG;
		}
		if (last && (name->cn_nameiop == CREATE || name->cn_nameiop == RENAME)) {
			return EJUSTRETURN;
		}
		if ((name->cn_flags & MAKEENTRY) && name->cn_nameiop != CREATE) {
			cache_enter(ap->a_dvp, NULLVP, name);
		}
		return ENOENT;
	}
	if (error) {
		return error;
	}
	error = get_vnode(dir->volume, vnode_mount(ap->a_dvp), id, ap->a_dvp, name, ap->a_vpp);
	if (error == 0 && (((struct node *)vnode_fsnode(*ap->a_vpp))->attributes.flags & FIRMLINK_FLAG)) {
		name->cn_flags &= ~MAKEENTRY;
		error = follow_firmlink(ap->a_vpp);
	}
	return error;
}

static int
op_success(__unused void *ap)
{
	return 0;
}

static int
op_mmap(struct vnop_mmap_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	if (ap->a_fflags & PROT_WRITE) {
		node->mapped = node->mapped_writes = true;
	}
	return 0;
}

static int
op_mnomap(struct vnop_mnomap_args *ap)
{
	((struct node *)vnode_fsnode(ap->a_vp))->mapped = false;
	return 0;
}

static int
op_open(struct vnop_open_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	return (ap->a_mode & FWRITE) && !node->volume->writable ? EROFS : 0;
}

static struct timespec
to_time(uint64_t nanoseconds)
{
	int64_t time = (int64_t)nanoseconds;
	int64_t seconds = time / (int64_t)NSEC_PER_SEC;
	int64_t rest = time % (int64_t)NSEC_PER_SEC;
	if (rest < 0) {
		seconds--;
		rest += NSEC_PER_SEC;
	}
	return (struct timespec){
		.tv_sec = (time_t)seconds,
		.tv_nsec = (long)rest,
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
	uint64_t allocated = node->pending_size != 0 ? roundup(from->size, block) : from->allocated;

	VATTR_RETURN(va, va_mode, from->mode);
	VATTR_RETURN(va, va_uid, from->uid);
	VATTR_RETURN(va, va_gid, from->gid);
	VATTR_RETURN(va, va_flags, from->flags);
	VATTR_RETURN(va, va_dataprotect_class, from->protection);
	VATTR_RETURN(va, va_rdev, (dev_t)from->device);
	VATTR_RETURN(va, va_nlink, directory ? from->links + 2 : from->links);
	VATTR_RETURN(va, va_data_size, from->size);
	VATTR_RETURN(va, va_data_alloc, allocated);
	VATTR_RETURN(va, va_total_size, from->size);
	VATTR_RETURN(va, va_total_alloc, allocated);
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
	size_t size = MIN(len, READ_AHEAD);
	void *bounce = IOMalloc(size);
	int error = bounce == NULL ? ENOMEM : 0;
	while (error == 0 && len > 0) {
		size_t step = MIN(len, size);
		size_t done = 0;
		const struct apfs_fs *fs = enter_shared(node->volume);
		error = leave_shared(node->volume, apfs_read(fs, &node->volume->target, node->inode, offset, bounce, step, &done));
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
	bool mapped = error == 0;
	bool missing[READ_AHEAD / PAGE_SIZE];
	for (uint32_t i = 0; i < len / PAGE_SIZE; i++) {
		missing[i] = !upl_valid_page(info, (int)i);
	}
	for (uint32_t i = 0, count; error == 0 && i < len / PAGE_SIZE; i += count) {
		count = 1;
		if (missing[i]) {
			while (i + count < len / PAGE_SIZE && missing[i + count]) {
				count++;
			}
			error = read_pages(vnode_fsnode(vp), offset + i * PAGE_SIZE, (char *)pages + i * PAGE_SIZE,
			    count * PAGE_SIZE);
		}
	}
	if (mapped) {
		ubc_upl_unmap(upl);
	}
	for (uint32_t i = 0; i < len / PAGE_SIZE; i++) {
		if (missing[i] && error == 0) {
			ubc_upl_commit_range(upl, i * PAGE_SIZE, PAGE_SIZE, UPL_COMMIT_FREE_ON_EMPTY |
			    UPL_COMMIT_CLEAR_DIRTY | UPL_COMMIT_INACTIVATE | UPL_COMMIT_WRITTEN_BY_KERNEL);
		} else {
			ubc_upl_abort_range(upl, i * PAGE_SIZE, PAGE_SIZE, UPL_ABORT_FREE_ON_EMPTY);
		}
	}
	return error;
}

static int
read_file(vnode_t vp, uio_t uio)
{
	struct node *node = vnode_fsnode(vp);
	uint64_t size = node->attributes.size;
	bool filled = false;
	while (uio_resid(uio) > 0 && (uint64_t)uio_offset(uio) < size) {
		uint64_t offset = (uint64_t)uio_offset(uio);
		bool sequential = offset != 0 && offset == node->next_read;
		uint64_t window = sequential || uio_resid(uio) >= READ_AHEAD ? READ_AHEAD : CHUNK_SIZE;
		uint64_t start = offset - offset % window;
		uint64_t end = MIN(start + window, size);
		int want = (int)MIN((uint64_t)uio_resid(uio), end - offset);
		int left = want;
		int error = cluster_copy_ubc_data(vp, uio, &left, 0);
		if (error) {
			return error;
		}
		if (left != want) {
			filled = false;
			node->next_read = (uint64_t)uio_offset(uio);
			continue;
		}
		if (!filled) {
			error = fill_cache(vp, start, (uint32_t)round_page_64(end - start));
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
		const struct apfs_fs *fs = enter_shared(node->volume);
		error = leave_shared(node->volume,
		    apfs_read(fs, &node->volume->target, node->inode, offset, bounce, (size_t)want, &done));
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
read_file_nocache(vnode_t vp, uio_t uio)
{
	struct node *node = vnode_fsnode(vp);
	uint64_t size = node->attributes.size;
	size_t bsz = (size_t)MIN((uint64_t)uio_resid(uio), READ_AHEAD);
	void *bounce = IOMalloc(bsz);
	if (bounce == NULL) {
		return ENOMEM;
	}
	int error = 0;
	while (error == 0 && uio_resid(uio) > 0 && (uint64_t)uio_offset(uio) < size) {
		uint64_t offset = (uint64_t)uio_offset(uio);
		size_t want = (size_t)MIN((uint64_t)MIN((uint64_t)uio_resid(uio), bsz), size - offset);
		size_t done = 0;
		const struct apfs_fs *fs = enter_shared(node->volume);
		error = leave_shared(node->volume,
		    apfs_read(fs, &node->volume->target, node->inode, offset, bounce, want, &done));
		if (error == 0) {
			error = done == 0 ? EIO : uiomove(bounce, (int)done, uio);
		}
	}
	IOFree(bounce, bsz);
	return error;
}

static int flush_node(vnode_t vp);

static int
op_read(struct vnop_read_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);

	if (vnode_isdir(ap->a_vp)) {
		return EISDIR;
	}
	if (!vnode_isreg(ap->a_vp)) {
		return EPERM;
	}
	if (uio_offset(ap->a_uio) < 0) {
		return EINVAL;
	}
	if (ap->a_ioflag & IO_NOCACHE) {
		int err = flush_node(ap->a_vp);
		if (err) {
			return err;
		}
		lck_rw_lock_shared(node->lock);
		int error = read_file_nocache(ap->a_vp, ap->a_uio);
		lck_rw_unlock_shared(node->lock);
		return error;
	}
	lck_rw_lock_shared(node->lock);
	int error = read_file(ap->a_vp, ap->a_uio);
	lck_rw_unlock_shared(node->lock);
	return error;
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

/* The node lock is not taken because pages are also written while it is held. */
static int
op_pageout(struct vnop_pageout_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct volume *volume = node->volume;
	upl_size_t size = (upl_size_t)ap->a_size;
	vm_offset_t pages = 0;
	int error = 0;

	if (ap->a_pl == NULL || ap->a_f_offset < 0) {
		return EINVAL;
	}
	if (!volume->writable) {
		error = EROFS;
	} else if (ap->a_flags & (UPL_IOSYNC | UPL_MSYNC)) {
		enter(volume);
	} else if (!lck_rw_try_lock_exclusive(volume->container->lock)) {
		error = EAGAIN;
	}
	if (error == 0 && ubc_upl_map(ap->a_pl, &pages) != KERN_SUCCESS) {
		error = leave(volume, EIO);
	}
	if (error == 0) {
		struct apfs_fs *fs = volume->container->fs;
		uint64_t offset = (uint64_t)ap->a_f_offset;
		if (!node->gone && offset < node->attributes.size) {
			size_t len = (size_t)MIN((uint64_t)size, node->attributes.size - offset);
			uint64_t now = apfs_now();
			lck_mtx_lock(node->sizes_lock);
			uint64_t written = node->written;
			uint64_t modified = written == 0 && node->mapped_writes ? now : node->attributes.modified;
			lck_mtx_unlock(node->sizes_lock);
			error = apfs_write_back(fs, &volume->target, node->attributes.id, offset,
			    (const char *)pages + ap->a_pl_offset, len, modified, now);
			if (error == 0) {
				lck_mtx_lock(node->sizes_lock);
				if (node->written == written) {
					node->written = 0;
				}
				lck_mtx_unlock(node->sizes_lock);
				error = refresh(node);
			}
		}
		int64_t flushed = (int64_t)((size + PAGE_SIZE - 1) / PAGE_SIZE);
		int64_t prev = __c11_atomic_fetch_sub(&volume->pending_blocks, flushed, __ATOMIC_RELAXED);
		if (prev < flushed) {
			__c11_atomic_store(&volume->pending_blocks, 0, __ATOMIC_RELAXED);
		}
		leave(volume, 0);
		ubc_upl_unmap(ap->a_pl);
	}
	if (ap->a_flags & UPL_NOCOMMIT) {
		return error;
	}
	if (error) {
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset, size,
		    UPL_ABORT_FREE_ON_EMPTY | (error == EROFS ? UPL_ABORT_DUMP_PAGES : 0));
	} else {
		ubc_upl_commit_range(ap->a_pl, ap->a_pl_offset, size,
		    UPL_COMMIT_FREE_ON_EMPTY | UPL_COMMIT_CLEAR_DIRTY);
	}
	return error;
}

static int
push_pages(vnode_t vp, uint64_t start, uint64_t end)
{
	return ubc_msync(vp, (off_t)trunc_page_64(start), (off_t)round_page_64(end), NULL, UBC_PUSHDIRTY | UBC_SYNC);
}

static void
drop_pages(vnode_t vp, uint64_t start, uint64_t end)
{
	ubc_msync(vp, (off_t)trunc_page_64(start), (off_t)round_page_64(end), NULL, UBC_INVALIDATE);
}

static int
flush_node(vnode_t vp)
{
	struct node *node = vnode_fsnode(vp);
	struct volume *volume = node->volume;
	if (!volume->writable || !vnode_isreg(vp) || node->gone) {
		return 0;
	}
	int error = push_pages(vp, 0, node->attributes.size);
	if (error) {
		return error;
	}
	if (node->pending_size != 0) {
		struct apfs_fs *fs = enter(volume);
		uint64_t want = node->pending_size;
		if (!node->gone && want != 0) {
			struct apfs_attributes cur;
			struct apfs_inode *tmp = NULL;
			error = apfs_inode_open(fs, &volume->target, node->attributes.id, &cur, &tmp);
			if (error == 0) {
				apfs_inode_close(tmp);
				if (cur.size < want) {
					error = apfs_resize(fs, &volume->target, node->attributes.id, want, apfs_now());
				}
			}
			if (error == 0) {
				error = refresh(node);
			}
		}
		return leave(volume, error);
	}
	return 0;
}

static void
undo_growth(vnode_t vp, uint64_t size, uint64_t pending)
{
	struct node *node = vnode_fsnode(vp);
	if (node->attributes.size == size) {
		return;
	}
	lck_mtx_lock(node->sizes_lock);
	node->attributes.size = size;
	node->pending_size = pending;
	lck_mtx_unlock(node->sizes_lock);
	ubc_setsize(vp, (off_t)size);
}

/* Buffers regular non-compressed writes in UBC page cache; flushed on pageout/fsync/sync. The node lock is held. */
static int
write_buffered(vnode_t vp, uint64_t offset, const void *data, size_t len)
{
	struct node *node = vnode_fsnode(vp);
	uint64_t old = node->attributes.size;
	uint64_t end = offset + len;
	uint64_t pstart = trunc_page_64(offset);
	uint64_t pend = round_page_64(end);
	uint32_t span = (uint32_t)(pend - pstart);
	uint32_t npages = span / PAGE_SIZE;
	uint64_t before = node->pending_size;

	if (end > old) {
		lck_mtx_lock(node->sizes_lock);
		node->attributes.size = end;
		node->pending_size = MAX(node->pending_size, end);
		lck_mtx_unlock(node->sizes_lock);
		ubc_setsize(vp, (off_t)end);
	}

	upl_t upl;
	upl_page_info_t *info;
	vm_offset_t pages = 0;
	if (ubc_create_upl(vp, (off_t)pstart, (int)span, &upl, &info, UPL_SET_LITE) != KERN_SUCCESS) {
		undo_growth(vp, old, before);
		return EIO;
	}
	if (ubc_upl_map(upl, &pages) != KERN_SUCCESS) {
		ubc_upl_abort_range(upl, 0, span, UPL_ABORT_FREE_ON_EMPTY);
		undo_growth(vp, old, before);
		return EIO;
	}
	int64_t clean = 0;
	for (uint32_t i = 0; i < npages; i++) {
		clean += !upl_valid_page(info, (int)i) || !upl_dirty_page(info, (int)i);
	}
	int error = 0;
	if (npages == 1) {
		if ((offset > pstart || end < pend) && !upl_valid_page(info, 0)) {
			if (pstart < old) {
				error = read_pages(node, pstart, (char *)pages, PAGE_SIZE);
			} else {
				bzero((char *)pages, PAGE_SIZE);
			}
		}
	} else {
		if (offset > pstart && !upl_valid_page(info, 0)) {
			if (pstart < old) {
				error = read_pages(node, pstart, (char *)pages, PAGE_SIZE);
			} else {
				bzero((char *)pages, PAGE_SIZE);
			}
		}
		if (error == 0 && end < pend && !upl_valid_page(info, (int)(npages - 1))) {
			uint64_t last_off = pstart + (uint64_t)(npages - 1) * PAGE_SIZE;
			char *last_pg = (char *)pages + (size_t)(npages - 1) * PAGE_SIZE;
			if (last_off < old) {
				error = read_pages(node, last_off, last_pg, PAGE_SIZE);
			} else {
				bzero(last_pg, PAGE_SIZE);
			}
		}
	}
	if (error == 0) {
		memcpy((char *)pages + (offset - pstart), data, len);
	}
	ubc_upl_unmap(upl);
	if (error) {
		ubc_upl_abort_range(upl, 0, span, UPL_ABORT_FREE_ON_EMPTY);
		undo_growth(vp, old, before);
	} else {
		uint64_t now = apfs_now();
		lck_mtx_lock(node->sizes_lock);
		node->written = node->attributes.modified = node->attributes.changed = now;
		lck_mtx_unlock(node->sizes_lock);
		ubc_upl_commit_range(upl, 0, span,
		    UPL_COMMIT_FREE_ON_EMPTY | UPL_COMMIT_SET_DIRTY | UPL_COMMIT_WRITTEN_BY_KERNEL);
		__c11_atomic_fetch_add(&node->volume->pending_blocks, clean, __ATOMIC_RELAXED);
	}
	return error;
}

static bool
can_buffer_write(struct volume *volume, size_t len)
{
	uint32_t bsz = volume->info.block_size ? volume->info.block_size : PAGE_SIZE;
	uint64_t need = (len + bsz - 1) / bsz + 16;
	int64_t pend = __c11_atomic_load(&volume->pending_blocks, __ATOMIC_RELAXED);
	uint64_t used_pend = pend > 0 ? (uint64_t)pend : 0;
	const struct apfs_fs *fs = enter_shared(volume);
	uint64_t free_blks = apfs_free_blocks(fs);
	leave_shared(volume, 0);
	return free_blks > used_pend + need + 128;
}

/* The node lock is held. */
static int
write_file(vnode_t vp, uint64_t offset, const void *data, size_t len)
{
	struct node *node = vnode_fsnode(vp);
	struct volume *volume = node->volume;
	uint64_t old = node->attributes.size;
	uint64_t start = MIN(offset, old);

	int error = push_pages(vp, start, offset + len);
	if (error) {
		return error;
	}
	struct apfs_fs *fs = enter(volume);
	error = apfs_write(fs, &volume->target, node->attributes.id, offset, data, len, apfs_now());
	if (error == 0) {
		forget_buffered(node, false, true);
		error = refresh(node);
	}
	leave(volume, 0);
	if (node->attributes.size != old) {
		ubc_setsize(vp, (off_t)node->attributes.size);
	}
	drop_pages(vp, start, offset + len);
	return error;
}

/* The node lock is held. */
static int
resize_file(vnode_t vp, uint64_t size)
{
	struct node *node = vnode_fsnode(vp);
	struct volume *volume = node->volume;
	uint64_t old = node->attributes.size;
	uint64_t edge = MIN(size, old);

	int error = push_pages(vp, 0, edge);
	if (error) {
		return error;
	}
	struct apfs_fs *fs = enter(volume);
	error = apfs_resize(fs, &volume->target, node->attributes.id, size, apfs_now());
	if (error == 0) {
		forget_buffered(node, true, true);
		error = refresh(node);
	}
	leave(volume, 0);
	if (error == 0) {
		ubc_setsize(vp, (off_t)size);
		drop_pages(vp, edge, MAX(size, old));
	}
	return error;
}

static void
content_changed(vnode_t vp, uint64_t old, bool compressed)
{
	struct node *node = vnode_fsnode(vp);
	uint64_t size = node->attributes.size;
	if (vnode_isreg(vp) && (size != old || node->attributes.compressed != compressed)) {
		ubc_setsize(vp, (off_t)size);
		drop_pages(vp, 0, MAX(size, old));
	}
}

/* The volume is locked. */
static int
store_attributes(struct node *node, const struct apfs_changes *changes)
{
	struct volume *volume = node->volume;
	int error = apfs_set_attributes(volume->container->fs, &volume->target, node->attributes.id, changes, apfs_now());
	if (error == 0) {
		forget_buffered(node, false, (changes->set & APFS_SET_MODIFIED) != 0);
		error = refresh(node);
	}
	if (error == 0 && (changes->set & APFS_SET_FLAGS)) {
		node->compress_later = (changes->flags & ~node->attributes.flags & UF_COMPRESSED) != 0;
	}
	return error;
}

static int
change_attributes(vnode_t vp, const struct apfs_changes *changes)
{
	struct node *node = vnode_fsnode(vp);
	uint64_t size = node->attributes.size;
	bool compressed = node->attributes.compressed;
	enter(node->volume);
	int error = leave(node->volume, store_attributes(node, changes));
	content_changed(vp, size, compressed);
	return error;
}

static int
commit(struct volume *volume, bool clean)
{
	struct apfs_fs *fs = enter(volume);
	return leave(volume, volume->writable ? apfs_commit(fs, clean) : 0);
}

static int fs_sync(mount_t mp, int wait, vfs_context_t context);

static int
op_write(struct vnop_write_args *ap)
{
	vnode_t vp = ap->a_vp;
	struct node *node = vnode_fsnode(vp);
	uio_t uio = ap->a_uio;
	int error = 0;

	if (!vnode_isreg(vp)) {
		return vnode_isdir(vp) ? EISDIR : EPERM;
	}
	if (!node->volume->writable) {
		return EROFS;
	}
	if (uio_offset(uio) < 0) {
		return EINVAL;
	}
	if (uio_resid(uio) == 0) {
		return 0;
	}
	size_t size = (size_t)MIN(uio_resid(uio), WRITE_SIZE);
	char *bounce = IOMalloc(size);
	if (bounce == NULL) {
		return ENOMEM;
	}
	while (error == 0 && uio_resid(uio) > 0) {
		user_ssize_t left = uio_resid(uio);
		off_t offset = uio_offset(uio);
		size_t step = (size_t)MIN((uint64_t)left, size - (uint64_t)offset % MIN(size, META_SIZE));
		/* A page fault here may need the container, so no lock is held. */
		error = uiomove(bounce, (int)step, uio);
		if (error) {
			break;
		}
		bool want_buf = !node->attributes.compressed && !node->compress_later && !(ap->a_ioflag & (IO_NOCACHE | IO_SYNC));
		if (want_buf && !can_buffer_write(node->volume, step)) {
			fs_sync(vnode_mount(vp), MNT_WAIT, ap->a_context);
			want_buf = can_buffer_write(node->volume, step);
		}
		lck_rw_lock_exclusive(node->lock);
		if (ap->a_ioflag & IO_APPEND) {
			offset = (off_t)node->attributes.size;
		}
		if (want_buf && !node->attributes.compressed && (uint64_t)offset <= node->attributes.size) {
			error = write_buffered(vp, (uint64_t)offset, bounce, step);
		} else {
			error = write_file(vp, (uint64_t)offset, bounce, step);
		}
		lck_rw_unlock_exclusive(node->lock);
		if (error) {
			uio_setresid(uio, left);
			uio_setoffset(uio, offset);
		} else {
			uio_setoffset(uio, offset + (off_t)step);
		}
	}
	IOFree(bounce, size);
	if (error == 0 && (node->attributes.mode & (S_ISUID | S_ISGID)) && !vfs_context_issuser(ap->a_context)) {
		struct apfs_changes changes = {
			.mode = node->attributes.mode & ~(S_ISUID | S_ISGID),
			.set = APFS_SET_MODE,
		};
		error = change_attributes(vp, &changes);
	}
	if (error == 0 && (ap->a_ioflag & IO_SYNC)) {
		error = commit(node->volume, false);
	}
	return error;
}

static uint64_t
from_time(const struct timespec *time)
{
	return (uint64_t)time->tv_sec * NSEC_PER_SEC + (uint64_t)time->tv_nsec;
}

static int
set_attributes(vnode_t vp, struct vnode_attr *va)
{
	struct node *node = vnode_fsnode(vp);
	struct apfs_changes changes = { 0 };
	int error = 0;

	if (VATTR_IS_ACTIVE(va, va_data_size)) {
		if (vnode_isreg(vp)) {
			lck_rw_lock_exclusive(node->lock);
			if (va->va_data_size != node->attributes.size) {
				error = resize_file(vp, va->va_data_size);
			}
			lck_rw_unlock_exclusive(node->lock);
			if (error) {
				return error;
			}
		}
		VATTR_SET_SUPPORTED(va, va_data_size);
	}
	if (VATTR_IS_ACTIVE(va, va_modify_time) && node->mapped_writes) {
		error = flush_node(vp);
		if (error) {
			return error;
		}
		node->mapped_writes = node->mapped;
	}
#define CHANGE(field, bit, to, value) \
	if (VATTR_IS_ACTIVE(va, field)) { \
	        changes.to = value; \
	        changes.set |= bit; \
	        VATTR_SET_SUPPORTED(va, field); \
	}
	CHANGE(va_mode, APFS_SET_MODE, mode, va->va_mode & ALLPERMS)
	CHANGE(va_uid, APFS_SET_UID, uid, va->va_uid)
	CHANGE(va_gid, APFS_SET_GID, gid, va->va_gid)
	CHANGE(va_flags, APFS_SET_FLAGS, flags, va->va_flags)
	CHANGE(va_dataprotect_class, APFS_SET_PROTECTION, protection, va->va_dataprotect_class)
	CHANGE(va_create_time, APFS_SET_CREATED, created, from_time(&va->va_create_time))
	CHANGE(va_modify_time, APFS_SET_MODIFIED, modified, from_time(&va->va_modify_time))
	CHANGE(va_access_time, APFS_SET_ACCESSED, accessed, from_time(&va->va_access_time))
#undef CHANGE
	return changes.set != 0 ? change_attributes(vp, &changes) : 0;
}

static int
op_setattr(struct vnop_setattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	return node->volume->writable ? set_attributes(ap->a_vp, ap->a_vap) : EROFS;
}

static struct apfs_place
place_of(vnode_t directory, const struct componentname *name)
{
	struct node *node = vnode_fsnode(directory);
	return (struct apfs_place){
		.directory = node->attributes.id,
		.name = name->cn_nameptr,
		.len = (size_t)name->cn_namelen,
	};
}

static int
create_node(vnode_t dvp, vnode_t *out, struct componentname *name, struct vnode_attr *va, uint16_t type,
    const char *link)
{
	struct node *dir = vnode_fsnode(dvp);
	struct volume *volume = dir->volume;
	struct apfs_place place = place_of(dvp, name);
	uint64_t id;

	if (!volume->writable) {
		return EROFS;
	}
	struct apfs_changes file = {
		.mode = type | (VATTR_IS_ACTIVE(va, va_mode) ? va->va_mode & ALLPERMS : 0),
		.uid = VATTR_IS_ACTIVE(va, va_uid) ? va->va_uid : 0,
		.gid = VATTR_IS_ACTIVE(va, va_gid) ? va->va_gid : dir->attributes.gid,
		.device = VATTR_IS_ACTIVE(va, va_rdev) ? (uint32_t)va->va_rdev : 0,
	};
	struct apfs_fs *fs = enter(volume);
	int error = apfs_create(fs, &volume->target, &place, &file, link, link != NULL ? strlen(link) : 0, apfs_now(), &id);
	if (error == 0) {
		error = refresh(dir);
	}
	leave(volume, 0);
	if (error) {
		return error;
	}
	cache_purge_negatives(dvp);
	error = get_vnode(volume, vnode_mount(dvp), id, dvp, name, out);
	if (error) {
		return error;
	}
	VATTR_CLEAR_ACTIVE(va, va_mode);
	VATTR_CLEAR_ACTIVE(va, va_uid);
	VATTR_CLEAR_ACTIVE(va, va_gid);
	error = set_attributes(*out, va);
	VATTR_SET_ACTIVE(va, va_mode);
	VATTR_SET_ACTIVE(va, va_uid);
	VATTR_SET_ACTIVE(va, va_gid);
	VATTR_SET_SUPPORTED(va, va_mode);
	VATTR_SET_SUPPORTED(va, va_uid);
	VATTR_SET_SUPPORTED(va, va_gid);
	VATTR_SET_SUPPORTED(va, va_type);
	if (error) {
		vnode_put(*out);
		*out = NULLVP;
	}
	return error;
}

static int
op_create(struct vnop_create_args *ap)
{
	uint16_t type = S_IFREG;
	if (VATTR_IS_ACTIVE(ap->a_vap, va_type) && ap->a_vap->va_type != VREG) {
		if (ap->a_vap->va_type != VSOCK) {
			return ENOTSUP;
		}
		type = S_IFSOCK;
	}
	return create_node(ap->a_dvp, ap->a_vpp, ap->a_cnp, ap->a_vap, type, NULL);
}

static int
op_mknod(struct vnop_mknod_args *ap)
{
	uint16_t type;
	switch (ap->a_vap->va_type) {
	case VREG:
		type = S_IFREG;
		break;
	case VFIFO:
		type = S_IFIFO;
		break;
	case VSOCK:
		type = S_IFSOCK;
		break;
	case VBLK:
		type = S_IFBLK;
		break;
	case VCHR:
		type = S_IFCHR;
		break;
	default:
		return ENOTSUP;
	}
	return create_node(ap->a_dvp, ap->a_vpp, ap->a_cnp, ap->a_vap, type, NULL);
}

#define CLONE_BATCH 32
#define STOPPING_SIGNALS (sigmask(SIGKILL) | sigmask(SIGINT) | sigmask(SIGTERM))
#define CLONE_RIGHTS (KAUTH_VNODE_READ_DATA | KAUTH_VNODE_READ_ATTRIBUTES | KAUTH_VNODE_READ_EXTATTRIBUTES | \
    KAUTH_VNODE_READ_SECURITY)

struct clone_entry {
	uint64_t id;
	uint8_t kind;
	uint8_t len;
	char name[256];
};

struct clone_batch {
	uint64_t position;
	uint32_t count;
	bool full;
	struct clone_entry entries[CLONE_BATCH];
};

struct clone_dir {
	struct clone_dir *next;
	uint64_t source;
	uint64_t target;
};

struct clone_job {
	struct volume *volume;
	struct vnop_clonefile_args *args;
	struct vnode_attr parent;
	struct clone_dir *pending;
};

static bool
batch_entry(void *context, const char *name, size_t len, uint64_t id, uint8_t kind, uint64_t next)
{
	struct clone_batch *batch = context;
	if (batch->count == CLONE_BATCH || len >= sizeof(batch->entries[0].name)) {
		batch->full = true;
		return false;
	}
	struct clone_entry *entry = &batch->entries[batch->count++];
	entry->id = id;
	entry->kind = kind;
	entry->len = (uint8_t)len;
	memcpy(entry->name, name, len);
	batch->position = next;
	return true;
}

static int
clone_later(struct clone_job *job, uint64_t source, uint64_t target)
{
	struct clone_dir *dir = IOMalloc(sizeof(*dir));
	if (dir == NULL) {
		return ENOMEM;
	}
	*dir = (struct clone_dir){ .next = job->pending, .source = source, .target = target };
	job->pending = dir;
	return 0;
}

static int
authorize_clone(struct clone_job *job, vnode_t vp, struct vnode_attr *va)
{
	struct vnop_clonefile_args *ap = job->args;
	mount_t mp = vnode_mount(vp);
	int error = vnode_authorize(vp, NULLVP, CLONE_RIGHTS, ap->a_context);
	if (error) {
		return error;
	}
	error = ap->a_dir_clone_authorizer(va, 0, NULL, vp, mp, OP_VATTR_SETUP, ap->a_flags, ap->a_context, NULL);
	if (error) {
		return error;
	}
	VATTR_CLEAR_ACTIVE(va, va_acl);
	error = vnode_getattr(vp, va, ap->a_context);
	if (error == 0) {
		error = ap->a_dir_clone_authorizer(va, CLONE_RIGHTS, &job->parent, vp, mp, OP_AUTHORIZE,
		    ap->a_flags, ap->a_context, NULL);
	}
	ap->a_dir_clone_authorizer(va, 0, NULL, vp, mp, OP_VATTR_CLEANUP, ap->a_flags, ap->a_context, NULL);
	return error;
}

static int
clone_entry(struct clone_job *job, uint64_t directory, const struct clone_entry *entry)
{
	struct volume *volume = job->volume;
	struct apfs_place place = { .directory = directory, .name = entry->name, .len = entry->len };
	struct vnode_attr va;
	uint64_t id;
	vnode_t vp;

	if (entry->kind != DT_REG && entry->kind != DT_DIR && entry->kind != DT_LNK) {
		return ENOTSUP;
	}
	int error = get_vnode(volume, vnode_mount(job->args->a_dvp), entry->id, NULLVP, NULL, &vp);
	if (error) {
		return error;
	}
	VATTR_INIT(&va);
	error = authorize_clone(job, vp, &va);
	if (error == 0 && entry->kind == DT_REG) {
		error = flush_node(vp);
	}
	if (error == 0) {
		struct apfs_changes changes = {
			.set = APFS_SET_UID | APFS_SET_GID | APFS_SET_FLAGS,
			.uid = va.va_uid,
			.gid = va.va_gid,
			.flags = va.va_flags,
		};
		struct apfs_fs *fs = enter(volume);
		error = apfs_clone(fs, &volume->target, entry->id, &place, apfs_now(), &id);
		if (error == 0) {
			error = apfs_set_attributes(fs, &volume->target, id, &changes, apfs_now());
		}
		leave(volume, error);
	}
	vnode_put(vp);
	if (error == 0 && entry->kind == DT_DIR) {
		error = clone_later(job, entry->id, id);
	}
	return error;
}

static int
clone_contents(struct clone_job *job)
{
	struct volume *volume = job->volume;
	struct clone_batch *batch = IOMalloc(sizeof(*batch));
	int error = batch == NULL ? ENOMEM : 0;

	while (job->pending != NULL) {
		struct clone_dir *dir = job->pending;
		job->pending = dir->next;
		uint64_t position = 0;
		bool more = error == 0;
		while (more && error == 0) {
			batch->count = 0;
			batch->full = false;
			const struct apfs_fs *fs = enter_shared(volume);
			error = leave_shared(volume, apfs_read_dir(fs, &volume->target, dir->source, position, batch_entry, batch));
			for (uint32_t i = 0; error == 0 && i < batch->count; i++) {
				error = proc_issignal(vfs_context_pid(job->args->a_context), STOPPING_SIGNALS) ? EINTR :
				    clone_entry(job, dir->target, &batch->entries[i]);
			}
			more = batch->full;
			position = batch->position;
			if (more && batch->count == 0) {
				error = ENAMETOOLONG;
			}
		}
		IOFree(dir, sizeof(*dir));
	}
	if (batch != NULL) {
		IOFree(batch, sizeof(*batch));
	}
	return error;
}

static int
clone_directory(struct vnop_clonefile_args *ap, uint64_t *id)
{
	struct node *node = vnode_fsnode(ap->a_fvp);
	struct volume *volume = node->volume;
	struct apfs_place place = place_of(ap->a_dvp, ap->a_cnp);
	struct clone_job job = { .volume = volume, .args = ap };

	if (ap->a_dir_clone_authorizer == NULL) {
		return ENOTSUP;
	}
	for (uint64_t above = place.directory; above != ROOT_ID;) {
		struct apfs_attributes attributes;
		struct apfs_inode *inode;
		if (above == node->attributes.id) {
			return EINVAL;
		}
		const struct apfs_fs *fs = enter_shared(volume);
		int error = apfs_inode_open(fs, &volume->target, above, &attributes, &inode);
		if (error == 0) {
			apfs_inode_close(inode);
		}
		leave_shared(volume, error);
		if (error) {
			return error;
		}
		above = attributes.parent;
	}
	VATTR_INIT(&job.parent);
	VATTR_WANTED(&job.parent, va_gid);
	VATTR_WANTED(&job.parent, va_flags);
	int error = vnode_getattr(ap->a_dvp, &job.parent, ap->a_context);
	if (error) {
		return error;
	}
	struct apfs_fs *fs = enter(volume);
	error = leave(volume, apfs_clone(fs, &volume->target, node->attributes.id, &place, apfs_now(), id));
	if (error) {
		return error;
	}
	error = clone_later(&job, node->attributes.id, *id);
	if (error == 0) {
		error = clone_contents(&job);
	}
	if (error) {
		fs = enter(volume);
		leave(volume, apfs_remove_tree(fs, &volume->target, &place, apfs_now()));
	}
	return error;
}

static int
op_clonefile(struct vnop_clonefile_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_fvp);
	struct node *dir = vnode_fsnode(ap->a_dvp);
	struct volume *volume = node->volume;
	struct apfs_place place = place_of(ap->a_dvp, ap->a_cnp);
	uint64_t id;

	if (!volume->writable) {
		return EROFS;
	}
	int error = 0;
	if (vnode_isdir(ap->a_fvp)) {
		error = clone_directory(ap, &id);
	} else if (!vnode_isreg(ap->a_fvp) && !vnode_islnk(ap->a_fvp)) {
		return ENOTSUP;
	}
	if (vnode_isreg(ap->a_fvp)) {
		error = flush_node(ap->a_fvp);
		if (error) {
			return error;
		}
	}
	struct apfs_fs *fs = enter(volume);
	if (!vnode_isdir(ap->a_fvp)) {
		error = apfs_clone(fs, &volume->target, node->attributes.id, &place, apfs_now(), &id);
	}
	if (error == 0) {
		error = refresh(dir);
	}
	leave(volume, 0);
	if (error) {
		return error;
	}
	cache_purge_negatives(ap->a_dvp);
	error = get_vnode(volume, vnode_mount(ap->a_dvp), id, ap->a_dvp, ap->a_cnp, ap->a_vpp);
	if (error == 0) {
		error = set_attributes(*ap->a_vpp, ap->a_vap);
		VATTR_SET_SUPPORTED(ap->a_vap, va_type);
		if (error) {
			vnode_put(*ap->a_vpp);
			*ap->a_vpp = NULLVP;
		}
	}
	return error;
}

static int
op_mkdir(struct vnop_mkdir_args *ap)
{
	return create_node(ap->a_dvp, ap->a_vpp, ap->a_cnp, ap->a_vap, S_IFDIR, NULL);
}

static int
op_symlink(struct vnop_symlink_args *ap)
{
	return create_node(ap->a_dvp, ap->a_vpp, ap->a_cnp, ap->a_vap, S_IFLNK, ap->a_target);
}

/* After a name of the file was removed. The container is locked. */
static void
note_removed(struct node *node)
{
	if (refresh(node) == 0 && !S_ISDIR(node->attributes.mode) && node->attributes.links == 0) {
		node->orphan = true;
	}
}

static int
remove_name(vnode_t dvp, vnode_t vp, struct componentname *name)
{
	struct node *dir = vnode_fsnode(dvp);
	struct node *node = vnode_fsnode(vp);
	struct volume *volume = dir->volume;
	struct apfs_place place = place_of(dvp, name);

	if (!volume->writable) {
		return EROFS;
	}
	bool keep = !vnode_isdir(vp) && vnode_isinuse(vp, 0);
	struct apfs_fs *fs = enter(volume);
	int error = apfs_remove(fs, &volume->target, &place, keep, apfs_now());
	if (error == 0) {
		if (keep) {
			note_removed(node);
		} else if (!vnode_isdir(vp) && node->attributes.links > 1) {
			(void)refresh(node);
		} else {
			node->orphan = false;
			node->gone = true;
			node->attributes.links = 0;
		}
		error = refresh(dir);
	}
	leave(volume, 0);
	if (node->gone && vnode_isreg(vp)) {
		ubc_setsize(vp, 0);
	}
	if (error == 0) {
		cache_purge(vp);
		if (node->orphan || node->gone || vnode_isdir(vp)) {
			vnode_recycle(vp);
		}
	}
	return error;
}

static int
op_remove(struct vnop_remove_args *ap)
{
	if (vnode_isdir(ap->a_vp)) {
		return EPERM;
	}
	if ((ap->a_flags & VNODE_REMOVE_NODELETEBUSY) && vnode_isinuse(ap->a_vp, 0)) {
		return EBUSY;
	}
	return remove_name(ap->a_dvp, ap->a_vp, ap->a_cnp);
}

static int
op_rmdir(struct vnop_rmdir_args *ap)
{
	return remove_name(ap->a_dvp, ap->a_vp, ap->a_cnp);
}

static int
op_link(struct vnop_link_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct node *dir = vnode_fsnode(ap->a_tdvp);
	struct volume *volume = node->volume;
	struct apfs_place place = place_of(ap->a_tdvp, ap->a_cnp);

	if (!volume->writable) {
		return EROFS;
	}
	struct apfs_fs *fs = enter(volume);
	int error = apfs_link(fs, &volume->target, node->attributes.id, &place, apfs_now());
	if (error == 0) {
		error = refresh(node);
	}
	if (error == 0) {
		error = refresh(dir);
	}
	leave(volume, 0);
	cache_purge_negatives(ap->a_tdvp);
	return error;
}

static int
op_rename(struct vnop_rename_args *ap)
{
	struct node *from = vnode_fsnode(ap->a_fdvp);
	struct node *to = vnode_fsnode(ap->a_tdvp);
	struct node *node = vnode_fsnode(ap->a_fvp);
	struct volume *volume = from->volume;
	struct apfs_place source = place_of(ap->a_fdvp, ap->a_fcnp);
	struct apfs_place target = place_of(ap->a_tdvp, ap->a_tcnp);
	bool replaced = ap->a_tvp != NULLVP && ap->a_tvp != ap->a_fvp;

	if (!volume->writable) {
		return EROFS;
	}
	if (replaced && vnode_isreg(ap->a_fvp)) {
		int ferr = flush_node(ap->a_fvp);
		if (ferr) {
			return ferr;
		}
	}
	struct apfs_fs *fs = enter(volume);
	int error = apfs_rename(fs, &volume->target, &source, &target, apfs_now());
	if (error == 0) {
		if (replaced) {
			note_removed(vnode_fsnode(ap->a_tvp));
		}
		error = refresh(node);
		if (error == 0) {
			error = refresh(from);
		}
		if (error == 0 && to != from) {
			error = refresh(to);
		}
	}
	leave(volume, 0);
	if (error) {
		return error;
	}
	cache_purge(ap->a_fvp);
	cache_purge_negatives(ap->a_tdvp);
	if (replaced) {
		struct node *old = vnode_fsnode(ap->a_tvp);
		cache_purge(ap->a_tvp);
		if (old->orphan && !vnode_isinuse(ap->a_tvp, 0) && vnode_isreg(ap->a_tvp)) {
			old->pending_size = 0;
			ubc_setsize(ap->a_tvp, 0);
		}
		if (old->orphan || vnode_isdir(ap->a_tvp)) {
			vnode_recycle(ap->a_tvp);
		}
	}
	if (ap->a_tvp == ap->a_fvp && node->attributes.links > 1 && !vnode_isdir(ap->a_fvp)) {
		return 0;
	}
	vnode_update_identity(ap->a_fvp, ap->a_tdvp, ap->a_tcnp->cn_nameptr, ap->a_tcnp->cn_namelen, 0,
	    VNODE_UPDATE_NAME | VNODE_UPDATE_PARENT | VNODE_UPDATE_CACHE);
	return 0;
}

static int
exchange(struct vnop_renamex_args *ap)
{
	vnode_t parents[] = { ap->a_fdvp, ap->a_tdvp }, files[] = { ap->a_fvp, ap->a_tvp };
	struct volume *volume = ((struct node *)vnode_fsnode(ap->a_fdvp))->volume;
	struct apfs_place source = place_of(ap->a_fdvp, ap->a_fcnp);
	struct apfs_place target = place_of(ap->a_tdvp, ap->a_tcnp);

	if (!volume->writable) {
		return EROFS;
	}
	for (int i = 0; i < 2; i++) {
		if (vnode_isvroot(files[i]) || vnode_mountedhere(files[i]) != NULL) {
			return EINVAL;
		}
	}
	struct apfs_fs *fs = enter(volume);
	int error = apfs_exchange(fs, &volume->target, &source, &target, apfs_now());
	for (int i = 0; error == 0 && i < 2; i++) {
		error = refresh(vnode_fsnode(files[i]));
		if (error == 0) {
			error = refresh(vnode_fsnode(parents[i]));
		}
	}
	leave(volume, 0);
	if (error) {
		return error;
	}
	cache_purge(ap->a_fvp);
	cache_purge(ap->a_tvp);
	vnode_update_identity(ap->a_fvp, ap->a_tdvp, ap->a_tcnp->cn_nameptr, ap->a_tcnp->cn_namelen, 0,
	    VNODE_UPDATE_NAME | VNODE_UPDATE_PARENT | VNODE_UPDATE_CACHE);
	vnode_update_identity(ap->a_tvp, ap->a_fdvp, ap->a_fcnp->cn_nameptr, ap->a_fcnp->cn_namelen, 0,
	    VNODE_UPDATE_NAME | VNODE_UPDATE_PARENT | VNODE_UPDATE_CACHE);
	return 0;
}

static int
op_renamex(struct vnop_renamex_args *ap)
{
	if (ap->a_flags & ~(VFS_RENAME_SWAP | VFS_RENAME_EXCL)) {
		return ENOTSUP;
	}
	if (ap->a_flags & VFS_RENAME_SWAP) {
		return exchange(ap);
	}
	struct vnop_rename_args rename = {
		.a_desc = &vnop_rename_desc,
		.a_fdvp = ap->a_fdvp,
		.a_fvp = ap->a_fvp,
		.a_fcnp = ap->a_fcnp,
		.a_tdvp = ap->a_tdvp,
		.a_tvp = ap->a_tvp,
		.a_tcnp = ap->a_tcnp,
		.a_context = ap->a_context,
	};
	return op_rename(&rename);
}

static int
op_fsync(struct vnop_fsync_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	if (!node->volume->writable) {
		return 0;
	}
	int error = flush_node(ap->a_vp);
	if (error) {
		return error;
	}
	if (ap->a_waitfor != MNT_WAIT || vnode_isrecycled(ap->a_vp)) {
		return 0;
	}
	return commit(node->volume, false);
}

static void
finish_orphan(struct node *node)
{
	if (node->orphan) {
		struct apfs_fs *fs = enter(node->volume);
		node->orphan = false;
		node->gone = true;
		int error = leave(node->volume, apfs_reclaim(fs, &node->volume->target, node->attributes.id, apfs_now()));
		if (error) {
			printf("apfs: file %llu was not freed: error %d\n", node->attributes.id, error);
		}
	}
}

static int
op_inactive(struct vnop_inactive_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	if (node->orphan) {
		node->pending_size = 0;
		if (vnode_isreg(ap->a_vp)) {
			ubc_setsize(ap->a_vp, 0);
		}
		finish_orphan(node);
		vnode_recycle(ap->a_vp);
	}
	return 0;
}

struct listing {
	char *data;
	size_t size;
	size_t used;
	uint64_t position;
	int count;
	bool extended;
	bool full;
};

static bool
emit_entry(void *context, const char *name, size_t len, uint64_t id, uint8_t kind, uint64_t next)
{
	struct listing *listing = context;
	void *at = listing->data + listing->used;
	size_t size;

	next += DOT_ENTRIES;
	if (listing->extended) {
		struct direntry *entry = at;
		len = MIN(len, sizeof(entry->d_name) - 1);
		size = roundup(offsetof(struct direntry, d_name) + len + 1, 8);
		if (size > listing->size - listing->used) {
			listing->full = true;
			return false;
		}
		bzero(entry, size);
		entry->d_ino = id;
		entry->d_seekoff = next;
		entry->d_reclen = (uint16_t)size;
		entry->d_namlen = (uint16_t)len;
		entry->d_type = kind;
		memcpy(entry->d_name, name, len);
	} else {
		struct dirent *entry = at;
		len = MIN(len, sizeof(entry->d_name) - 1);
		size = roundup(offsetof(struct dirent, d_name) + len + 1, 4);
		if (size > listing->size - listing->used) {
			listing->full = true;
			return false;
		}
		bzero(entry, size);
		entry->d_ino = (ino_t)id;
		entry->d_reclen = (uint16_t)size;
		entry->d_namlen = (uint8_t)len;
		entry->d_type = kind;
		memcpy(entry->d_name, name, len);
	}
	listing->used += size;
	listing->position = next;
	listing->count++;
	return true;
}

static int
start_listing(struct listing *listing, struct vnop_readdir_args *ap, uint64_t id, uint64_t parent)
{
	*listing = (struct listing){
		.position = (uint64_t)uio_offset(ap->a_uio),
		.extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0,
	};
	if (uio_offset(ap->a_uio) < 0 || uio_resid(ap->a_uio) <= 0) {
		return EINVAL;
	}
	listing->size = (size_t)MIN(uio_resid(ap->a_uio), LIST_SIZE);
	listing->data = IOMalloc(listing->size);
	if (listing->data == NULL) {
		return ENOMEM;
	}
	bool more = true;
	if (listing->position == 0) {
		more = emit_entry(listing, ".", 1, id, DT_DIR, 1 - DOT_ENTRIES);
	}
	if (more && listing->position == 1) {
		emit_entry(listing, "..", 2, parent, DT_DIR, 0);
	}
	return 0;
}

static int
finish_listing(struct listing *listing, struct vnop_readdir_args *ap, int error)
{
	if (error == 0 && listing->full && listing->count == 0) {
		error = EINVAL;
	}
	if (error == 0 && listing->used > 0) {
		error = uiomove(listing->data, (int)listing->used, ap->a_uio);
	}
	if (listing->data != NULL) {
		IOFree(listing->data, listing->size);
	}
	if (error) {
		return error;
	}
	uio_setoffset(ap->a_uio, (off_t)listing->position);
	if (ap->a_eofflag != NULL) {
		*ap->a_eofflag = !listing->full;
	}
	if (ap->a_numdirent != NULL) {
		*ap->a_numdirent = listing->count;
	}
	return 0;
}

static int
op_readdir(struct vnop_readdir_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct apfs_attributes *dir = &node->attributes;
	struct listing listing;

	if (!vnode_isdir(ap->a_vp)) {
		return ENOTDIR;
	}
	int error = start_listing(&listing, ap, dir->id, dir->parent == PARENT_OF_ROOT ? ROOT_ID : dir->parent);
	if (error == 0 && !listing.full) {
		const struct apfs_fs *fs = enter_shared(node->volume);
		error = leave_shared(node->volume, apfs_read_dir(fs, &node->volume->target, dir->id,
		    listing.position - DOT_ENTRIES, emit_entry, &listing));
	}
	return finish_listing(&listing, ap, error);
}

static int
send(struct transfer *transfer, uio_t uio, size_t *size, bool whole, int error)
{
	if (error == 0) {
		error = transfer->error;
	}
	if (error == 0 && size != NULL) {
		*size = transfer->size;
	}
	if (error == 0 && uio != NULL && (size_t)uio_offset(uio) < transfer->size) {
		size_t offset = (size_t)uio_offset(uio);
		size_t left = transfer->size - offset;
		if (whole && offset == 0 && (user_ssize_t)left > uio_resid(uio)) {
			error = ERANGE;
		} else {
			error = uiomove(transfer->data + offset, (int)MIN((user_ssize_t)left, uio_resid(uio)), uio);
		}
	}
	if (transfer->data != NULL) {
		IOFree(transfer->data, transfer->size);
	}
	return error;
}

static int
op_readlink(struct vnop_readlink_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = { 0 };

	if (!vnode_islnk(ap->a_vp)) {
		return EINVAL;
	}
	const struct apfs_fs *fs = enter_shared(node->volume);
	int error = leave_shared(node->volume,
	    apfs_read_link(fs, &node->volume->target, node->attributes.id, emit_data, &transfer));
	return send(&transfer, ap->a_uio, NULL, false, error);
}

static int
op_getxattr(struct vnop_getxattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = {
		.compressed = node->attributes.compressed,
		.show = (ap->a_options & XATTR_SHOWCOMPRESSION) != 0,
	};

	if (hidden(&transfer, ap->a_name, strlen(ap->a_name))) {
		return ENOATTR;
	}
	int error = read_xattr(node, ap->a_name, &transfer);
	return send(&transfer, ap->a_uio, ap->a_size, true, error);
}

static int
op_listxattr(struct vnop_listxattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = {
		.compressed = node->attributes.compressed,
		.show = (ap->a_options & XATTR_SHOWCOMPRESSION) != 0,
	};

	const struct apfs_fs *fs = enter_shared(node->volume);
	int error = leave_shared(node->volume,
	    apfs_xattrs(fs, &node->volume->target, node->attributes.id, emit_name, &transfer));
	return send(&transfer, ap->a_uio, ap->a_size, true, error);
}

static int
change_xattr(vnode_t vp, const char *name, const void *data, size_t len, uint64_t offset, bool part)
{
	struct node *node = vnode_fsnode(vp);
	struct apfs_target *target = &node->volume->target;
	uint64_t size = node->attributes.size;
	bool compressed = node->attributes.compressed;
	struct apfs_fs *fs = enter(node->volume);
	int error = part ?
	    apfs_write_xattr(fs, target, node->attributes.id, name, strlen(name), offset, data, len, apfs_now()) :
	    apfs_set_xattr(fs, target, node->attributes.id, name, strlen(name), data, len, apfs_now());
	if (error == 0) {
		error = refresh(node);
	}
	if (error == 0 && node->compress_later && data != NULL && strcmp(name, "com.apple.decmpfs") == 0) {
		struct apfs_changes changes = {
			.flags = node->attributes.flags | UF_COMPRESSED,
			.set = APFS_SET_FLAGS,
		};
		error = store_attributes(node, &changes);
	}
	leave(node->volume, 0);
	content_changed(vp, size, compressed);
	return error;
}

static int
op_setxattr(struct vnop_setxattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer old = { 0 };
	size_t offset = (size_t)uio_offset(ap->a_uio);
	size_t len = (size_t)uio_resid(ap->a_uio);
	bool part = offset != 0 || strcmp(ap->a_name, "com.apple.ResourceFork") == 0;
	int error = 0;

	if (!node->volume->writable) {
		return EROFS;
	}
	if (hidden(&old, ap->a_name, strlen(ap->a_name))) {
		return EPERM;
	}
	if (offset > MAX_XATTR || len > MAX_XATTR - offset) {
		return E2BIG;
	}
	if (ap->a_options & (XATTR_CREATE | XATTR_REPLACE)) {
		error = read_xattr(node, ap->a_name, &old);
		if (error == 0) {
			error = old.error;
		}
		if (error == 0 && (ap->a_options & XATTR_CREATE)) {
			error = EEXIST;
		}
		if (error == ENOATTR && !(ap->a_options & XATTR_REPLACE)) {
			error = 0;
		}
		if (old.data != NULL) {
			IOFree(old.data, old.size);
		}
	}
	char *data = error ? NULL : IOMalloc(len + 1);
	if (error == 0 && data == NULL) {
		error = ENOMEM;
	}
	if (error == 0) {
		error = len == 0 ? 0 : uiomove(data, (int)len, ap->a_uio);
	}
	if (error == 0) {
		error = change_xattr(ap->a_vp, ap->a_name, data, len, offset, part);
	}
	if (data != NULL) {
		IOFree(data, len + 1);
	}
	return error;
}

static int
op_removexattr(struct vnop_removexattr_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct transfer transfer = { 0 };

	if (!node->volume->writable) {
		return EROFS;
	}
	if (hidden(&transfer, ap->a_name, strlen(ap->a_name))) {
		return EPERM;
	}
	int error = change_xattr(ap->a_vp, ap->a_name, NULL, 0, 0, false);
	return error == ENOENT ? ENOATTR : error;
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
device_by_role(struct volume *volume, struct role_request *request)
{
	uint32_t index, dev;
	char name[32];
	if (volume->container == &volume->own) {
		return ENOTSUP;
	}
	int error = apfs_media_find(volume->container, request->role, volume->info.group, &index, &dev, name,
	    sizeof(name));
	if (error == 0) {
		snprintf(request->device, sizeof(request->device), "/dev/%s", name);
	}
	return error;
}

static int update_info(struct volume *volume);

static void
check_space(struct volume *volume)
{
	uint64_t free = volume->info.free;
	uint32_t old = volume->conditions;
	uint32_t now = free < volume->limits[VERY_LOW] ? old | VQ_VERYLOWDISK : old & ~VQ_VERYLOWDISK;
	if (free < volume->limits[LOW]) {
		now |= VQ_LOWDISK;
	}
	if (free < volume->limits[NEAR_LOW]) {
		now |= VQ_NEARLOWDISK;
	}
	if (free >= MAX(volume->limits[DESIRED], volume->limits[LOW])) {
		now = 0;
	}
	if (!volume->writable || now == old || !OSCompareAndSwap(old, now, &volume->conditions)) {
		return;
	}
	uint32_t event = now & ~old;
	fsid_t fsid = vfs_statfs(volume->mount)->f_fsid;
	vfs_event_signal(&fsid, event != 0 ? event : now != 0 ? VQ_UPDATE : VQ_UPDATE | VQ_DESIRED_DISK, 0);
}

static int
set_limit(struct volume *volume, enum limit limit, const void *data, vfs_context_t context)
{
	if (!vfs_context_issuser(context)) {
		return EPERM;
	}
	volume->limits[limit] = *(const uint32_t *)data;
	int error = update_info(volume);
	if (error == 0) {
		check_space(volume);
	}
	return error;
}

static int
swap_flags(struct node *node, struct fsioc_cas_bsdflags *swap)
{
	if (!node->volume->writable) {
		return EROFS;
	}
	enter(node->volume);
	struct apfs_changes changes = { .flags = swap->new_flags, .set = APFS_SET_FLAGS };
	int error = 0;
	swap->actual_flags = node->attributes.flags;
	if (swap->actual_flags == swap->expected_flags) {
		error = store_attributes(node, &changes);
	}
	return leave(node->volume, error);
}

static int
read_ahead(struct node *node, const struct radvisory *range)
{
	uint64_t start = (uint64_t)range->ra_offset - (uint64_t)range->ra_offset % CHUNK_SIZE;
	int error = 0;
	if (!vnode_isreg(node->vp)) {
		return EINVAL;
	}
	lck_rw_lock_shared(node->lock);
	uint64_t size = node->attributes.size;
	if ((uint64_t)range->ra_offset < size) {
		uint64_t end = MIN((uint64_t)range->ra_offset + (uint64_t)range->ra_count, size);
		end = MIN(end, start + MAX_AHEAD);
		for (; start < end && error == 0; start += CHUNK_SIZE) {
			error = fill_cache(node->vp, start, (uint32_t)round_page_64(MIN(CHUNK_SIZE, size - start)));
		}
	}
	lck_rw_unlock_shared(node->lock);
	return error;
}

static int
punch_hole(vnode_t vp, const fpunchhole_t *hole)
{
	struct node *node = vnode_fsnode(vp);
	struct volume *volume = node->volume;
	uint32_t block = volume->info.block_size;

	if (!volume->writable) {
		return EROFS;
	}
	if (!vnode_isreg(vp) || hole->fp_offset < 0 || hole->fp_length <= 0 || hole->fp_offset % block != 0 ||
	    hole->fp_length % block != 0 || hole->fp_offset > INT64_MAX - hole->fp_length) {
		return EINVAL;
	}
	uint64_t start = (uint64_t)hole->fp_offset, end = start + (uint64_t)hole->fp_length;
	lck_rw_lock_exclusive(node->lock);
	uint64_t last = MIN(end, node->attributes.size);
	int error = 0;
	if (start < last) {
		error = flush_node(vp);
		if (error == 0) {
			struct apfs_fs *fs = enter(volume);
			error = apfs_punch_hole(fs, &volume->target, node->attributes.id, start, end, apfs_now());
			if (error == 0) {
				error = refresh(node);
			}
			leave(volume, 0);
			drop_pages(vp, start, last);
		}
	}
	lck_rw_unlock_exclusive(node->lock);
	return error;
}

static int
op_ioctl(struct vnop_ioctl_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	switch (ap->a_command) {
	case IOC_GET_DEV_BY_ROLE:
		return device_by_role(node->volume, (struct role_request *)ap->a_data);
	case F_FULLFSYNC:
	case F_BARRIERFSYNC: {
		int err = flush_node(ap->a_vp);
		return err ? err : commit(node->volume, false);
	}
	case FSIOC_CAS_BSDFLAGS:
		return swap_flags(node, (struct fsioc_cas_bsdflags *)ap->a_data);
	case F_FREEZE_FS:
	case F_THAW_FS:
		return node->volume->writable ? ENOTSUP : 0;
	case F_RDADVISE:
		return read_ahead(node, (const struct radvisory *)ap->a_data);
	case F_SPECULATIVE_READ: {
		const fspecread_t *range = (const fspecread_t *)ap->a_data;
		if (range->fsr_offset < 0 || range->fsr_length < 0) {
			return EINVAL;
		}
		struct radvisory advice = {
			.ra_offset = range->fsr_offset,
			.ra_count = (int)MIN(range->fsr_length, MAX_AHEAD),
		};
		return read_ahead(node, &advice);
	}
	case F_PUNCHHOLE:
		return punch_hole(ap->a_vp, (const fpunchhole_t *)ap->a_data);
	case FSIOC_GET_GRAFT_INFO:
		bzero(ap->a_data, offsetof(fsioc_get_graft_info_t, ggi_buffer));
		return 0;
	case IOC_SET_VERY_LOW:
		return set_limit(node->volume, VERY_LOW, ap->a_data, ap->a_context);
	case IOC_SET_LOW:
		return set_limit(node->volume, LOW, ap->a_data, ap->a_context);
	case IOC_SET_NEAR_LOW:
		return set_limit(node->volume, NEAR_LOW, ap->a_data, ap->a_context);
	case IOC_SET_DESIRED:
		return set_limit(node->volume, DESIRED, ap->a_data, ap->a_context);
	case IOC_GET_VERY_LOW:
		*(uint32_t *)ap->a_data = node->volume->limits[VERY_LOW];
		return 0;
	case IOC_GET_LOW:
		*(uint32_t *)ap->a_data = node->volume->limits[LOW];
		return 0;
	case IOC_GET_NEAR_LOW:
		*(uint32_t *)ap->a_data = node->volume->limits[NEAR_LOW];
		return 0;
	case IOC_GET_DESIRED:
		*(uint32_t *)ap->a_data = node->volume->limits[DESIRED];
		return 0;
	default:
		printf("apfs: unsupported ioctl 0x%lx\n", (unsigned long)ap->a_command);
		return ENOTTY;
	}
}

static int
op_reclaim(struct vnop_reclaim_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);

	if (!node->orphan && !node->gone && node->pending_size != 0) {
		int error = flush_node(ap->a_vp);
		if (error) {
			printf("apfs: data of file %llu was lost: error %d\n", node->attributes.id, error);
		}
	}
	finish_orphan(node);
	lck_mtx_lock(nodes_lock);
	unlink_node(node);
	lck_mtx_unlock(nodes_lock);
	vnode_removefsref(ap->a_vp);
	vnode_clearfsnode(ap->a_vp);
	free_node(node);
	return 0;
}

struct search {
	const char *name;
	size_t len;
	uint64_t id;
};

static bool
match_snapshot(void *context, const char *name, size_t len, uint64_t id, __unused uint8_t kind, __unused uint64_t next)
{
	struct search *search = context;
	if (len != search->len || memcmp(name, search->name, len) != 0) {
		return true;
	}
	search->id = id;
	return false;
}

static int
find_snapshot(struct volume *volume, const char *name, size_t len, uint64_t *id)
{
	struct search search = { name, len, 0 };
	const struct apfs_fs *fs = enter_shared(volume);
	int error = leave_shared(volume, apfs_snapshots(fs, &volume->target, match_snapshot, &search));
	*id = search.id;
	return error == 0 && search.id == 0 ? ENOENT : error;
}

static int
op_snapshot_lookup(struct vnop_lookup_args *ap)
{
	struct volume *volume = ((struct node *)vnode_fsnode(ap->a_dvp))->volume;
	struct componentname *name = ap->a_cnp;
	uint64_t id;

	*ap->a_vpp = NULLVP;
	name->cn_flags &= ~MAKEENTRY;
	if (name->cn_flags & ISDOTDOT) {
		return get_vnode(volume, vnode_mount(ap->a_dvp), ROOT_ID, NULLVP, NULL, ap->a_vpp);
	}
	if (name->cn_namelen == 1 && name->cn_nameptr[0] == '.') {
		*ap->a_vpp = ap->a_dvp;
		return vnode_get(ap->a_dvp);
	}
	int error = find_snapshot(volume, name->cn_nameptr, (size_t)name->cn_namelen, &id);
	if (error == ENOENT && (name->cn_flags & ISLASTCN) && name->cn_nameiop == CREATE) {
		return EJUSTRETURN;
	}
	return error ? error : get_vnode(volume, vnode_mount(ap->a_dvp), SNAPSHOT_ID | id, ap->a_dvp, name, ap->a_vpp);
}

static int fs_sync(mount_t mp, int wait, vfs_context_t context);

static int
op_snapshot_create(struct vnop_create_args *ap)
{
	struct volume *volume = ((struct node *)vnode_fsnode(ap->a_dvp))->volume;
	struct componentname *name = ap->a_cnp;
	uint64_t id;

	if (!volume->writable) {
		return EROFS;
	}
	int error = fs_sync(vnode_mount(ap->a_dvp), MNT_WAIT, ap->a_context);
	if (error) {
		return error;
	}
	struct apfs_fs *fs = enter(volume);
	error = leave(volume, apfs_create_snapshot(fs, &volume->target, name->cn_nameptr, (size_t)name->cn_namelen,
	    apfs_now()));
	if (error == 0) {
		error = find_snapshot(volume, name->cn_nameptr, (size_t)name->cn_namelen, &id);
	}
	if (error == 0) {
		VATTR_SET_SUPPORTED(ap->a_vap, va_mode);
		VATTR_SET_SUPPORTED(ap->a_vap, va_type);
		error = get_vnode(volume, vnode_mount(ap->a_dvp), SNAPSHOT_ID | id, ap->a_dvp, name, ap->a_vpp);
	}
	return error;
}

static int
op_snapshot_remove(struct vnop_remove_args *ap)
{
	struct node *node = vnode_fsnode(ap->a_vp);
	struct volume *volume = node->volume;
	bool mounted = false;

	if (!volume->writable) {
		return EROFS;
	}
	lck_mtx_lock(nodes_lock);
	for (struct volume *other = volumes; other != NULL; other = other->next) {
		mounted |= other->container == volume->container && other->target.index == volume->target.index &&
		    (SNAPSHOT_ID | other->target.snapshot) == node->attributes.id;
	}
	lck_mtx_unlock(nodes_lock);
	if (mounted) {
		return EBUSY;
	}
	struct apfs_fs *fs = enter(volume);
	int error = leave(volume, apfs_delete_snapshot(fs, &volume->target, ap->a_cnp->cn_nameptr,
	    (size_t)ap->a_cnp->cn_namelen, apfs_now()));
	if (error == 0) {
		vnode_recycle(ap->a_vp);
	}
	return error;
}

struct skipping {
	struct listing listing;
	uint64_t skip;
};

static bool
emit_snapshot(void *context, const char *name, size_t len, uint64_t id, uint8_t kind, uint64_t next)
{
	struct skipping *skipping = context;
	return next <= skipping->skip || emit_entry(&skipping->listing, name, len, id, kind, next);
}

static int
op_snapshot_readdir(struct vnop_readdir_args *ap)
{
	struct volume *volume = ((struct node *)vnode_fsnode(ap->a_vp))->volume;
	struct skipping skipping;

	int error = start_listing(&skipping.listing, ap, SNAPSHOTS_ID, ROOT_ID);
	if (error == 0 && !skipping.listing.full) {
		skipping.skip = skipping.listing.position - DOT_ENTRIES;
		const struct apfs_fs *fs = enter_shared(volume);
		error = leave_shared(volume, apfs_snapshots(fs, &volume->target, emit_snapshot, &skipping));
	}
	return finish_listing(&skipping.listing, ap, error);
}

#define OP(name, function) { &name, (int (*)(void *))function }

static const struct vnodeopv_entry_desc vnode_entries[] = {
	{ &vnop_default_desc, (int (*)(void *))(void (*)(void))vn_default_error },
	OP(vnop_lookup_desc, op_lookup),
	OP(vnop_open_desc, op_open),
	OP(vnop_close_desc, op_success),
	OP(vnop_getattr_desc, op_getattr),
	OP(vnop_setattr_desc, op_setattr),
	OP(vnop_create_desc, op_create),
	OP(vnop_mknod_desc, op_mknod),
	OP(vnop_mkdir_desc, op_mkdir),
	OP(vnop_symlink_desc, op_symlink),
	OP(vnop_remove_desc, op_remove),
	OP(vnop_rmdir_desc, op_rmdir),
	OP(vnop_link_desc, op_link),
	OP(vnop_rename_desc, op_rename),
	OP(vnop_renamex_desc, op_renamex),
	OP(vnop_clonefile_desc, op_clonefile),
	OP(vnop_read_desc, op_read),
	OP(vnop_write_desc, op_write),
	OP(vnop_ioctl_desc, op_ioctl),
	OP(vnop_mmap_desc, op_mmap),
	OP(vnop_mnomap_desc, op_mnomap),
	OP(vnop_fsync_desc, op_fsync),
	OP(vnop_readdir_desc, op_readdir),
	OP(vnop_readlink_desc, op_readlink),
	OP(vnop_inactive_desc, op_inactive),
	OP(vnop_reclaim_desc, op_reclaim),
	OP(vnop_pathconf_desc, op_pathconf),
	OP(vnop_pagein_desc, op_pagein),
	OP(vnop_pageout_desc, op_pageout),
	OP(vnop_getxattr_desc, op_getxattr),
	OP(vnop_listxattr_desc, op_listxattr),
	OP(vnop_setxattr_desc, op_setxattr),
	OP(vnop_removexattr_desc, op_removexattr),
	{ NULL, NULL },
};

static const struct vnodeopv_desc vnode_table = { &vnode_ops, vnode_entries };

static const struct vnodeopv_entry_desc snapshot_entries[] = {
	{ &vnop_default_desc, (int (*)(void *))(void (*)(void))vn_default_error },
	OP(vnop_lookup_desc, op_snapshot_lookup),
	OP(vnop_create_desc, op_snapshot_create),
	OP(vnop_remove_desc, op_snapshot_remove),
	OP(vnop_readdir_desc, op_snapshot_readdir),
	OP(vnop_open_desc, op_success),
	OP(vnop_close_desc, op_success),
	OP(vnop_getattr_desc, op_getattr),
	OP(vnop_inactive_desc, op_success),
	OP(vnop_reclaim_desc, op_reclaim),
	OP(vnop_pathconf_desc, op_pathconf),
	{ NULL, NULL },
};

static const struct vnodeopv_entry_desc fifo_entries[] = {
	{ &vnop_default_desc, (int (*)(void *))(void (*)(void))vn_default_error },
	OP(vnop_open_desc, fifo_open),
	OP(vnop_close_desc, fifo_close),
	OP(vnop_read_desc, fifo_read),
	OP(vnop_write_desc, fifo_write),
	OP(vnop_ioctl_desc, fifo_ioctl),
	OP(vnop_select_desc, fifo_select),
	OP(vnop_getattr_desc, op_getattr),
	OP(vnop_setattr_desc, op_setattr),
	OP(vnop_remove_desc, op_remove),
	OP(vnop_link_desc, op_link),
	OP(vnop_rename_desc, op_rename),
	OP(vnop_renamex_desc, op_renamex),
	OP(vnop_fsync_desc, op_fsync),
	OP(vnop_inactive_desc, op_inactive),
	OP(vnop_reclaim_desc, op_reclaim),
	OP(vnop_pathconf_desc, op_pathconf),
	OP(vnop_getxattr_desc, op_getxattr),
	OP(vnop_listxattr_desc, op_listxattr),
	OP(vnop_setxattr_desc, op_setxattr),
	OP(vnop_removexattr_desc, op_removexattr),
	{ NULL, NULL },
};

static const struct vnodeopv_entry_desc device_entries[] = {
	{ &vnop_default_desc, (int (*)(void *))(void (*)(void))vn_default_error },
	OP(vnop_open_desc, spec_open),
	OP(vnop_close_desc, spec_close),
	OP(vnop_read_desc, spec_read),
	OP(vnop_write_desc, spec_write),
	OP(vnop_ioctl_desc, spec_ioctl),
	OP(vnop_select_desc, spec_select),
	OP(vnop_strategy_desc, spec_strategy),
	OP(vnop_getattr_desc, op_getattr),
	OP(vnop_setattr_desc, op_setattr),
	OP(vnop_remove_desc, op_remove),
	OP(vnop_link_desc, op_link),
	OP(vnop_rename_desc, op_rename),
	OP(vnop_renamex_desc, op_renamex),
	OP(vnop_fsync_desc, op_fsync),
	OP(vnop_inactive_desc, op_inactive),
	OP(vnop_reclaim_desc, op_reclaim),
	OP(vnop_pathconf_desc, op_pathconf),
	OP(vnop_getxattr_desc, op_getxattr),
	OP(vnop_listxattr_desc, op_listxattr),
	OP(vnop_setxattr_desc, op_setxattr),
	OP(vnop_removexattr_desc, op_removexattr),
	{ NULL, NULL },
};

static const struct vnodeopv_desc fifo_table = { &fifo_ops, fifo_entries };
static const struct vnodeopv_desc device_table = { &device_ops, device_entries };
static const struct vnodeopv_desc snapshot_table = { &snapshot_ops, snapshot_entries };

static int
open_device(struct volume *volume, vfs_context_t context)
{
	int error = VNOP_IOCTL(volume->device, DKIOCGETBLOCKSIZE, (caddr_t)&volume->device_block, 0, context);
	if (error == 0 && (volume->device_block == 0 || META_SIZE % volume->device_block != 0)) {
		error = EINVAL;
	}
	if (error) {
		return error;
	}
	volume->disk = (struct apfs_device){ read_device, write_nothing, flush_nothing, NULL };
	volume->own.lock = lck_rw_alloc_init(lock_group, LCK_ATTR_NULL);
	error = apfs_open(&volume->disk, false, &volume->own.fs);
	if (error) {
		lck_rw_free(volume->own.lock, lock_group);
		return error;
	}
	volume->container = &volume->own;
	volume->target.index = apfs_default_volume(volume->own.fs);
	PE_parse_boot_argn("apfs-volume", &volume->target.index, sizeof(volume->target.index));
	return 0;
}

bool
apfs_is_mounted(const struct apfs_container *container, uint32_t index)
{
	lck_mtx_lock(nodes_lock);
	struct volume *volume = volumes;
	while (volume != NULL && (volume->container != container || volume->target.index != index)) {
		volume = volume->next;
	}
	lck_mtx_unlock(nodes_lock);
	return volume != NULL;
}

static void
lock_volume(struct volume *volume)
{
	if (!volume->info.encrypted || volume->container == &volume->own ||
	    apfs_is_mounted(volume->container, volume->target.index)) {
		return;
	}
	struct apfs_fs *fs = enter(volume);
	int error = leave(volume, apfs_lock(fs, volume->target.index));
	if (error == 0) {
		apfs_media_set_locked(volume->container, volume->target.index, true);
	}
}

static void
close_volume(struct volume *volume)
{
	if (volume->container == &volume->own) {
		apfs_close(volume->own.fs);
		lck_rw_free(volume->own.lock, lock_group);
	} else if (volume->container != NULL) {
		apfs_media_release(volume->container);
	}
	IOFree(volume, sizeof(*volume));
}

static int
update_info(struct volume *volume)
{
	struct apfs_fs *fs = enter(volume);
	return leave(volume, apfs_volume_info(fs, &volume->target, &volume->info));
}

static int
check_volume(struct volume *volume)
{
	const struct apfs_fs *fs = enter_shared(volume);
	return leave_shared(volume, apfs_volume_check(fs, &volume->target));
}

struct unlock_args {
	char magic[8];
	user_addr_t secret;
	uint64_t len;
};

static int
unlock_volume(struct volume *volume, user_addr_t data)
{
	struct unlock_args args;
	char secret[MAX_SECRET];

	if (data == USER_ADDR_NULL || copyin(data, &args, sizeof(args)) != 0 ||
	    memcmp(args.magic, "OXNUPASS", sizeof(args.magic)) != 0) {
		return ENEEDAUTH;
	}
	if (args.len > sizeof(secret)) {
		return EINVAL;
	}
	int error = copyin(args.secret, secret, (size_t)args.len);
	if (error == 0) {
		struct apfs_fs *fs = enter(volume);
		error = leave(volume, apfs_unlock(fs, volume->target.index, secret, (size_t)args.len));
		if (error == 0 && volume->container != &volume->own) {
			apfs_media_set_locked(volume->container, volume->target.index, false);
		}
	}
	memset_s(secret, sizeof(secret), 0, sizeof(secret));
	return error;
}

static int
start_writing(struct volume *volume)
{
	if (!volume->info.writable) {
		return EROFS;
	}
	struct apfs_fs *fs = enter(volume);
	int error = apfs_finish_revert(fs, &volume->target, apfs_now());
	if (error == 0) {
		error = apfs_reclaim_all(fs, &volume->target, apfs_now());
	}
	leave(volume, 0);
	volume->writable = error == 0;
	return error != 0 ? error : update_info(volume);
}

static void
publish_volume(struct volume *volume, mount_t mp, int32_t fsid)
{
	struct vfsstatfs *stat = vfs_statfs(mp);
	stat->f_fsid.val[0] = fsid;
	stat->f_fsid.val[1] = vfs_typenum(mp);
	stat->f_bsize = volume->info.block_size;
	stat->f_iosize = CHUNK_SIZE;
	stat->f_blocks = volume->info.blocks;
	stat->f_bfree = volume->info.free;
	stat->f_bavail = volume->info.free;
	stat->f_files = volume->info.files + volume->info.directories + volume->info.free;
	volume->fsid = (uint32_t)fsid;
	volume->mount = mp;
	vfs_setfsprivate(mp, volume);
	vfs_setflags(mp, MNT_LOCAL | MNT_JOURNALED);
	vfs_setlocklocal(mp);
	lck_mtx_lock(nodes_lock);
	volume->next = volumes;
	volumes = volume;
	lck_mtx_unlock(nodes_lock);
	printf("apfs: mounted volume %u \"%s\" %s\n", volume->info.index, volume->info.name,
	    volume->target.snapshot != 0 ? "at a snapshot" : volume->writable ? "for writing" : "read-only");
}

static void
withdraw_volume(struct volume *volume)
{
	lck_mtx_lock(nodes_lock);
	struct volume **link = &volumes;
	while (*link != NULL && *link != volume) {
		link = &(*link)->next;
	}
	if (*link == volume) {
		*link = volume->next;
	}
	lck_mtx_unlock(nodes_lock);
}

static int
mount_related(mount_t mp, struct volume *from, struct apfs_target target, int32_t fsid, bool writable)
{
	if (from->container == &from->own) {
		return ENOTSUP;
	}
	struct volume *volume = IOMalloc(sizeof(*volume));
	if (volume == NULL) {
		return ENOMEM;
	}
	bzero(volume, sizeof(*volume));
	volume->container = from->container;
	volume->target = target;
	apfs_media_hold(volume->container);
	int error = update_info(volume);
	if (error == 0) {
		error = check_volume(volume);
	}
	if (error == 0 && (!writable || start_writing(volume) != 0)) {
		vfs_setflags(mp, MNT_RDONLY);
	}
	if (error) {
		close_volume(volume);
		return error;
	}
	publish_volume(volume, mp, fsid);
	return 0;
}

static int
mount_snapshot(mount_t mp, const struct fs_snapshot_mount_args *args)
{
	struct volume *from = vfs_fsprivate(args->sm_mp);
	struct componentname *name = args->sm_cnp;
	struct apfs_target target = { .index = from->target.index };

	int error = find_snapshot(from, name->cn_nameptr, (size_t)name->cn_namelen, &target.snapshot);
	if (error) {
		return error;
	}
	vfs_getnewfsid(mp);
	struct vfsstatfs *stat = vfs_statfs(mp);
	error = mount_related(mp, from, target, stat->f_fsid.val[0], false);
	if (error == 0) {
		snprintf(stat->f_mntfromname, sizeof(stat->f_mntfromname), "%.*s@%s", name->cn_namelen,
		    name->cn_nameptr, vfs_statfs(args->sm_mp)->f_mntfromname);
	}
	return error;
}

static int
hold_role_device(const char *path, int flags, vnode_t *out)
{
	vfs_context_t context = vfs_context_kernel();
	int error = vnode_lookup(path, 0, out, context);
	if (error) {
		return error;
	}
	error = vnode_ref(*out);
	if (error == 0) {
		error = VNOP_OPEN(*out, flags, context);
		if (error) {
			vnode_rele(*out);
		}
	}
	vnode_put(*out);
	return error;
}

static int
mount_role(mount_t mp, const fs_role_mount_args_t *args)
{
	struct volume *from = vfs_fsprivate(args->root_mp);
	const uint32_t known = VFS_DATA_ROLE | VFS_VM_ROLE | VFS_PREBOOT_ROLE | VFS_RECOVERY_ROLE;
	uint16_t role = (args->mount_role & ~known) == 0 ? (uint16_t)args->mount_role : 0;
	struct apfs_target target = { 0 };
	char name[32], path[40];
	uint32_t dev;
	vnode_t device;

	if (role == 0 || from->container == &from->own) {
		return ENOTSUP;
	}
	int error = apfs_media_find(from->container, role, from->info.group, &target.index, &dev, name, sizeof(name));
	if (error) {
		return error;
	}
	snprintf(path, sizeof(path), "/dev/%s", name);
	int flags = vfs_isrdonly(mp) ? FREAD : FREAD | FWRITE;
	error = hold_role_device(path, flags, &device);
	if (error) {
		return error;
	}
	error = mount_related(mp, from, target, (int32_t)dev, !vfs_isrdonly(mp));
	if (error) {
		VNOP_CLOSE(device, flags, vfs_context_kernel());
		vnode_rele(device);
		return error;
	}
	strlcpy(vfs_statfs(mp)->f_mntfromname, path, sizeof(vfs_statfs(mp)->f_mntfromname));
	return 0;
}

static int push_vnodes(mount_t mp);

static int
point_to_snapshot(mount_t mp, const struct componentname *name, bool revert)
{
	struct volume *volume = vfs_fsprivate(mp);
	size_t len = strnlen(name->cn_nameptr, (size_t)name->cn_namelen);
	if (!volume->writable) {
		return EROFS;
	}
	struct apfs_fs *fs = enter(volume);
	return leave(volume, (revert ? apfs_request_revert : apfs_set_root_snapshot)(fs, &volume->target,
	    name->cn_nameptr, len, apfs_now()));
}

static int
fs_ioctl(mount_t mp, u_long command, caddr_t data, __unused int flags, __unused vfs_context_t context)
{
	switch (command) {
	case VFSIOC_MOUNT_SNAPSHOT:
		return mount_snapshot(mp, (const struct fs_snapshot_mount_args *)data);
	case VFSIOC_REVERT_SNAPSHOT:
		return point_to_snapshot(mp, ((const struct fs_snapshot_revert_args *)data)->sr_cnp, true);
	case VFSIOC_ROOT_SNAPSHOT:
		return point_to_snapshot(mp, ((const struct fs_snapshot_root_args *)data)->sr_cnp, false);
	case VFSIOC_MOUNT_BYROLE:
		return mount_role(mp, (const fs_role_mount_args_t *)data);
	default:
		return ENOTSUP;
	}
}

static int
fs_mount(mount_t mp, vnode_t device, user_addr_t data, vfs_context_t context)
{
	struct volume *volume;
	if (vfs_isupdate(mp)) {
		volume = vfs_fsprivate(mp);
		if (vfs_iswriteupgrade(mp)) {
			return start_writing(volume);
		}
		if (vfs_isrdonly(mp) && volume->writable) {
			int lost = push_vnodes(mp);
			int error = commit(volume, true);
			volume->writable = false;
			return error != 0 ? error : lost;
		}
		return 0;
	}
	if (device == NULLVP) {
		return EINVAL;
	}
	volume = IOMalloc(sizeof(*volume));
	if (volume == NULL) {
		return ENOMEM;
	}
	bzero(volume, sizeof(*volume));
	volume->device = device;
	dev_t dev = vnode_specrdev(device);
	volume->container = apfs_media_retain((uint32_t)dev, &volume->target.index);
	int error = volume->container != NULL ? 0 : open_device(volume, context);
	if (error == 0) {
		error = update_info(volume);
	}
	if (error == 0) {
		error = check_volume(volume);
	}
	if (error == ENEEDAUTH) {
		error = unlock_volume(volume, data);
	}
	if (error == 0 && (vfs_flags(mp) & MNT_ROOTFS) && volume->info.root_snapshot != 0) {
		volume->target.snapshot = volume->info.root_snapshot;
		vfs_setflags(mp, MNT_RDONLY);
	}
	if (error == 0) {
		error = update_info(volume);
	}
	if (error == 0 && !vfs_isrdonly(mp) && start_writing(volume) != 0) {
		vfs_setflags(mp, MNT_RDONLY);
	}
	if (error) {
		close_volume(volume);
		return error;
	}

	publish_volume(volume, mp, (int32_t)dev);
	char name[32];
	if ((vfs_flags(mp) & MNT_ROOTFS) && volume->container != &volume->own &&
	    apfs_media_name(volume->container, volume->target.index, name, sizeof(name))) {
		struct vfsstatfs *stat = vfs_statfs(mp);
		snprintf(stat->f_mntfromname, sizeof(stat->f_mntfromname), "/dev/%s", name);
	}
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
	if (volume->writable) {
		int lost = push_vnodes(mp);
		if (lost && !(flags & MNT_FORCE)) {
			return lost;
		}
	}
	withdraw_volume(volume);
	drop_firmlinks(volume);
	int error = vflush(mp, NULLVP, (flags & MNT_FORCE) ? FORCECLOSE : 0);
	if (error) {
		goto busy;
	}
	error = commit(volume, true);
	if (error && !(flags & MNT_FORCE)) {
		goto busy;
	}
	vfs_setfsprivate(mp, NULL);
	lock_volume(volume);
	close_volume(volume);
	return 0;
busy:
	lck_mtx_lock(nodes_lock);
	volume->next = volumes;
	volumes = volume;
	lck_mtx_unlock(nodes_lock);
	return error;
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
fs_vget_snapdir(mount_t mp, vnode_t *out, vfs_context_t context)
{
	return fs_vget(mp, SNAPSHOTS_ID, out, context);
}

static int
fs_getattr(mount_t mp, struct vfs_attr *fa, __unused vfs_context_t context)
{
	struct volume *volume = vfs_fsprivate(mp);
	struct apfs_info *info = &volume->info;

	if (update_info(volume) == 0) {
		check_space(volume);
	}
	VFSATTR_RETURN(fa, f_objcount, info->files + info->directories);
	VFSATTR_RETURN(fa, f_filecount, info->files);
	VFSATTR_RETURN(fa, f_dircount, info->directories);
	VFSATTR_RETURN(fa, f_maxobjcount, UINT64_MAX);
	VFSATTR_RETURN(fa, f_bsize, info->block_size);
	VFSATTR_RETURN(fa, f_iosize, CHUNK_SIZE);
	VFSATTR_RETURN(fa, f_blocks, info->blocks);
	VFSATTR_RETURN(fa, f_bfree, info->free);
	VFSATTR_RETURN(fa, f_bavail, info->free);
	VFSATTR_RETURN(fa, f_bused, info->used);
	VFSATTR_RETURN(fa, f_files, info->files + info->directories + info->free);
	VFSATTR_RETURN(fa, f_ffree, info->free);
	VFSATTR_RETURN(fa, f_fssubtype, info->case_insensitive ? 0 : 1);
	if (VFSATTR_IS_ACTIVE(fa, f_capabilities)) {
		uint32_t format = VOL_CAP_FMT_PERSISTENTOBJECTIDS | VOL_CAP_FMT_SYMBOLICLINKS | VOL_CAP_FMT_HARDLINKS |
		    VOL_CAP_FMT_SPARSE_FILES | VOL_CAP_FMT_CASE_PRESERVING | VOL_CAP_FMT_FAST_STATFS |
		    VOL_CAP_FMT_2TB_FILESIZE | VOL_CAP_FMT_HIDDEN_FILES | VOL_CAP_FMT_DECMPFS_COMPRESSION |
		    VOL_CAP_FMT_64BIT_OBJECT_IDS | VOL_CAP_FMT_SHARED_SPACE;
		if (!uuid_is_null(info->group)) {
			format |= VOL_CAP_FMT_VOL_GROUPS;
		}
		if (info->sealed) {
			format |= VOL_CAP_FMT_SEALED;
		}
		if (!info->case_insensitive) {
			format |= VOL_CAP_FMT_CASE_SENSITIVE;
		}
		bzero(&fa->f_capabilities, sizeof(fa->f_capabilities));
		fa->f_capabilities.capabilities[VOL_CAPABILITIES_FORMAT] = format;
		fa->f_capabilities.valid[VOL_CAPABILITIES_FORMAT] = format | VOL_CAP_FMT_CASE_SENSITIVE |
		    VOL_CAP_FMT_VOL_GROUPS | VOL_CAP_FMT_SEALED;
		fa->f_capabilities.capabilities[VOL_CAPABILITIES_INTERFACES] = VOL_CAP_INT_EXTENDED_ATTR | VOL_CAP_INT_SNAPSHOT |
		    VOL_CAP_INT_CLONE | VOL_CAP_INT_RENAME_SWAP | VOL_CAP_INT_RENAME_EXCL;
		fa->f_capabilities.valid[VOL_CAPABILITIES_INTERFACES] = VOL_CAP_INT_EXTENDED_ATTR | VOL_CAP_INT_SNAPSHOT |
		    VOL_CAP_INT_CLONE | VOL_CAP_INT_RENAME_SWAP | VOL_CAP_INT_RENAME_EXCL;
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
push_vnode(vnode_t vp, void *context)
{
	struct node *node = vnode_fsnode(vp);
	int *first = context;
	if (vnode_isreg(vp) && node != NULL) {
		int error = flush_node(vp);
		if (error && *first == 0) {
			*first = error;
		}
	}
	return VNODE_RETURNED;
}

static int
push_vnodes(mount_t mp)
{
	struct volume *volume = vfs_fsprivate(mp);
	int error = 0;
	vnode_iterate(mp, 0, push_vnode, &error);
	if (error == 0) {
		__c11_atomic_store(&volume->pending_blocks, 0, __ATOMIC_RELAXED);
	}
	return error;
}

static int
fs_sync(mount_t mp, __unused int wait, __unused vfs_context_t context)
{
	struct volume *volume = vfs_fsprivate(mp);
	if (!volume->writable) {
		return 0;
	}
	int lost = push_vnodes(mp);
	int error = commit(volume, false);
	if (error == 0) {
		error = lost;
	}
	if (error == 0 && update_info(volume) == 0) {
		check_space(volume);
	}
	return error;
}

static int
fs_init(__unused struct vfsconf *config)
{
	return 0;
}

static int
fs_sysctl(int *name, __unused u_int count, user_addr_t old, __unused size_t *old_size, __unused user_addr_t new,
    __unused size_t new_size, vfs_context_t context)
{
	struct sysctl_req *request = (struct sysctl_req *)old;
	union union_vfsidctl id;
	struct vfsquery query = {0};

	if (name[0] != VFS_CTL_QUERY || request == NULL) {
		return ENOTSUP;
	}
	bool wide = proc_is64bit(vfs_context_proc(context));
	int error = SYSCTL_IN(request, &id, wide ? sizeof(id.vc64) : sizeof(id.vc32));
	if (error) {
		return error;
	}
	mount_t mp = vfs_getvfs(&id.vc32.vc_fsid);
	if (mp == NULL) {
		return ENOENT;
	}
	query.vq_flags = ((struct volume *)vfs_fsprivate(mp))->conditions;
	return SYSCTL_OUT(request, &query, sizeof(query));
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
	.vfs_ioctl = fs_ioctl,
	.vfs_sysctl = fs_sysctl,
	.vfs_vget_snapdir = fs_vget_snapdir,
};

int
apfs_register(void)
{
	const struct vnodeopv_desc *tables[] = { &vnode_table, &snapshot_table, &fifo_table, &device_table };
	struct vfs_fsentry entry = {
		.vfe_vfsops = &fs_ops,
		.vfe_vopcnt = 4,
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
