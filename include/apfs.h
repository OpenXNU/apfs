#ifndef APFS_H
#define APFS_H

#include <stddef.h>
#include <stdint.h>

#define APFS_MAX_VOLUMES 100
#define APFS_NAME_MAX 1023
#define APFS_ROOT_INO 2
#define APFS_FLAG_COMPRESSED 0x20

enum apfs_error {
	APFS_OK = 0,
	APFS_EIO = -1,
	APFS_ENOMEM = -2,
	APFS_ECORRUPT = -3,
	APFS_ENOTSUP = -4,
	APFS_ENOENT = -5,
	APFS_EINVAL = -6,
	APFS_ENOTDIR = -7,
	APFS_ERANGE = -8,
};

struct apfs_io {
	void *ctx;
	int (*read)(void *ctx, uint64_t offset, void *buf, size_t len);
	void *(*alloc)(void *ctx, size_t len);
	void (*free)(void *ctx, void *ptr, size_t len);
};

struct apfs_container {
	struct apfs_io io;
	uint32_t block_size;
	uint64_t block_count;
	uint64_t xid;
	uint64_t omap_root;
	uint32_t volume_count;
	uint64_t volume_oid[APFS_MAX_VOLUMES];
	uint8_t uuid[16];
};

struct apfs_volume {
	struct apfs_container *container;
	uint64_t xid;
	uint64_t omap_root;
	uint64_t root_tree;
	uint64_t snap_tree;
	uint64_t extent_tree;
	uint64_t features;
	uint64_t incompatible;
	uint64_t flags;
	uint64_t files;
	uint64_t directories;
	uint64_t snapshots;
	uint16_t role;
	uint8_t root_physical;
	uint8_t snap_physical;
	uint8_t uuid[16];
	uint8_t group_uuid[16];
	char name[257];
};

struct apfs_inode {
	uint64_t ino;
	uint64_t parent;
	uint64_t stream;
	uint64_t size;
	uint64_t create_time;
	uint64_t mod_time;
	uint64_t change_time;
	uint64_t access_time;
	uint32_t links;
	uint32_t bsd_flags;
	uint32_t uid;
	uint32_t gid;
	uint32_t rdev;
	uint16_t mode;
};

struct apfs_dirent {
	uint64_t ino;
	uint16_t type;
	uint16_t name_len;
	char name[APFS_NAME_MAX + 1];
};

struct apfs_snapshot {
	uint64_t xid;
	uint64_t superblock;
	uint64_t create_time;
	char name[APFS_NAME_MAX + 1];
};

typedef int (*apfs_dirent_fn)(void *arg, const struct apfs_dirent *entry);
typedef int (*apfs_snapshot_fn)(void *arg, const struct apfs_snapshot *snap);
typedef int (*apfs_name_fn)(void *arg, const char *name, size_t len);

int apfs_container_open(struct apfs_container *c, const struct apfs_io *io);
int apfs_volume_open(struct apfs_volume *v, struct apfs_container *c, uint32_t index);
int apfs_volume_sealed(const struct apfs_volume *v);
int apfs_volume_supported(const struct apfs_volume *v);
int apfs_snapshot_list(struct apfs_volume *v, apfs_snapshot_fn fn, void *arg);
int apfs_snapshot_open(struct apfs_volume *out, struct apfs_volume *live, const char *name);

int apfs_inode_get(struct apfs_volume *v, uint64_t ino, struct apfs_inode *out);
int apfs_dir_list(struct apfs_volume *v, uint64_t ino, apfs_dirent_fn fn, void *arg);
int apfs_dir_lookup(struct apfs_volume *v, uint64_t dir, const char *name, size_t len,
    struct apfs_dirent *out);
int apfs_path_lookup(struct apfs_volume *v, const char *path, uint64_t *ino);
int apfs_file_read(struct apfs_volume *v, const struct apfs_inode *inode, uint64_t offset,
    void *buf, size_t len, size_t *done);
int apfs_xattr_list(struct apfs_volume *v, uint64_t ino, apfs_name_fn fn, void *arg);
int apfs_xattr_read(struct apfs_volume *v, uint64_t ino, const char *name, uint64_t offset,
    void *buf, size_t len, size_t *done, uint64_t *size);

const char *apfs_strerror(int error);

#endif
