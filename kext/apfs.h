#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct apfs_mount;
struct apfs_inode;

struct apfs_device {
	int (*read)(struct apfs_device *device, uint64_t offset, void *buf, size_t len);
};

struct apfs_info {
	uint64_t blocks;
	uint64_t used;
	uint64_t files;
	uint64_t directories;
	uint32_t block_size;
	uint32_t index;
	uint16_t role;
	bool case_insensitive;
	bool sealed;
	bool encrypted;
	uint8_t uuid[16];
	uint8_t group[16];
	uint8_t container[16];
	char name[256];
};

struct apfs_attributes {
	uint64_t id;
	uint64_t parent;
	uint64_t size;
	uint64_t created;
	uint64_t modified;
	uint64_t changed;
	uint64_t accessed;
	uint32_t links;
	uint32_t flags;
	uint32_t uid;
	uint32_t gid;
	uint32_t device;
	uint16_t mode;
	bool compressed;
};

typedef bool apfs_entry_fn(void *context, const char *name, size_t len, uint64_t id, uint8_t kind);
typedef bool apfs_name_fn(void *context, const char *name, size_t len);

typedef void apfs_volume_fn(void *context, const struct apfs_info *info);

int apfs_scan(struct apfs_device *device, struct apfs_info *info, apfs_volume_fn *callback, void *context);
int apfs_open(struct apfs_device *device, int index, struct apfs_info *info, struct apfs_mount **out);
void apfs_close(struct apfs_mount *mount);
int apfs_inode_open(const struct apfs_mount *mount, uint64_t id, struct apfs_attributes *attributes, struct apfs_inode **out);
void apfs_inode_close(struct apfs_inode *inode);
int apfs_lookup(const struct apfs_mount *mount, uint64_t directory, const char *name, size_t len, uint64_t *id);
int apfs_read_dir(const struct apfs_mount *mount, uint64_t directory, uint64_t skip, apfs_entry_fn *callback, void *context);
int apfs_read(const struct apfs_mount *mount, const struct apfs_inode *inode, uint64_t offset, void *buf, size_t len, size_t *done);
int apfs_read_link(const struct apfs_mount *mount, uint64_t id, apfs_name_fn *callback, void *context);
int apfs_xattr(const struct apfs_mount *mount, uint64_t id, const char *name, size_t len, apfs_name_fn *callback, void *context);
int apfs_xattrs(const struct apfs_mount *mount, uint64_t id, apfs_name_fn *callback, void *context);

void *apfs_alloc(size_t size);
void apfs_free(void *data, size_t size);
void apfs_panic(void) __attribute__((noreturn));

int apfs_register(void);
int apfs_media_index(uint32_t dev);

#ifdef __cplusplus
}
#endif
