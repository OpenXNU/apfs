#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <kern/locks.h>

#ifdef __cplusplus
extern "C" {
#endif

struct apfs_fs;
struct apfs_inode;

struct apfs_device {
	int (*read)(struct apfs_device *device, uint64_t offset, void *buf, size_t len);
	int (*write)(struct apfs_device *device, uint64_t offset, const void *buf, size_t len);
	int (*flush)(struct apfs_device *device);
};

/* Calls that take a constant file system may share the lock, all others need it alone. */
struct apfs_container {
	struct apfs_fs *fs;
	lck_rw_t *lock;
	void *owner;
};

struct apfs_target {
	uint64_t snapshot;
	uint32_t index;
};

struct apfs_info {
	uint64_t blocks;
	uint64_t free;
	uint64_t used;
	uint64_t files;
	uint64_t directories;
	uint64_t root_snapshot;
	uint32_t block_size;
	uint32_t index;
	uint16_t role;
	bool case_insensitive;
	bool sealed;
	bool encrypted;
	bool writable;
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
	uint32_t protection;
	uint16_t mode;
	bool compressed;
};

enum {
	APFS_SET_CREATED = 0x01,
	APFS_SET_MODIFIED = 0x02,
	APFS_SET_ACCESSED = 0x04,
	APFS_SET_UID = 0x08,
	APFS_SET_GID = 0x10,
	APFS_SET_FLAGS = 0x20,
	APFS_SET_MODE = 0x40,
	APFS_SET_PROTECTION = 0x80,
};

struct apfs_changes {
	uint64_t created;
	uint64_t modified;
	uint64_t accessed;
	uint32_t uid;
	uint32_t gid;
	uint32_t flags;
	uint32_t device;
	uint32_t protection;
	uint16_t mode;
	uint16_t set;
};

struct apfs_place {
	uint64_t directory;
	const char *name;
	size_t len;
};

typedef bool apfs_entry_fn(void *context, const char *name, size_t len, uint64_t id, uint8_t kind, uint64_t next);
typedef bool apfs_name_fn(void *context, const char *name, size_t len);

int apfs_open(struct apfs_device *device, bool writable, struct apfs_fs **out);
int apfs_close(struct apfs_fs *fs);
int apfs_commit(struct apfs_fs *fs, bool clean);
bool apfs_has_changes(const struct apfs_fs *fs);
uint32_t apfs_volume_count(const struct apfs_fs *fs);
uint32_t apfs_default_volume(const struct apfs_fs *fs);
void apfs_container_info(const struct apfs_fs *fs, struct apfs_info *info);
int apfs_volume_info(const struct apfs_fs *fs, const struct apfs_target *target, struct apfs_info *info);
/* 0, or why the volume cannot be used. ENEEDAUTH means that it needs a password. */
int apfs_volume_check(const struct apfs_fs *fs, const struct apfs_target *target);
int apfs_unlock(struct apfs_fs *fs, uint32_t index, const void *secret, size_t len);
/* With a secret the volume is encrypted, and its own number stands for the first user. */
int apfs_create_volume(struct apfs_fs *fs, struct apfs_info *info, const void *secret, size_t len, uint64_t now);

/* Users are numbers of 16 bytes. */
int apfs_check_secret(const struct apfs_fs *fs, uint32_t index, const uint8_t *user, const void *secret, size_t len,
    uint8_t *found);
int apfs_set_secret(struct apfs_fs *fs, uint32_t index, const void *known, size_t known_len, const uint8_t *user,
    const void *secret, size_t len, uint64_t now);
int apfs_remove_secret(struct apfs_fs *fs, uint32_t index, const uint8_t *user, uint64_t now);
int apfs_secret_users(const struct apfs_fs *fs, uint32_t index, apfs_name_fn *callback, void *context);
int apfs_secret_hint(const struct apfs_fs *fs, uint32_t index, const uint8_t *user, apfs_name_fn *callback,
    void *context);
int apfs_secret_record(const struct apfs_fs *fs, uint32_t index, const uint8_t *user, apfs_name_fn *callback,
    void *context);
int apfs_lock(struct apfs_fs *fs, uint32_t index);
int apfs_delete_volume(struct apfs_fs *fs, uint32_t index, uint64_t now);
int apfs_set_secret_hint(struct apfs_fs *fs, uint32_t index, const uint8_t *user, const char *hint, size_t len,
    uint64_t now);

int apfs_inode_open(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t id,
    struct apfs_attributes *attributes, struct apfs_inode **out);
void apfs_inode_close(struct apfs_inode *inode);
int apfs_lookup(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t directory, const char *name,
    size_t len, uint64_t *id);
int apfs_read_dir(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t directory, uint64_t position,
    apfs_entry_fn *callback, void *context);
int apfs_read(const struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_inode *inode,
    uint64_t offset, void *buf, size_t len, size_t *done);
int apfs_read_link(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, apfs_name_fn *callback,
    void *context);
int apfs_xattr(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, const char *name, size_t len,
    apfs_name_fn *callback, void *context);
int apfs_xattrs(const struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, apfs_name_fn *callback,
    void *context);

int apfs_create(struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_place *place,
    const struct apfs_changes *file, const char *link, size_t link_len, uint64_t now, uint64_t *id);
/* A directory is copied without its contents. */
int apfs_clone(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, const struct apfs_place *to,
    uint64_t now, uint64_t *made);
int apfs_remove_tree(struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_place *place, uint64_t now);
int apfs_remove(struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_place *place, uint64_t now);
int apfs_reclaim(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, uint64_t now);
int apfs_reclaim_all(struct apfs_fs *fs, const struct apfs_target *target, uint64_t now);
int apfs_rename(struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_place *from,
    const struct apfs_place *to, uint64_t now);
int apfs_exchange(struct apfs_fs *fs, const struct apfs_target *target, const struct apfs_place *from,
    const struct apfs_place *to, uint64_t now);
int apfs_link(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, const struct apfs_place *to,
    uint64_t now);
int apfs_write(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, uint64_t offset, const void *data,
    size_t len, uint64_t now);
int apfs_resize(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, uint64_t size, uint64_t now);
int apfs_punch_hole(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, uint64_t from, uint64_t to,
    uint64_t now);
int apfs_set_attributes(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id,
    const struct apfs_changes *changes, uint64_t now);
int apfs_set_xattr(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, const char *name,
    size_t name_len, const void *data, size_t len, uint64_t now);
int apfs_write_xattr(struct apfs_fs *fs, const struct apfs_target *target, uint64_t id, const char *name,
    size_t name_len, uint64_t offset, const void *data, size_t len, uint64_t now);

int apfs_snapshots(const struct apfs_fs *fs, const struct apfs_target *target, apfs_entry_fn *callback, void *context);
int apfs_create_snapshot(struct apfs_fs *fs, const struct apfs_target *target, const char *name, size_t len,
    uint64_t now);
int apfs_delete_snapshot(struct apfs_fs *fs, const struct apfs_target *target, const char *name, size_t len,
    uint64_t now);
int apfs_request_revert(struct apfs_fs *fs, const struct apfs_target *target, const char *name, size_t len,
    uint64_t now);
int apfs_finish_revert(struct apfs_fs *fs, const struct apfs_target *target, uint64_t now);
int apfs_set_root_snapshot(struct apfs_fs *fs, const struct apfs_target *target, const char *name, size_t len,
    uint64_t now);

void *apfs_alloc(size_t size);
void apfs_free(void *data, size_t size);
void apfs_panic(void) __attribute__((noreturn));
void apfs_log_error(const char *text, size_t len);

int apfs_register(void);
uint64_t apfs_now(void);

/* The container that a volume's device belongs to, kept until it is released. */
struct apfs_container *apfs_media_retain(uint32_t dev, uint32_t *index);
void apfs_media_hold(struct apfs_container *container);
void apfs_media_set_locked(struct apfs_container *container, uint32_t index, bool locked);
bool apfs_is_mounted(const struct apfs_container *container, uint32_t index);
void apfs_media_release(struct apfs_container *container);
/* The volume with a role. System and data volumes have to be in the group, unless it is zero. */
bool apfs_media_name(struct apfs_container *container, uint32_t index, char *name, size_t size);
int apfs_media_find(struct apfs_container *container, uint16_t role, const uint8_t group[16], uint32_t *index,
    uint32_t *dev, char *name, size_t size);

#ifdef __cplusplus
}
#endif
