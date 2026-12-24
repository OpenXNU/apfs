#ifndef APFS_INTERNAL_H
#define APFS_INTERNAL_H

#include "apfs.h"

#include <string.h>

#define OBJ_HEADER 32
#define OBJ_TYPE_CONTAINER 0x01
#define OBJ_TYPE_BTREE 0x02
#define OBJ_TYPE_BTREE_NODE 0x03
#define OBJ_TYPE_OMAP 0x0b
#define OBJ_TYPE_VOLUME 0x0d
#define OBJ_STORAGE_MASK 0xc0000000u
#define OBJ_STORAGE_PHYSICAL 0x40000000u

#define TREE_MAX_DEPTH 12

enum record_type {
	REC_SNAP_METADATA = 1,
	REC_INODE = 3,
	REC_XATTR = 4,
	REC_FILE_EXTENT = 8,
	REC_DIR_ENTRY = 9,
};

static inline uint16_t
le16(const void *p)
{
	const uint8_t *b = p;
	return (uint16_t)(b[0] | b[1] << 8);
}

static inline uint32_t
le32(const void *p)
{
	const uint8_t *b = p;
	return (uint32_t)le16(b) | (uint32_t)le16(b + 2) << 16;
}

static inline uint64_t
le64(const void *p)
{
	const uint8_t *b = p;
	return (uint64_t)le32(b) | (uint64_t)le32(b + 4) << 32;
}

struct slice {
	const uint8_t *data;
	size_t len;
};

struct tree {
	struct apfs_container *container;
	uint64_t root;
	uint64_t omap_root;
	uint64_t xid;
	int physical;
};

struct cursor {
	struct tree tree;
	uint8_t *node[TREE_MAX_DEPTH];
	uint32_t slot[TREE_MAX_DEPTH];
	uint32_t depth;
	uint32_t key_size;
	uint32_t val_size;
	int no_header;
	int valid;
};

enum seek_mode { SEEK_FLOOR, SEEK_CEIL };

typedef int (*key_cmp)(const void *target, struct slice key, int *result);

struct record_key {
	uint64_t id;
	uint8_t type;
	uint64_t offset;
};

int checksum_valid(const uint8_t *block, size_t len);
int read_block(struct apfs_container *c, uint64_t block, void *buf);
int read_object(struct apfs_container *c, uint64_t block, uint8_t *buf, uint32_t type);
uint8_t *block_alloc(struct apfs_container *c);
void block_free(struct apfs_container *c, uint8_t *buf);

int cursor_seek(struct cursor *cur, const struct tree *tree, key_cmp cmp, const void *target,
    enum seek_mode mode);
int cursor_next(struct cursor *cur);
int cursor_get(struct cursor *cur, struct slice *key, struct slice *val);
void cursor_close(struct cursor *cur);

int omap_open(struct apfs_container *c, uint64_t block, uint64_t *root);
int omap_lookup(struct apfs_container *c, uint64_t root, uint64_t oid, uint64_t xid,
    uint64_t *block, int *no_header);

int record_seek(struct cursor *cur, struct apfs_volume *v, uint64_t tree, int physical,
    const struct record_key *key, enum seek_mode mode);
int record_get(struct cursor *cur, struct record_key *key, struct slice *rest,
    struct slice *val);

#endif
