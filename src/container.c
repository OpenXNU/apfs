#include "internal.h"

#define CONTAINER_MAGIC 0x4253584eu
#define CONTAINER_INCOMPAT_V2 0x2ull
#define MIN_BLOCK 4096
#define MAX_BLOCK 65536
#define DESC_NOT_CONTIGUOUS 0x80000000u

#define OMAP_DELETED 0x1
#define OMAP_ENCRYPTED 0x4
#define OMAP_NO_HEADER 0x8

struct omap_key {
	uint64_t oid;
	uint64_t xid;
};

static int
omap_cmp(const void *target, struct slice key, int *result)
{
	const struct omap_key *t = target;

	if (key.len < 16)
		return APFS_ECORRUPT;
	uint64_t oid = le64(key.data), xid = le64(key.data + 8);
	if (t->oid != oid)
		*result = t->oid < oid ? -1 : 1;
	else
		*result = t->xid < xid ? -1 : t->xid > xid;
	return APFS_OK;
}

int
omap_open(struct apfs_container *c, uint64_t block, uint64_t *root)
{
	uint8_t *buf = block_alloc(c);

	if (buf == NULL)
		return APFS_ENOMEM;
	int err = read_object(c, block, buf, OBJ_TYPE_OMAP);
	if (!err && (le32(buf + 40) & OBJ_STORAGE_MASK) != OBJ_STORAGE_PHYSICAL)
		err = APFS_ENOTSUP;
	if (!err)
		*root = le64(buf + 48);
	block_free(c, buf);
	return err;
}

int
omap_lookup(struct apfs_container *c, uint64_t root, uint64_t oid, uint64_t xid, uint64_t *block,
    int *no_header)
{
	struct tree tree = { .container = c, .root = root, .physical = 1 };
	struct omap_key target = { oid, xid };
	struct cursor cur;
	struct slice key, val;
	int err = cursor_seek(&cur, &tree, omap_cmp, &target, SEEK_FLOOR);

	if (!err)
		err = cursor_get(&cur, &key, &val);
	if (!err) {
		if (le64(key.data) != oid)
			err = APFS_ENOENT;
		else if (val.len < 16)
			err = APFS_ECORRUPT;
	}
	if (!err) {
		uint32_t flags = le32(val.data);
		if (flags & OMAP_DELETED)
			err = APFS_ENOENT;
		else if (flags & OMAP_ENCRYPTED || le32(val.data + 4) != c->block_size)
			err = APFS_ENOTSUP;
		*block = le64(val.data + 8);
		*no_header = !!(flags & OMAP_NO_HEADER);
	}
	cursor_close(&cur);
	return err;
}

static int
superblock_valid(const struct apfs_container *c, const uint8_t *sb)
{
	return le32(sb + 32) == CONTAINER_MAGIC && le32(sb + 36) == c->block_size &&
	    (le32(sb + 24) & 0xffff) == OBJ_TYPE_CONTAINER && checksum_valid(sb, c->block_size);
}

static int
find_checkpoint(struct apfs_container *c, uint8_t *best, uint8_t *scratch)
{
	uint32_t blocks = le32(best + 104);
	uint64_t base = le64(best + 112), xid = 0;

	if (blocks & DESC_NOT_CONTIGUOUS)
		return APFS_ENOTSUP;
	if (blocks == 0 || base >= c->block_count || blocks > c->block_count - base)
		return APFS_ECORRUPT;
	for (uint32_t i = 0; i < blocks; i++) {
		int err = read_block(c, base + i, scratch);
		if (err)
			return err;
		if (superblock_valid(c, scratch) && le64(scratch + 16) > xid &&
		    le64(scratch + 40) == c->block_count) {
			xid = le64(scratch + 16);
			memcpy(best, scratch, c->block_size);
		}
	}
	return xid == 0 ? APFS_ECORRUPT : APFS_OK;
}

int
apfs_container_open(struct apfs_container *c, const struct apfs_io *io)
{
	uint8_t *sb, *scratch;
	uint8_t head[64];
	int err;

	memset(c, 0, sizeof(*c));
	c->io = *io;
	if (io->read(io->ctx, 0, head, sizeof(head)))
		return APFS_EIO;
	if (le32(head + 32) != CONTAINER_MAGIC)
		return APFS_EINVAL;
	c->block_size = le32(head + 36);
	c->block_count = le64(head + 40);
	if (c->block_size < MIN_BLOCK || c->block_size > MAX_BLOCK ||
	    (c->block_size & (c->block_size - 1)) != 0 ||
	    c->block_count == 0 || c->block_count > INT64_MAX / c->block_size)
		return APFS_ECORRUPT;

	sb = block_alloc(c);
	scratch = block_alloc(c);
	if (sb == NULL || scratch == NULL) {
		err = APFS_ENOMEM;
		goto out;
	}
	if ((err = read_block(c, 0, sb)))
		goto out;
	if (!superblock_valid(c, sb)) {
		err = APFS_ECORRUPT;
		goto out;
	}
	if ((err = find_checkpoint(c, sb, scratch)))
		goto out;
	if (le64(sb + 64) != CONTAINER_INCOMPAT_V2) {
		err = APFS_ENOTSUP;
		goto out;
	}
	c->xid = le64(sb + 16);
	memcpy(c->uuid, sb + 72, 16);
	uint32_t max = le32(sb + 180);
	if (max > APFS_MAX_VOLUMES) {
		err = APFS_ECORRUPT;
		goto out;
	}
	for (uint32_t i = 0; i < max; i++) {
		uint64_t oid = le64(sb + 184 + i * 8);
		if (oid != 0)
			c->volume_oid[c->volume_count++] = oid;
	}
	err = omap_open(c, le64(sb + 160), &c->omap_root);
out:
	block_free(c, sb);
	block_free(c, scratch);
	return err;
}
