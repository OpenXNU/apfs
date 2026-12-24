#include "internal.h"

#define NODE_FLAGS 32
#define NODE_LEVEL 34
#define NODE_COUNT 36
#define NODE_TOC 40
#define NODE_DATA 56
#define NODE_INFO_SIZE 40

#define NODE_ROOT 0x0001
#define NODE_LEAF 0x0002
#define NODE_FIXED 0x0004
#define NODE_NO_HEADER 0x0010
#define TREE_NO_HEADER 0x0100

#define OFFSET_NONE 0xffff

static int
node_check(struct cursor *cur, const uint8_t *n, uint32_t level, int root)
{
	uint32_t size = cur->tree.container->block_size;
	uint16_t flags = le16(n + NODE_FLAGS);
	uint32_t entry = flags & NODE_FIXED ? 4 : 8;
	uint32_t count = le32(n + NODE_COUNT);
	uint32_t limit = size - (root ? NODE_INFO_SIZE : 0);
	uint32_t toc_off = le16(n + NODE_TOC), toc_len = le16(n + NODE_TOC + 2);

	if (!!(flags & NODE_ROOT) != root || !!(flags & NODE_LEAF) != (level == 0))
		return APFS_ECORRUPT;
	if (le16(n + NODE_LEVEL) != level)
		return APFS_ECORRUPT;
	if (NODE_DATA + toc_off + toc_len > limit || count > toc_len / entry)
		return APFS_ECORRUPT;
	return APFS_OK;
}

static int
node_entry(struct cursor *cur, uint32_t depth, uint32_t i, struct slice *key, struct slice *val)
{
	const uint8_t *n = cur->node[depth];
	uint32_t size = cur->tree.container->block_size;
	uint16_t flags = le16(n + NODE_FLAGS);
	uint32_t toc = NODE_DATA + le16(n + NODE_TOC);
	uint32_t keys = toc + le16(n + NODE_TOC + 2);
	uint32_t end = size - (depth == 0 ? NODE_INFO_SIZE : 0);
	uint32_t koff, klen, voff, vlen;

	if (i >= le32(n + NODE_COUNT))
		return APFS_ECORRUPT;
	if (flags & NODE_FIXED) {
		const uint8_t *e = n + toc + i * 4;
		koff = le16(e);
		voff = le16(e + 2);
		klen = cur->key_size;
		vlen = flags & NODE_LEAF ? cur->val_size : 8;
	} else {
		const uint8_t *e = n + toc + i * 8;
		koff = le16(e);
		klen = le16(e + 2);
		voff = le16(e + 4);
		vlen = le16(e + 6);
	}
	if (koff > end - keys || klen > end - keys - koff)
		return APFS_ECORRUPT;
	key->data = n + keys + koff;
	key->len = klen;
	if (voff == OFFSET_NONE) {
		val->data = NULL;
		val->len = 0;
		return APFS_OK;
	}
	if (voff > end - keys || vlen > voff)
		return APFS_ECORRUPT;
	val->data = n + end - voff;
	val->len = vlen;
	return APFS_OK;
}

static int
node_load(struct cursor *cur, uint32_t depth, uint64_t oid)
{
	struct apfs_container *c = cur->tree.container;
	uint64_t block = oid;
	int no_header = cur->no_header, err;

	if (depth >= TREE_MAX_DEPTH)
		return APFS_ECORRUPT;
	if (!cur->tree.physical) {
		int mapped = 0;
		err = omap_lookup(c, cur->tree.omap_root, oid, cur->tree.xid, &block, &mapped);
		if (err)
			return err == APFS_ENOENT ? APFS_ECORRUPT : err;
		no_header |= mapped;
	}
	if (cur->node[depth] == NULL && (cur->node[depth] = block_alloc(c)) == NULL)
		return APFS_ENOMEM;

	uint8_t *n = cur->node[depth];
	if ((err = read_block(c, block, n)))
		return err;
	if (!no_header && !checksum_valid(n, c->block_size))
		return APFS_ECORRUPT;
	if (!no_header) {
		uint32_t type = le32(n + 24) & 0xffff;
		if (type != (depth == 0 ? OBJ_TYPE_BTREE : OBJ_TYPE_BTREE_NODE))
			return APFS_ECORRUPT;
	}
	if (depth == 0) {
		const uint8_t *info = n + c->block_size - NODE_INFO_SIZE;
		if (le16(n + NODE_LEVEL) >= TREE_MAX_DEPTH)
			return APFS_ECORRUPT;
		if (le32(info + 4) != c->block_size)
			return APFS_ENOTSUP;
		cur->key_size = le32(info + 8);
		cur->val_size = le32(info + 12);
		if (cur->key_size > c->block_size || cur->val_size > c->block_size)
			return APFS_ECORRUPT;
		cur->no_header = !!(le32(info) & TREE_NO_HEADER);
		return node_check(cur, n, le16(n + NODE_LEVEL), 1);
	}
	uint32_t parent = le16(cur->node[depth - 1] + NODE_LEVEL);
	return parent == 0 ? APFS_ECORRUPT : node_check(cur, n, parent - 1, 0);
}

static int
node_search(struct cursor *cur, uint32_t depth, key_cmp cmp, const void *target, uint32_t *after,
    int *exact)
{
	uint32_t lo = 0, hi = le32(cur->node[depth] + NODE_COUNT);

	*exact = 0;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		struct slice key, val;
		int order, err;

		if ((err = node_entry(cur, depth, mid, &key, &val)) || (err = cmp(target, key, &order)))
			return err;
		if (order >= 0) {
			lo = mid + 1;
			*exact = order == 0;
		} else {
			hi = mid;
		}
	}
	*after = lo;
	return APFS_OK;
}

static int
descend_first(struct cursor *cur, uint32_t depth)
{
	while (le16(cur->node[depth] + NODE_LEVEL) != 0) {
		struct slice key, val;
		int err = node_entry(cur, depth, cur->slot[depth], &key, &val);

		if (err)
			return err;
		if (val.len < 8)
			return APFS_ECORRUPT;
		if ((err = node_load(cur, depth + 1, le64(val.data))))
			return err;
		if (le32(cur->node[depth + 1] + NODE_COUNT) == 0)
			return APFS_ECORRUPT;
		cur->slot[++depth] = 0;
	}
	cur->depth = depth;
	return APFS_OK;
}

int
cursor_next(struct cursor *cur)
{
	uint32_t depth = cur->depth;

	if (!cur->valid)
		return APFS_ENOENT;
	for (;;) {
		if (cur->slot[depth] + 1 < le32(cur->node[depth] + NODE_COUNT)) {
			cur->slot[depth]++;
			int err = descend_first(cur, depth);
			cur->valid = err == APFS_OK;
			return err;
		}
		if (depth-- == 0) {
			cur->valid = 0;
			return APFS_ENOENT;
		}
	}
}

int
cursor_seek(struct cursor *cur, const struct tree *tree, key_cmp cmp, const void *target,
    enum seek_mode mode)
{
	uint32_t depth = 0, after;
	int exact, err;

	memset(cur, 0, sizeof(*cur));
	cur->tree = *tree;
	if ((err = node_load(cur, 0, tree->root)))
		return err;
	if (le32(cur->node[0] + NODE_COUNT) == 0)
		return APFS_ENOENT;
	for (;;) {
		struct slice key, val;

		if ((err = node_search(cur, depth, cmp, target, &after, &exact)))
			return err;
		if (le16(cur->node[depth] + NODE_LEVEL) == 0)
			break;
		cur->slot[depth] = after ? after - 1 : 0;
		if ((err = node_entry(cur, depth, cur->slot[depth], &key, &val)))
			return err;
		if (val.len < 8)
			return APFS_ECORRUPT;
		if ((err = node_load(cur, depth + 1, le64(val.data))))
			return err;
		if (le32(cur->node[++depth] + NODE_COUNT) == 0)
			return APFS_ECORRUPT;
	}
	cur->depth = depth;
	cur->valid = 1;
	if (mode == SEEK_FLOOR) {
		if (after == 0)
			return APFS_ENOENT;
		cur->slot[depth] = after - 1;
		return APFS_OK;
	}
	if (exact) {
		cur->slot[depth] = after - 1;
		return APFS_OK;
	}
	if (after < le32(cur->node[depth] + NODE_COUNT)) {
		cur->slot[depth] = after;
		return APFS_OK;
	}
	cur->slot[depth] = after - 1;
	return cursor_next(cur);
}

int
cursor_get(struct cursor *cur, struct slice *key, struct slice *val)
{
	if (!cur->valid)
		return APFS_ENOENT;
	return node_entry(cur, cur->depth, cur->slot[cur->depth], key, val);
}

void
cursor_close(struct cursor *cur)
{
	for (uint32_t i = 0; i < TREE_MAX_DEPTH; i++) {
		block_free(cur->tree.container, cur->node[i]);
		cur->node[i] = NULL;
	}
	cur->valid = 0;
}
