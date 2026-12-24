#include "internal.h"

#define VOLUME_MAGIC 0x42535041u
#define VOLUME_UNENCRYPTED 0x1ull
#define VOLUME_NAME_LEN 256

#define INCOMPAT_CASE_INSENSITIVE 0x01ull
#define INCOMPAT_DATALESS_SNAPS 0x02ull
#define INCOMPAT_NORMALIZATION_INSENSITIVE 0x08ull
#define INCOMPAT_SEALED 0x20ull
#define INCOMPAT_KNOWN (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_DATALESS_SNAPS | \
	INCOMPAT_NORMALIZATION_INSENSITIVE | INCOMPAT_SEALED)

#define KEY_ID_MASK 0x0fffffffffffffffull
#define KEY_TYPE_SHIFT 60

static int
record_cmp(const void *target, struct slice key, int *result)
{
	const struct record_key *t = target;

	if (key.len < 8)
		return APFS_ECORRUPT;
	uint64_t raw = le64(key.data);
	uint64_t id = raw & KEY_ID_MASK;
	uint8_t type = (uint8_t)(raw >> KEY_TYPE_SHIFT);

	if (t->id != id) {
		*result = t->id < id ? -1 : 1;
	} else if (t->type != type) {
		*result = t->type < type ? -1 : 1;
	} else if (type == REC_FILE_EXTENT) {
		if (key.len < 16)
			return APFS_ECORRUPT;
		uint64_t offset = le64(key.data + 8);
		*result = t->offset < offset ? -1 : t->offset > offset;
	} else {
		*result = key.len > 8 ? -1 : 0;
	}
	return APFS_OK;
}

int
record_seek(struct cursor *cur, struct apfs_volume *v, uint64_t root, int physical,
    const struct record_key *key, enum seek_mode mode)
{
	struct tree tree = {
		.container = v->container,
		.root = root,
		.omap_root = v->omap_root,
		.xid = v->xid,
		.physical = physical,
	};
	return cursor_seek(cur, &tree, record_cmp, key, mode);
}

int
record_get(struct cursor *cur, struct record_key *key, struct slice *rest, struct slice *val)
{
	int err = cursor_get(cur, rest, val);

	if (err)
		return err;
	if (rest->len < 8)
		return APFS_ECORRUPT;
	uint64_t raw = le64(rest->data);
	key->id = raw & KEY_ID_MASK;
	key->type = (uint8_t)(raw >> KEY_TYPE_SHIFT);
	key->offset = 0;
	rest->data += 8;
	rest->len -= 8;
	return APFS_OK;
}

static int
superblock_load(struct apfs_volume *v, uint64_t block)
{
	struct apfs_container *c = v->container;
	uint8_t *sb = block_alloc(c);

	if (sb == NULL)
		return APFS_ENOMEM;
	int err = read_object(c, block, sb, OBJ_TYPE_VOLUME);
	if (!err && le32(sb + 32) != VOLUME_MAGIC)
		err = APFS_ECORRUPT;
	if (err)
		goto out;

	v->features = le64(sb + 40);
	v->incompatible = le64(sb + 56);
	v->root_physical = (le32(sb + 116) & OBJ_STORAGE_MASK) == OBJ_STORAGE_PHYSICAL;
	v->snap_physical = (le32(sb + 124) & OBJ_STORAGE_MASK) == OBJ_STORAGE_PHYSICAL;
	v->root_tree = le64(sb + 136);
	v->snap_tree = le64(sb + 152);
	v->files = le64(sb + 184);
	v->directories = le64(sb + 192);
	v->snapshots = le64(sb + 216);
	memcpy(v->uuid, sb + 240, 16);
	v->flags = le64(sb + 264);
	memcpy(v->name, sb + 704, VOLUME_NAME_LEN);
	v->name[VOLUME_NAME_LEN] = '\0';
	v->role = le16(sb + 964);
	memcpy(v->group_uuid, sb + 1008, 16);
	v->extent_tree = le64(sb + 1032);
	if (v->omap_root == 0)
		err = omap_open(c, le64(sb + 128), &v->omap_root);
out:
	block_free(c, sb);
	return err;
}

int
apfs_volume_open(struct apfs_volume *v, struct apfs_container *c, uint32_t index)
{
	uint64_t block;
	int no_header, err;

	memset(v, 0, sizeof(*v));
	if (index >= c->volume_count)
		return APFS_ENOENT;
	v->container = c;
	v->xid = c->xid;
	if ((err = omap_lookup(c, c->omap_root, c->volume_oid[index], c->xid, &block, &no_header)))
		return err == APFS_ENOENT ? APFS_ECORRUPT : err;
	return superblock_load(v, block);
}

int
apfs_volume_sealed(const struct apfs_volume *v)
{
	return !!(v->incompatible & INCOMPAT_SEALED);
}

int
apfs_volume_supported(const struct apfs_volume *v)
{
	if (v->incompatible & ~INCOMPAT_KNOWN || !(v->flags & VOLUME_UNENCRYPTED))
		return APFS_ENOTSUP;
	if (apfs_volume_sealed(v) && v->extent_tree == 0)
		return APFS_ECORRUPT;
	return APFS_OK;
}

int
apfs_snapshot_list(struct apfs_volume *v, apfs_snapshot_fn fn, void *arg)
{
	struct record_key start = { 0, 0, 0 }, key;
	struct apfs_snapshot *snap;
	struct slice rest, val;
	struct cursor cur;
	int err;

	if (v->snap_tree == 0)
		return APFS_OK;
	snap = v->container->io.alloc(v->container->io.ctx, sizeof(*snap));
	if (snap == NULL)
		return APFS_ENOMEM;
	err = record_seek(&cur, v, v->snap_tree, v->snap_physical, &start, SEEK_CEIL);
	while (!err && !(err = record_get(&cur, &key, &rest, &val))) {
		if (key.type == REC_SNAP_METADATA) {
			uint32_t len = val.len < 50 ? 0 : le16(val.data + 48);
			if (len == 0 || len > val.len - 50 || len > sizeof(snap->name)) {
				err = APFS_ECORRUPT;
				break;
			}
			snap->xid = key.id;
			snap->superblock = le64(val.data + 8);
			snap->create_time = le64(val.data + 16);
			memcpy(snap->name, val.data + 50, len);
			snap->name[len - 1] = '\0';
			if ((err = fn(arg, snap)))
				break;
		}
		err = cursor_next(&cur);
	}
	cursor_close(&cur);
	v->container->io.free(v->container->io.ctx, snap, sizeof(*snap));
	return err == APFS_ENOENT ? APFS_OK : err;
}

struct snapshot_search {
	const char *name;
	uint64_t xid;
	uint64_t superblock;
};

static int
snapshot_match(void *arg, const struct apfs_snapshot *snap)
{
	struct snapshot_search *s = arg;

	if (strcmp(s->name, snap->name) != 0)
		return 0;
	s->xid = snap->xid;
	s->superblock = snap->superblock;
	return 1;
}

int
apfs_snapshot_open(struct apfs_volume *out, struct apfs_volume *live, const char *name)
{
	struct snapshot_search search = { .name = name };
	int found = apfs_snapshot_list(live, snapshot_match, &search);

	if (found <= 0)
		return found ? found : APFS_ENOENT;
	memset(out, 0, sizeof(*out));
	out->container = live->container;
	out->omap_root = live->omap_root;
	out->xid = search.xid;
	return superblock_load(out, search.superblock);
}
