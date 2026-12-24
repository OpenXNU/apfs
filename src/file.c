#include "internal.h"

#define INODE_MIN 92
#define DIRENT_TYPE_MASK 0xf
#define NAME_LEN_MASK 0x3ff

#define FIELD_DSTREAM 8
#define FIELD_RDEV 14

#define XATTR_STREAM 0x1
#define XATTR_EMBEDDED 0x2

#define EXTENT_LEN_MASK 0x00ffffffffffffffull

static int
find_field(struct slice fields, uint8_t type, struct slice *out)
{
	if (fields.len == 0)
		return APFS_ENOENT;
	if (fields.len < 4)
		return APFS_ECORRUPT;
	uint32_t count = le16(fields.data);
	size_t pos = 4 + (size_t)count * 4;

	if (pos > fields.len)
		return APFS_ECORRUPT;
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *f = fields.data + 4 + i * 4;
		size_t size = le16(f + 2);

		if (size > fields.len - pos)
			return APFS_ECORRUPT;
		if (f[0] == type) {
			out->data = fields.data + pos;
			out->len = size;
			return APFS_OK;
		}
		size_t step = (size + 7) & ~(size_t)7;
		if (step > fields.len - pos)
			return i + 1 == count ? APFS_ENOENT : APFS_ECORRUPT;
		pos += step;
	}
	return APFS_ENOENT;
}

int
apfs_inode_get(struct apfs_volume *v, uint64_t ino, struct apfs_inode *out)
{
	struct record_key target = { ino, REC_INODE, 0 }, key;
	struct slice rest, val, field;
	struct cursor cur;
	int err = apfs_volume_supported(v);

	if (err)
		return err;
	err = record_seek(&cur, v, v->root_tree, v->root_physical, &target, SEEK_CEIL);
	if (!err)
		err = record_get(&cur, &key, &rest, &val);
	if (err)
		goto out;
	if (key.id != ino || key.type != REC_INODE) {
		err = APFS_ENOENT;
		goto out;
	}
	if (val.len < INODE_MIN) {
		err = APFS_ECORRUPT;
		goto out;
	}
	memset(out, 0, sizeof(*out));
	out->ino = ino;
	out->parent = le64(val.data);
	out->stream = le64(val.data + 8);
	out->create_time = le64(val.data + 16);
	out->mod_time = le64(val.data + 24);
	out->change_time = le64(val.data + 32);
	out->access_time = le64(val.data + 40);
	out->links = le32(val.data + 56);
	out->bsd_flags = le32(val.data + 68);
	out->uid = le32(val.data + 72);
	out->gid = le32(val.data + 76);
	out->mode = le16(val.data + 80);

	struct slice fields = { val.data + INODE_MIN, val.len - INODE_MIN };
	err = find_field(fields, FIELD_DSTREAM, &field);
	if (!err) {
		if (field.len < 8)
			err = APFS_ECORRUPT;
		else
			out->size = le64(field.data);
	}
	if (!err || err == APFS_ENOENT) {
		err = find_field(fields, FIELD_RDEV, &field);
		if (!err && field.len < 4)
			err = APFS_ECORRUPT;
		else if (!err)
			out->rdev = le32(field.data);
		else if (err == APFS_ENOENT)
			err = APFS_OK;
	}
out:
	cursor_close(&cur);
	return err;
}

static int
dirent_parse(struct apfs_volume *v, struct slice rest, struct slice val, struct apfs_dirent *out)
{
	const uint64_t insensitive = 0x1 | 0x8;
	size_t head = v->incompatible & insensitive ? 4 : 2;

	if (rest.len < head || val.len < 18)
		return APFS_ECORRUPT;
	size_t len = head == 4 ? le32(rest.data) & NAME_LEN_MASK : le16(rest.data);
	if (len < 2 || len > rest.len - head || len > sizeof(out->name) ||
	    rest.data[head + len - 1] != '\0')
		return APFS_ECORRUPT;
	memcpy(out->name, rest.data + head, len);
	out->name_len = (uint16_t)(len - 1);
	if (memchr(out->name, '\0', out->name_len) || memchr(out->name, '/', out->name_len))
		return APFS_ECORRUPT;
	out->ino = le64(val.data);
	out->type = le16(val.data + 16) & DIRENT_TYPE_MASK;
	return APFS_OK;
}

int
apfs_dir_list(struct apfs_volume *v, uint64_t ino, apfs_dirent_fn fn, void *arg)
{
	struct record_key target = { ino, REC_DIR_ENTRY, 0 }, key;
	struct apfs_io *io = &v->container->io;
	struct apfs_dirent *entry;
	struct slice rest, val;
	struct cursor cur;
	int err = apfs_volume_supported(v);

	if (err)
		return err;
	if ((entry = io->alloc(io->ctx, sizeof(*entry))) == NULL)
		return APFS_ENOMEM;
	err = record_seek(&cur, v, v->root_tree, v->root_physical, &target, SEEK_CEIL);
	while (!err && !(err = record_get(&cur, &key, &rest, &val))) {
		if (key.id != ino || key.type != REC_DIR_ENTRY)
			break;
		if ((err = dirent_parse(v, rest, val, entry)) || (err = fn(arg, entry)))
			break;
		err = cursor_next(&cur);
	}
	cursor_close(&cur);
	io->free(io->ctx, entry, sizeof(*entry));
	return err == APFS_ENOENT ? APFS_OK : err;
}

struct name_search {
	const char *name;
	size_t len;
	struct apfs_dirent *out;
};

static int
name_match(void *arg, const struct apfs_dirent *entry)
{
	struct name_search *s = arg;

	if (entry->name_len != s->len || memcmp(entry->name, s->name, s->len) != 0)
		return 0;
	*s->out = *entry;
	return 1;
}

int
apfs_dir_lookup(struct apfs_volume *v, uint64_t dir, const char *name, size_t len,
    struct apfs_dirent *out)
{
	struct name_search search = { name, len, out };
	int found = apfs_dir_list(v, dir, name_match, &search);

	return found > 0 ? APFS_OK : found ? found : APFS_ENOENT;
}

int
apfs_path_lookup(struct apfs_volume *v, const char *path, uint64_t *ino)
{
	struct apfs_io *io = &v->container->io;
	struct apfs_dirent *entry = io->alloc(io->ctx, sizeof(*entry));
	int err = APFS_OK;

	if (entry == NULL)
		return APFS_ENOMEM;
	*ino = APFS_ROOT_INO;
	for (;;) {
		while (*path == '/')
			path++;
		if (*path == '\0')
			break;
		size_t len = strcspn(path, "/");
		if ((err = apfs_dir_lookup(v, *ino, path, len, entry)))
			break;
		*ino = entry->ino;
		path += len;
	}
	io->free(io->ctx, entry, sizeof(*entry));
	return err;
}

static int
extent_cmp(const void *target, struct slice key, int *result)
{
	const struct record_key *t = target;

	if (key.len < 16)
		return APFS_ECORRUPT;
	uint64_t id = le64(key.data), offset = le64(key.data + 8);
	if (t->id != id)
		*result = t->id < id ? -1 : 1;
	else
		*result = t->offset < offset ? -1 : t->offset > offset;
	return APFS_OK;
}

static int
extent_find(struct apfs_volume *v, uint64_t stream, uint64_t offset, uint64_t *start,
    uint64_t *len, uint64_t *block)
{
	struct record_key target = { stream, REC_FILE_EXTENT, offset };
	struct slice key, val;
	struct cursor cur;
	int sealed = apfs_volume_sealed(v), err;

	if (sealed) {
		struct tree tree = {
			.container = v->container,
			.root = v->extent_tree,
			.physical = 1,
		};
		err = cursor_seek(&cur, &tree, extent_cmp, &target, SEEK_FLOOR);
	} else {
		err = record_seek(&cur, v, v->root_tree, v->root_physical, &target, SEEK_FLOOR);
	}
	if (!err)
		err = cursor_get(&cur, &key, &val);
	if (!err) {
		uint64_t want = sealed ? stream : stream | (uint64_t)REC_FILE_EXTENT << 60;
		if (key.len < 8 || le64(key.data) != want)
			err = APFS_ENOENT;
		else if (key.len < 16 || val.len < 16)
			err = APFS_ECORRUPT;
	}
	if (!err) {
		*start = le64(key.data + 8);
		*len = le64(val.data) & EXTENT_LEN_MASK;
		*block = le64(val.data + 8);
		if (*len == 0 || *len % v->container->block_size || *start % v->container->block_size)
			err = APFS_ECORRUPT;
	}
	cursor_close(&cur);
	return err;
}

static int
extent_read(struct apfs_container *c, uint64_t block, uint64_t skip, uint8_t *buf, size_t len)
{
	uint64_t limit = c->block_count * c->block_size;

	if (block >= c->block_count || skip > limit - block * c->block_size ||
	    len > limit - block * c->block_size - skip)
		return APFS_ECORRUPT;
	return c->io.read(c->io.ctx, block * c->block_size + skip, buf, len) ? APFS_EIO : APFS_OK;
}

static int
stream_read(struct apfs_volume *v, uint64_t stream, uint64_t size, uint64_t offset, uint8_t *buf,
    size_t len, size_t *done)
{
	uint32_t bs = v->container->block_size;

	*done = 0;
	if (offset >= size)
		return APFS_OK;
	if (len > size - offset)
		len = (size_t)(size - offset);
	while (*done < len) {
		uint64_t pos = offset + *done, start = 0, elen = 0, block = 0;
		size_t left = len - *done, n;
		int err = extent_find(v, stream, pos, &start, &elen, &block);

		if (err && err != APFS_ENOENT)
			return err;
		if (!err && pos - start < elen) {
			uint64_t avail = elen - (pos - start);
			n = avail < left ? (size_t)avail : left;
			if (block == 0)
				memset(buf + *done, 0, n);
			else if ((err = extent_read(v->container, block, pos - start, buf + *done, n)))
				return err;
		} else {
			uint64_t gap = bs - pos % bs;
			n = gap < left ? (size_t)gap : left;
			memset(buf + *done, 0, n);
		}
		*done += n;
	}
	return APFS_OK;
}

int
apfs_file_read(struct apfs_volume *v, const struct apfs_inode *inode, uint64_t offset, void *buf,
    size_t len, size_t *done)
{
	int err = apfs_volume_supported(v);

	*done = 0;
	if (err)
		return err;
	if (inode->bsd_flags & APFS_FLAG_COMPRESSED)
		return APFS_ENOTSUP;
	return stream_read(v, inode->stream, inode->size, offset, buf, len, done);
}

static int
xattr_name(struct slice rest, struct slice *name)
{
	if (rest.len < 2)
		return APFS_ECORRUPT;
	size_t len = le16(rest.data);
	if (len < 2 || len > rest.len - 2 || rest.data[2 + len - 1] != '\0')
		return APFS_ECORRUPT;
	name->data = rest.data + 2;
	name->len = len - 1;
	return APFS_OK;
}

int
apfs_xattr_list(struct apfs_volume *v, uint64_t ino, apfs_name_fn fn, void *arg)
{
	struct record_key target = { ino, REC_XATTR, 0 }, key;
	struct slice rest, val, name;
	struct cursor cur;
	int err = apfs_volume_supported(v);

	if (err)
		return err;
	err = record_seek(&cur, v, v->root_tree, v->root_physical, &target, SEEK_CEIL);
	while (!err && !(err = record_get(&cur, &key, &rest, &val))) {
		if (key.id != ino || key.type != REC_XATTR)
			break;
		if ((err = xattr_name(rest, &name)) ||
		    (err = fn(arg, (const char *)name.data, name.len)))
			break;
		err = cursor_next(&cur);
	}
	cursor_close(&cur);
	return err == APFS_ENOENT ? APFS_OK : err;
}

int
apfs_xattr_read(struct apfs_volume *v, uint64_t ino, const char *want, uint64_t offset, void *buf,
    size_t len, size_t *done, uint64_t *size)
{
	struct record_key target = { ino, REC_XATTR, 0 }, key;
	struct slice rest, val, name;
	struct cursor cur;
	size_t want_len = strlen(want);
	uint64_t stream = 0;
	int err = apfs_volume_supported(v), embedded = 0;

	*done = 0;
	*size = 0;
	if (err)
		return err;
	err = record_seek(&cur, v, v->root_tree, v->root_physical, &target, SEEK_CEIL);
	while (!err && !(err = record_get(&cur, &key, &rest, &val))) {
		if (key.id != ino || key.type != REC_XATTR) {
			err = APFS_ENOENT;
			break;
		}
		if ((err = xattr_name(rest, &name)))
			break;
		if (name.len != want_len || memcmp(name.data, want, want_len) != 0) {
			err = cursor_next(&cur);
			continue;
		}
		if (val.len < 4 || le16(val.data + 2) > val.len - 4) {
			err = APFS_ECORRUPT;
			break;
		}
		uint16_t flags = le16(val.data);
		size_t data = le16(val.data + 2);
		if (flags & XATTR_EMBEDDED) {
			embedded = 1;
			*size = data;
			if (offset < data) {
				*done = data - (size_t)offset < len ? data - (size_t)offset : len;
				memcpy(buf, val.data + 4 + offset, *done);
			}
		} else if (flags & XATTR_STREAM && data >= 16) {
			stream = le64(val.data + 4);
			*size = le64(val.data + 12);
		} else {
			err = APFS_ECORRUPT;
		}
		break;
	}
	cursor_close(&cur);
	if (err || embedded)
		return err;
	return stream_read(v, stream, *size, offset, buf, len, done);
}
