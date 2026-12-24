#include "internal.h"

int
checksum_valid(const uint8_t *block, size_t len)
{
	const uint64_t mod = 0xffffffffu;
	uint64_t lo = 0, hi = 0;

	if (len < OBJ_HEADER || len % 4 != 0)
		return 0;
	for (size_t i = 8; i < len; i += 4) {
		lo = (lo + le32(block + i)) % mod;
		hi = (hi + lo) % mod;
	}
	uint64_t c0 = mod - (lo + hi) % mod;
	uint64_t c1 = mod - (lo + c0) % mod;
	return le64(block) == (c1 << 32 | c0);
}

uint8_t *
block_alloc(struct apfs_container *c)
{
	return c->io.alloc(c->io.ctx, c->block_size);
}

void
block_free(struct apfs_container *c, uint8_t *buf)
{
	if (buf != NULL)
		c->io.free(c->io.ctx, buf, c->block_size);
}

int
read_block(struct apfs_container *c, uint64_t block, void *buf)
{
	if (block >= c->block_count)
		return APFS_ECORRUPT;
	return c->io.read(c->io.ctx, block * c->block_size, buf, c->block_size) ? APFS_EIO : APFS_OK;
}

int
read_object(struct apfs_container *c, uint64_t block, uint8_t *buf, uint32_t type)
{
	int err = read_block(c, block, buf);

	if (err)
		return err;
	if (!checksum_valid(buf, c->block_size) || (le32(buf + 24) & 0xffff) != type)
		return APFS_ECORRUPT;
	return APFS_OK;
}

const char *
apfs_strerror(int error)
{
	switch (error) {
	case APFS_OK: return "success";
	case APFS_EIO: return "read error";
	case APFS_ENOMEM: return "out of memory";
	case APFS_ECORRUPT: return "corrupt file system";
	case APFS_ENOTSUP: return "unsupported feature";
	case APFS_ENOENT: return "not found";
	case APFS_EINVAL: return "invalid argument";
	case APFS_ENOTDIR: return "not a directory";
	case APFS_ERANGE: return "value too large";
	default: return "unknown error";
	}
}
