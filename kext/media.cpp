#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/storage/IOMedia.h>
#include <IOKit/storage/IOPartitionScheme.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <uuid/uuid.h>

#include "apfs.h"

#define CONTAINER_GUID "EF57347C-0000-11AA-AA11-00306543ECAC"
#define VOLUME_GUID "41504653-0000-11AA-AA11-00306543ECAC"
#define PARTITION_ID "Partition ID"
#define CHUNK (32 * 1024ull)
#define WAYS 4
#define CACHE_SHARE 32
#define CACHE_MIN (16ull << 20)
#define CACHE_MAX (256ull << 20)
#define CACHE_LOCKS 64
#define COMMIT_SECONDS 5

enum {
	ROLE_SYSTEM = 0x0001,
	ROLE_PREBOOT = 0x0010,
	ROLE_DATA = 0x0040,
};

enum {
	SELECT_CREATE = 0,
	SELECT_DELETE = 1,
	SELECT_SPACE = 8,
	SELECT_ROLE = 9,
	SELECT_USER_RECORD = 13,
	SELECT_USERS = 14,
	SELECT_CHECK_SECRET = 15,
	SELECT_ADD_USER = 16,
	SELECT_REMOVE_USER = 17,
	SELECT_CRYPTO = 18,
	SELECT_KEY_STATE = 19,
	SELECT_USER_STATE = 32,
	SELECT_USERS_SIZE = 55,
};

#define CREATE_CASE_SENSITIVE 0x8
#define CRYPTO_PROGRESS 4
#define RECORD_SECRET 3
#define RECORD_HINT 4
#define MAX_SECRET 1024
#define MAX_RECORD 0x200

struct user_request {
	uint32_t index;
	uint8_t user[16];
	uint16_t kind;
	uint16_t reserved;
};

struct secret_request {
	uint32_t index;
	uint8_t only_check;
	uint8_t user[16];
	uint8_t reserved[3];
	uint64_t secret;
	uint64_t len;
	uint64_t options;
};

struct record_request {
	uint32_t index;
	uint32_t kind;
	uint8_t user[16];
	uint64_t secret;
	uint64_t len;
	uint32_t count;
	uint32_t reserved;
	uint64_t users;
	uint64_t records;
	uint64_t options;
};

struct collected {
	char *data;
	size_t size;
	size_t used;
};

struct cached_chunk {
	uint64_t offset;
	uint64_t used;
	char *data;
	bool busy;
	bool wanted;
};

struct media_device {
	struct apfs_device device;
	IOService *client;
	IOMedia *media;
	struct cached_chunk *cache;
	uint64_t sets;
	uint64_t clock;
	IOLock *locks[CACHE_LOCKS];
};

struct create_request {
	uint8_t uuid[16];
	uint8_t unknown[36];
	uint16_t flags;
	uint16_t role;
	char name[256];
	char secret[128];
	uint64_t secret_len;
};

class org_openxnu_apfs : public IOService
{
	OSDeclareDefaultStructors(org_openxnu_apfs)

public:
	bool start(IOService *provider) override;
};

class AppleAPFSMedia : public IOMedia
{
	OSDeclareDefaultStructors(AppleAPFSMedia)
};

class AppleAPFSVolume : public IOMedia
{
	OSDeclareDefaultStructors(AppleAPFSVolume)

public:
	struct apfs_info info;
};

class AppleAPFSContainerScheme : public IOPartitionScheme
{
	OSDeclareDefaultStructors(AppleAPFSContainerScheme)

	AppleAPFSMedia *child;

public:
	bool start(IOService *provider) override;
	void stop(IOService *provider) override;
	void free() override;
};

class AppleAPFSContainer : public IOPartitionScheme
{
	OSDeclareDefaultStructors(AppleAPFSContainer)

	OSArray *volumes;
	OSSet *clients;
	IORWLock *lock;
	struct media_device disk;
	bool closing;
	bool running;

	static void commit_loop(void *self, wait_result_t);
	bool open_container(IOMedia *media);
	void close_container();
	AppleAPFSVolume *volume(uint32_t index);

public:
	struct apfs_container shared;

	bool start(IOService *provider) override;
	void stop(IOService *provider) override;
	bool willTerminate(IOService *provider, IOOptionBits options) override;
	void free() override;
	bool handleOpen(IOService *client, IOOptionBits options, void *access) override;
	bool handleIsOpen(const IOService *client) const override;
	void handleClose(IOService *client, IOOptionBits options) override;
	bool publish(uint32_t index);
	int create(const struct create_request *request, uint32_t *index);
	int remove(uint32_t index);
	void set_locked(uint32_t index, bool locked);
	int role(uint32_t index, uint16_t *role);
	int find(uint16_t role, const uint8_t *group, uint32_t *index, uint32_t *dev, char *name, size_t size);
	bool name(uint32_t index, char *name, size_t size);
	OSDictionary *copy_space();
	IOReturn manage_users(uint32_t selector, IOExternalMethodArguments *args);
	IOReturn check_secret(const struct secret_request *request, uint8_t *user);
	IOReturn set_record(const struct record_request *request);
};

class AppleAPFSUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleAPFSUserClient)

	AppleAPFSContainer *container;

public:
	bool start(IOService *provider) override;
	IOReturn clientClose() override;
	IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch,
	    OSObject *target, void *reference) override;
};

OSDefineMetaClassAndStructors(org_openxnu_apfs, IOService)
OSDefineMetaClassAndStructors(AppleAPFSMedia, IOMedia)
OSDefineMetaClassAndStructors(AppleAPFSVolume, IOMedia)
OSDefineMetaClassAndStructors(AppleAPFSContainerScheme, IOPartitionScheme)
OSDefineMetaClassAndStructors(AppleAPFSContainer, IOPartitionScheme)
OSDefineMetaClassAndStructors(AppleAPFSUserClient, IOUserClient)

bool
org_openxnu_apfs::start(IOService *provider)
{
	return IOService::start(provider) && apfs_register() == 0;
}

static int
transfer(struct media_device *disk, uint64_t offset, void *buf, size_t len, bool write)
{
	uint64_t unit = disk->media->getPreferredBlockSize();
	if (unit == 0 || len == 0) {
		return EIO;
	}
	uint64_t start = offset - offset % unit;
	uint64_t size = (offset + len - start + unit - 1) / unit * unit;
	if (write && (start != offset || size != len)) {
		return EINVAL;
	}
	if (!write && start == offset && size == len) {
		IOMemoryDescriptor *target = IOMemoryDescriptor::withAddress(buf, len, kIODirectionIn);
		if (target == NULL) {
			return ENOMEM;
		}
		IOReturn status = target->prepare();
		if (status == kIOReturnSuccess) {
			status = disk->media->read(disk->client, offset, target);
			target->complete();
		}
		target->release();
		return status == kIOReturnSuccess ? 0 : EIO;
	}
	IOBufferMemoryDescriptor *data = IOBufferMemoryDescriptor::withCapacity(size,
	    write ? kIODirectionOut : kIODirectionIn);
	if (data == NULL) {
		return ENOMEM;
	}
	char *bytes = (char *)data->getBytesNoCopy() + (offset - start);
	IOReturn status;
	if (write) {
		memcpy(bytes, buf, len);
		status = disk->media->write(disk->client, start, data);
	} else {
		status = disk->media->read(disk->client, start, data);
		if (status == kIOReturnSuccess) {
			memcpy(buf, bytes, len);
		}
	}
	data->release();
	return status == kIOReturnSuccess ? 0 : EIO;
}

static uint64_t
cache_set(const struct media_device *disk, uint64_t offset)
{
	return offset / CHUNK % disk->sets;
}

static struct cached_chunk *
cached(struct media_device *disk, uint64_t offset)
{
	struct cached_chunk *set = &disk->cache[cache_set(disk, offset) * WAYS];
	for (struct cached_chunk *chunk = set; chunk < set + WAYS; chunk++) {
		if (chunk->data != NULL && chunk->offset == offset) {
			return chunk;
		}
	}
	return NULL;
}

static struct cached_chunk *
free_place(struct media_device *disk, uint64_t offset)
{
	struct cached_chunk *set = &disk->cache[cache_set(disk, offset) * WAYS];
	struct cached_chunk *oldest = NULL;
	for (struct cached_chunk *chunk = set; chunk < set + WAYS; chunk++) {
		if (!chunk->busy && (oldest == NULL || chunk->used < oldest->used)) {
			oldest = chunk;
		}
	}
	return oldest;
}

static void
free_cache(struct media_device *disk)
{
	if (disk->cache == NULL) {
		return;
	}
	for (uint64_t i = 0; i < disk->sets * WAYS; i++) {
		if (disk->cache[i].data != NULL) {
			IOFree(disk->cache[i].data, CHUNK);
		}
	}
	IOFree(disk->cache, disk->sets * WAYS * sizeof(*disk->cache));
	disk->cache = NULL;
	for (unsigned i = 0; i < CACHE_LOCKS; i++) {
		if (disk->locks[i] != NULL) {
			IOLockFree(disk->locks[i]);
			disk->locks[i] = NULL;
		}
	}
}

static void
make_cache(struct media_device *disk)
{
	uint64_t memory = 0;
	size_t size = sizeof(memory);
	if (sysctlbyname("hw.memsize", &memory, &size, NULL, 0) != 0) {
		memory = 0;
	}
	disk->sets = MIN(MAX(memory / CACHE_SHARE, CACHE_MIN), CACHE_MAX) / CHUNK / WAYS;
	disk->cache = (struct cached_chunk *)IOMalloc(disk->sets * WAYS * sizeof(*disk->cache));
	if (disk->cache != NULL) {
		bzero(disk->cache, disk->sets * WAYS * sizeof(*disk->cache));
	}
	for (unsigned i = 0; disk->cache != NULL && i < CACHE_LOCKS; i++) {
		disk->locks[i] = IOLockAlloc();
		if (disk->locks[i] == NULL) {
			free_cache(disk);
		}
	}
}

static int
read_media(struct apfs_device *device, uint64_t offset, void *buf, size_t len)
{
	struct media_device *disk = (struct media_device *)device;
	uint64_t start = offset - offset % CHUNK;
	if (disk->cache == NULL || offset + len > start + CHUNK || start + CHUNK > disk->media->getSize()) {
		return transfer(disk, offset, buf, len, false);
	}
	IOLock *lock = disk->locks[cache_set(disk, start) % CACHE_LOCKS];
	struct cached_chunk *chunk;
	IOLockLock(lock);
	while ((chunk = cached(disk, start)) != NULL && chunk->busy) {
		chunk->wanted = true;
		IOLockSleep(lock, chunk, THREAD_UNINT);
	}
	if (chunk == NULL) {
		chunk = free_place(disk, start);
		if (chunk != NULL && chunk->data == NULL) {
			chunk->data = (char *)IOMalloc(CHUNK);
		}
		if (chunk == NULL || chunk->data == NULL) {
			IOLockUnlock(lock);
			return transfer(disk, offset, buf, len, false);
		}
		chunk->offset = start;
		chunk->busy = true;
		IOLockUnlock(lock);
		int error = transfer(disk, start, chunk->data, CHUNK, false);
		IOLockLock(lock);
		chunk->busy = false;
		if (chunk->wanted) {
			chunk->wanted = false;
			IOLockWakeup(lock, chunk, false);
		}
		if (error) {
			chunk->offset = UINT64_MAX;
			chunk->used = 0;
			IOLockUnlock(lock);
			return error;
		}
	}
	chunk->used = __c11_atomic_fetch_add((_Atomic(uint64_t) *)&disk->clock, 1, __ATOMIC_RELAXED) + 1;
	memcpy(buf, chunk->data + (offset - start), len);
	IOLockUnlock(lock);
	return 0;
}

struct write_batch {
	IOLock *lock;
	size_t remaining;
	IOReturn status;
};

static void
write_batch_done(void *target, __unused void *parameter, IOReturn status, __unused UInt64 actual)
{
	struct write_batch *batch = (struct write_batch *)target;
	IOLockLock(batch->lock);
	if (status != kIOReturnSuccess && batch->status == kIOReturnSuccess) {
		batch->status = status;
	}
	if (--batch->remaining == 0) {
		IOLockWakeup(batch->lock, batch, true);
	}
	IOLockUnlock(batch->lock);
}

static void
update_cache_after_write(struct media_device *disk, uint64_t offset, const void *buf, size_t len, int error)
{
	uint64_t end = offset + len;
	for (uint64_t start = offset - offset % CHUNK; disk->cache != NULL && start < end; start += CHUNK) {
		struct cached_chunk *chunk = cached(disk, start);
		if (chunk == NULL) {
			continue;
		}
		if (error) {
			chunk->offset = UINT64_MAX;
			chunk->used = 0;
			continue;
		}
		uint64_t from = MAX(offset, start), to = MIN(end, start + CHUNK);
		memcpy(chunk->data + (from - start), (const char *)buf + (from - offset), to - from);
	}
}

static int
write_media(struct apfs_device *device, uint64_t offset, const void *buf, size_t len)
{
	struct media_device *disk = (struct media_device *)device;
	int error = transfer(disk, offset, (void *)buf, len, true);
	update_cache_after_write(disk, offset, buf, len, error);
	return error;
}

#define MAX_WRITE_BATCH 32

static int
write_many_media(struct apfs_device *device, const struct apfs_write_req *reqs, size_t count)
{
	struct media_device *disk = (struct media_device *)device;
	uint64_t unit = disk->media->getPreferredBlockSize();
	if (unit == 0) {
		return EIO;
	}
	IOLock *lock = IOLockAlloc();
	if (lock == NULL) {
		for (size_t i = 0; i < count; i++) {
			int err = write_media(device, reqs[i].offset, reqs[i].buf, reqs[i].len);
			if (err) {
				return err;
			}
		}
		return 0;
	}
	int error = 0;
	for (size_t base = 0; error == 0 && base < count; base += MAX_WRITE_BATCH) {
		size_t n = MIN(count - base, (size_t)MAX_WRITE_BATCH);
		IOBufferMemoryDescriptor *bufs[MAX_WRITE_BATCH] = {};
		size_t prepared = 0;
		for (size_t i = 0; i < n; i++) {
			const struct apfs_write_req *r = &reqs[base + i];
			if (r->len == 0 || r->offset % unit != 0 || r->len % unit != 0) {
				error = EINVAL;
				break;
			}
			bufs[i] = IOBufferMemoryDescriptor::withCapacity(r->len, kIODirectionOut);
			if (bufs[i] == NULL) {
				error = ENOMEM;
				break;
			}
			memcpy(bufs[i]->getBytesNoCopy(), r->buf, r->len);
			prepared++;
		}
		if (error == 0) {
			struct write_batch batch = { lock, prepared, kIOReturnSuccess };
			IOStorageCompletion comp = { &batch, write_batch_done, NULL };
			for (size_t i = 0; i < prepared; i++) {
				disk->media->write(disk->client, reqs[base + i].offset, bufs[i], NULL, &comp);
			}
			IOLockLock(lock);
			while (batch.remaining > 0) {
				IOLockSleep(lock, &batch, THREAD_UNINT);
			}
			IOLockUnlock(lock);
			if (batch.status != kIOReturnSuccess) {
				error = EIO;
			}
		}
		for (size_t i = 0; i < prepared; i++) {
			bufs[i]->release();
			update_cache_after_write(disk, reqs[base + i].offset, reqs[base + i].buf, reqs[base + i].len, error);
		}
	}
	IOLockFree(lock);
	return error;
}

static int
flush_media(struct apfs_device *device)
{
	struct media_device *disk = (struct media_device *)device;
	IOReturn status = disk->media->synchronize(disk->client, 0, 0);
	return status == kIOReturnSuccess || status == kIOReturnUnsupported ? 0 : EIO;
}

static int
read_uuid(IOService *client, IOMedia *media, uint8_t *uuid)
{
	struct media_device disk = { { read_media, write_media, flush_media, write_many_media }, client, media, NULL, 0, 0, {} };
	struct apfs_info info;
	struct apfs_fs *fs;
	if (!media->open(client, 0, kIOStorageAccessReader)) {
		return EBUSY;
	}
	int error = apfs_open(&disk.device, false, &fs);
	if (error == 0) {
		apfs_container_info(fs, &info);
		memcpy(uuid, info.container, sizeof(info.container));
		apfs_close(fs);
	}
	media->close(client);
	return error;
}

#undef super
#define super IOPartitionScheme

bool
AppleAPFSContainerScheme::start(IOService *provider)
{
	IOMedia *media = OSDynamicCast(IOMedia, provider);
	uuid_string_t uuid;
	if (media == NULL || OSDynamicCast(AppleAPFSMedia, provider) != NULL || !super::start(provider)) {
		return false;
	}
	uint8_t number[16] = {};
	bool ok = read_uuid(this, media, number) == 0;
	uuid_unparse_upper(number, uuid);
	if (ok) {
		child = new AppleAPFSMedia;
		ok = child != NULL && child->init(0, media->getSize(), media->getPreferredBlockSize(),
		    media->getAttributes(), true, media->isWritable(), CONTAINER_GUID);
	}
	if (ok) {
		child->setName("AppleAPFSMedia");
		child->setProperty(kIOMediaUUIDKey, uuid);
		ok = child->attach(this);
	}
	if (!ok) {
		OSSafeReleaseNULL(child);
		super::stop(provider);
		return false;
	}
	child->registerService();
	return true;
}

void
AppleAPFSContainerScheme::stop(IOService *provider)
{
	if (child != NULL) {
		child->terminate();
	}
	super::stop(provider);
}

void
AppleAPFSContainerScheme::free()
{
	OSSafeReleaseNULL(child);
	super::free();
}

static const char *
role_name(uint16_t role)
{
	switch (role) {
	case 0x0001:
		return "System";
	case 0x0002:
		return "User";
	case 0x0004:
		return "Recovery";
	case 0x0008:
		return "VM";
	case 0x0010:
		return "Preboot";
	case 0x0020:
		return "Installer";
	case 0x0040:
		return "Data";
	case 0x0080:
		return "Baseband";
	case 0x00c0:
		return "Update";
	case 0x0100:
		return "xART";
	case 0x0140:
		return "Hardware";
	case 0x0180:
		return "Backup";
	case 0x0240:
		return "Enterprise";
	case 0x02c0:
		return "Prelogin";
	default:
		return NULL;
	}
}

static void
set_strings(IOService *service, const char *key, const char *value)
{
	OSArray *array = OSArray::withCapacity(1);
	OSString *string = value != NULL ? OSString::withCString(value) : NULL;
	if (array != NULL) {
		if (string != NULL) {
			array->setObject(string);
		}
		service->setProperty(key, array);
	}
	OSSafeReleaseNULL(string);
	OSSafeReleaseNULL(array);
}

bool
AppleAPFSContainer::publish(uint32_t index)
{
	IOMedia *media = OSDynamicCast(IOMedia, getProvider());
	struct apfs_target target = { 0, index };
	struct apfs_info info;
	uuid_string_t uuid;
	char location[12];

	IORWLockWrite(lock);
	int error = apfs_volume_info(shared.fs, &target, &info);
	bool locked = error == 0 && apfs_volume_check(shared.fs, &target) == ENEEDAUTH;
	IORWLockUnlock(lock);
	AppleAPFSVolume *volume = error == 0 ? new AppleAPFSVolume : NULL;
	if (volume == NULL) {
		return false;
	}
	if (!volume->init(0, media->getSize(), info.block_size, media->getAttributes(), false, media->isWritable(),
	    VOLUME_GUID)) {
		volume->release();
		return false;
	}
	volume->info = info;
	snprintf(location, sizeof(location), "%u", index + 1);
	volume->setName(info.name[0] != 0 ? info.name : "Untitled");
	volume->setLocation(location);
	volume->setProperty(PARTITION_ID, index + 1, 32);
	volume->setProperty("FullName", info.name);
	uuid_unparse_upper(info.uuid, uuid);
	volume->setProperty(kIOMediaUUIDKey, uuid);
	uuid_unparse_upper(info.group, uuid);
	volume->setProperty("VolGroupUUID", uuid);
	volume->setProperty("RoleValue", info.role, 16);
	set_strings(volume, "Role", role_name(info.role));
	volume->setProperty("Status", "Online");
	volume->setProperty("Sealed", info.sealed ? "Yes" : "No");
	volume->setProperty("CaseSensitive", !info.case_insensitive);
	volume->setProperty("Encrypted", info.encrypted);
	volume->setProperty("Locked", locked);
	if (info.role == ROLE_SYSTEM) {
		volume->setProperty("VolBootable", true);
	}
	bool ok = volume->attach(this);
	if (ok) {
		if (info.role == ROLE_PREBOOT) {
			char path[280];
			snprintf(path, sizeof(path), "%s@%s", volume->getName(), location);
			set_strings(this, "IOAPFSPreBootDevice", path);
		}
		IORWLockWrite(lock);
		volumes->setObject(volume);
		IORWLockUnlock(lock);
		volume->registerService();
	}
	volume->release();
	return ok;
}

bool
AppleAPFSContainer::handleOpen(IOService *client, IOOptionBits, void *)
{
	return !closing && clients->setObject(client);
}

bool
AppleAPFSContainer::handleIsOpen(const IOService *client) const
{
	return client != NULL ? clients->containsObject(client) : clients->getCount() != 0;
}

void
AppleAPFSContainer::handleClose(IOService *client, IOOptionBits)
{
	clients->removeObject(client);
}

void
AppleAPFSContainer::commit_loop(void *context, wait_result_t)
{
	AppleAPFSContainer *self = (AppleAPFSContainer *)context;
	AbsoluteTime deadline;
	lck_rw_t *shared = self->shared.lock;

	IORWLockWrite(self->lock);
	while (!self->closing) {
		clock_interval_to_deadline(COMMIT_SECONDS, kSecondScale, (uint64_t *)&deadline);
		lck_rw_sleep_deadline(shared, LCK_SLEEP_EXCLUSIVE, &self->closing, THREAD_UNINT, deadline);
		if (!self->closing && apfs_has_changes(self->shared.fs)) {
			int error = apfs_commit(self->shared.fs, false);
			if (error) {
				IOLog("apfs: changes were not written: error %d\n", error);
				break;
			}
		}
	}
	self->running = false;
	thread_wakeup(&self->running);
	IORWLockUnlock(self->lock);
	thread_terminate(current_thread());
}

bool
AppleAPFSContainer::open_container(IOMedia *media)
{
	bool writable = media->isWritable();
	thread_t thread;

	disk.device = { read_media, write_media, flush_media, write_many_media };
	disk.client = this;
	disk.media = media;
	make_cache(&disk);
	if (writable && !media->open(this, 0, kIOStorageAccessReaderWriter | kIOStorageAccessSharedLock)) {
		writable = false;
	}
	if (!writable && !media->open(this, 0, kIOStorageAccessReader)) {
		return false;
	}
	if (apfs_open(&disk.device, writable, &shared.fs) != 0) {
		shared.fs = NULL;
		media->close(this);
		return false;
	}
	running = writable;
	if (writable && kernel_thread_start(commit_loop, this, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	} else {
		running = false;
	}
	return true;
}

void
AppleAPFSContainer::close_container()
{
	if (shared.fs == NULL) {
		return;
	}
	IORWLockWrite(lock);
	closing = true;
	thread_wakeup(&closing);
	while (running) {
		lck_rw_sleep(shared.lock, LCK_SLEEP_EXCLUSIVE, &running, THREAD_UNINT);
	}
	apfs_close(shared.fs);
	shared.fs = NULL;
	IORWLockUnlock(lock);
	disk.media->close(this);
}

bool
AppleAPFSContainer::start(IOService *provider)
{
	IOMedia *media = OSDynamicCast(IOMedia, provider);
	struct apfs_info info;
	uuid_string_t uuid;
	if (media == NULL || !super::start(provider)) {
		return false;
	}
	volumes = OSArray::withCapacity(4);
	clients = OSSet::withCapacity(4);
	lock = IORWLockAlloc();
	shared.owner = this;
	shared.lock = lock != NULL ? IORWLockGetMachLock(lock) : NULL;
	if (volumes == NULL || clients == NULL || lock == NULL || !open_container(media)) {
		super::stop(provider);
		return false;
	}
	apfs_container_info(shared.fs, &info);
	uint32_t count = apfs_volume_count(shared.fs);
	uuid_unparse_upper(info.container, uuid);
	setProperty("UUID", uuid);
	setProperty("ContainerBlockSize", info.block_size, 32);
	setProperty("Status", "Online");
	setProperty("IOUserClientClass", "AppleAPFSUserClient");
	for (uint32_t index = 0; index < count; index++) {
		publish(index);
	}
	registerService();
	return true;
}

bool
AppleAPFSContainer::willTerminate(IOService *provider, IOOptionBits options)
{
	if (clients == NULL || clients->getCount() == 0) {
		close_container();
	}
	return super::willTerminate(provider, options);
}

void
AppleAPFSContainer::stop(IOService *provider)
{
	for (unsigned i = 0; volumes != NULL && i < volumes->getCount(); i++) {
		((IOMedia *)volumes->getObject(i))->terminate();
	}
	close_container();
	super::stop(provider);
}

void
AppleAPFSContainer::free()
{
	free_cache(&disk);
	if (lock != NULL) {
		IORWLockFree(lock);
	}
	OSSafeReleaseNULL(volumes);
	OSSafeReleaseNULL(clients);
	super::free();
}

/* The container is locked. */
AppleAPFSVolume *
AppleAPFSContainer::volume(uint32_t index)
{
	for (unsigned i = 0; i < volumes->getCount(); i++) {
		AppleAPFSVolume *volume = (AppleAPFSVolume *)volumes->getObject(i);
		if (volume->info.index == index) {
			return volume;
		}
	}
	return NULL;
}

int
AppleAPFSContainer::remove(uint32_t index)
{
	IORWLockWrite(lock);
	AppleAPFSVolume *found = volume(index);
	int error = found == NULL || shared.fs == NULL ? ENOENT : 0;
	if (error == 0 && (clients->containsObject(found) || apfs_is_mounted(&shared, index))) {
		error = EBUSY;
	}
	if (error == 0) {
		error = apfs_delete_volume(shared.fs, index, apfs_now());
	}
	if (error == 0) {
		found->retain();
		volumes->removeObject(volumes->getNextIndexOfObject(found, 0));
	}
	IORWLockUnlock(lock);
	if (error == 0) {
		found->terminate();
		found->release();
	}
	IOLog("apfs: delete volume %u: error %d\n", index, error);
	return error;
}

void
AppleAPFSContainer::set_locked(uint32_t index, bool locked)
{
	IORWLockWrite(lock);
	AppleAPFSVolume *found = volume(index);
	if (found != NULL) {
		found->setProperty("Locked", locked);
	}
	IORWLockUnlock(lock);
}

int
AppleAPFSContainer::role(uint32_t index, uint16_t *role)
{
	IORWLockWrite(lock);
	AppleAPFSVolume *found = volume(index);
	if (found != NULL) {
		*role = found->info.role;
	}
	IORWLockUnlock(lock);
	return found != NULL ? 0 : ENOENT;
}

int
AppleAPFSContainer::find(uint16_t role, const uint8_t *group, uint32_t *index, uint32_t *dev, char *name, size_t size)
{
	static const uint8_t none[16] = {};
	bool grouped = (role == ROLE_SYSTEM || role == ROLE_DATA) && memcmp(group, none, sizeof(none)) != 0;
	int error = ENOENT;
	IORWLockWrite(lock);
	for (unsigned i = 0; error != 0 && i < volumes->getCount(); i++) {
		AppleAPFSVolume *volume = (AppleAPFSVolume *)volumes->getObject(i);
		OSNumber *major = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
		OSNumber *minor = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
		OSString *device = OSDynamicCast(OSString, volume->getProperty(kIOBSDNameKey));
		if (grouped && memcmp(volume->info.group, group, sizeof(none)) != 0) {
			continue;
		}
		if (volume->info.role == role && major != NULL && minor != NULL && device != NULL) {
			*index = volume->info.index;
			*dev = (uint32_t)makedev(major->unsigned32BitValue(), minor->unsigned32BitValue());
			strlcpy(name, device->getCStringNoCopy(), size);
			error = 0;
		}
	}
	IORWLockUnlock(lock);
	return error;
}

bool
AppleAPFSContainer::name(uint32_t index, char *name, size_t size)
{
	bool found = false;
	IORWLockWrite(lock);
	for (unsigned i = 0; !found && i < volumes->getCount(); i++) {
		AppleAPFSVolume *volume = (AppleAPFSVolume *)volumes->getObject(i);
		OSString *device = OSDynamicCast(OSString, volume->getProperty(kIOBSDNameKey));
		if (volume->info.index == index && device != NULL) {
			strlcpy(name, device->getCStringNoCopy(), size);
			found = true;
		}
	}
	IORWLockUnlock(lock);
	return found;
}

static void
resolve_secret(char *secret, uint64_t *len)
{
	uint8_t id[16];
	size_t size = MAX_SECRET;
	OSDictionary *match = *len == sizeof(id) ? IOService::serviceMatching("AppleCredentialManager") : NULL;
	IOService *manager = match != NULL ? IOService::copyMatchingService(match) : NULL;
	OSSafeReleaseNULL(match);
	if (manager == NULL) {
		return;
	}
	memcpy(id, secret, sizeof(id));
	if (manager->callPlatformFunction("org_openxnu_passphrase", false, id, secret, &size, NULL) == kIOReturnSuccess) {
		*len = size;
	}
	manager->release();
}

static int
copy_secret(uint64_t from, uint64_t *len, char **out)
{
	*out = NULL;
	if (*len == 0 || *len > MAX_SECRET) {
		return EINVAL;
	}
	*out = (char *)IOMallocData(MAX_SECRET);
	if (*out == NULL) {
		return ENOMEM;
	}
	int error = copyin((user_addr_t)from, *out, (size_t)*len);
	if (error == 0) {
		resolve_secret(*out, len);
	}
	return error;
}

static void
free_secret(char *secret)
{
	if (secret != NULL) {
		memset_s(secret, MAX_SECRET, 0, MAX_SECRET);
		IOFreeData(secret, MAX_SECRET);
	}
}

int
AppleAPFSContainer::create(const struct create_request *request, uint32_t *index)
{
	static const uint8_t none[16] = {};
	struct apfs_info info = {};

	info.role = request->role;
	info.case_insensitive = !(request->flags & CREATE_CASE_SENSITIVE);
	strlcpy(info.name, request->name, sizeof(info.name));
	memcpy(info.uuid, request->uuid, sizeof(info.uuid));
	if (memcmp(info.uuid, none, sizeof(none)) == 0) {
		uuid_generate_random(info.uuid);
	}
	char *secret = (char *)IOMallocData(MAX_SECRET);
	uint64_t len = request->secret_len;
	if (secret == NULL || len > sizeof(request->secret)) {
		free_secret(secret);
		return secret == NULL ? ENOMEM : EINVAL;
	}
	memcpy(secret, request->secret, (size_t)len);
	resolve_secret(secret, &len);
	IORWLockWrite(lock);
	int error = shared.fs == NULL ? ENXIO : apfs_create_volume(shared.fs, &info, secret, (size_t)len, apfs_now());
	if (error == 0) {
		error = apfs_commit(shared.fs, false);
	}
	IORWLockUnlock(lock);
	free_secret(secret);
	if (error == 0 && !publish(info.index)) {
		error = EIO;
	}
	*index = info.index;
	IOLog("apfs: create volume \"%s\" role 0x%x: index %u, error %d\n", info.name, info.role, info.index, error);
	return error;
}

static void
set_number(OSDictionary *dictionary, const char *key, uint64_t value, unsigned bits)
{
	OSNumber *number = OSNumber::withNumber(value, bits);
	if (number != NULL) {
		dictionary->setObject(key, number);
		number->release();
	}
}

static void
add_entry(OSDictionary *report, IORegistryEntry *media, OSDictionary *entry)
{
	OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
	if (name != NULL) {
		report->setObject(name, entry);
	}
	entry->release();
}

OSDictionary *
AppleAPFSContainer::copy_space()
{
	OSDictionary *report = OSDictionary::withCapacity(8);
	struct apfs_info info;

	if (report == NULL) {
		return NULL;
	}
	IORWLockWrite(lock);
	if (shared.fs == NULL) {
		IORWLockUnlock(lock);
		return report;
	}
	for (unsigned i = 0; i < volumes->getCount(); i++) {
		AppleAPFSVolume *volume = (AppleAPFSVolume *)volumes->getObject(i);
		struct apfs_target target = { 0, volume->info.index };
		OSDictionary *entry = OSDictionary::withCapacity(6);
		if (entry == NULL || apfs_volume_info(shared.fs, &target, &info) != 0) {
			OSSafeReleaseNULL(entry);
			continue;
		}
		set_number(entry, "fs_size", info.blocks * info.block_size, 64);
		set_number(entry, "fs_reserve", 0, 64);
		set_number(entry, "fs_quota", 0, 64);
		set_number(entry, "fs_free", info.free * info.block_size, 64);
		set_number(entry, "fs_used", info.used * info.block_size, 64);
		set_number(entry, "Role", info.role, 16);
		add_entry(report, volume, entry);
	}
	apfs_container_info(shared.fs, &info);
	OSDictionary *entry = OSDictionary::withCapacity(8);
	if (entry != NULL) {
		set_number(entry, "blksize", info.block_size, 64);
		set_number(entry, "size", info.blocks * info.block_size, 64);
		set_number(entry, "reserve", 0, 64);
		set_number(entry, "free", info.free * info.block_size, 64);
		set_number(entry, "used", (info.blocks - info.free) * info.block_size, 64);
		set_number(entry, "Volume count", volumes->getCount(), 32);
		add_entry(report, getProvider(), entry);
	}
	IORWLockUnlock(lock);
	return report;
}

static IOReturn
to_return(int error)
{
	switch (error) {
	case 0:
		return kIOReturnSuccess;
	case ENOENT:
		return kIOReturnNotFound;
	case EAUTH:
	case EPERM:
		return kIOReturnNotPermitted;
	case EBUSY:
		return kIOReturnBusy;
	case EROFS:
		return kIOReturnNotWritable;
	case ENOTSUP:
		return kIOReturnUnsupported;
	case ENOSPC:
		return kIOReturnNoSpace;
	default:
		return kIOReturnError;
	}
}

static bool
collect(void *context, const char *data, size_t len)
{
	struct collected *all = (struct collected *)context;
	if (len > all->size - all->used) {
		return false;
	}
	memcpy(all->data + all->used, data, len);
	all->used += len;
	return true;
}

IOReturn
AppleAPFSContainer::check_secret(const struct secret_request *request, uint8_t *user)
{
	static const uint8_t any[16] = {};
	const uint8_t *wanted = memcmp(request->user, any, sizeof(any)) != 0 ? request->user : NULL;
	uint64_t len = request->len;
	char *secret;
	int error = copy_secret(request->secret, &len, &secret);
	if (error == 0) {
		IORWLockWrite(lock);
		error = apfs_check_secret(shared.fs, request->index, wanted, secret, (size_t)len, user);
		if (error == 0 && !request->only_check) {
			error = apfs_unlock(shared.fs, request->index, secret, (size_t)len);
			AppleAPFSVolume *found = volume(request->index);
			if (error == 0 && found != NULL) {
				found->setProperty("Locked", false);
			}
		}
		IORWLockUnlock(lock);
	}
	free_secret(secret);
	return to_return(error);
}

IOReturn
AppleAPFSContainer::set_record(const struct record_request *request)
{
	struct { uint64_t data, len; } record;
	uint64_t len = request->len;
	uint8_t user[16], known_user[16];
	char *known = NULL, *secret = NULL;
	int error = 0;

	if (request->kind == RECORD_HINT) {
		if (len != 0) {
			error = copy_secret(request->secret, &len, &secret);
		}
		if (error == 0) {
			IORWLockWrite(lock);
			error = shared.fs == NULL ? ENXIO : apfs_set_secret_hint(shared.fs, request->index, request->user,
			    secret, (size_t)len, apfs_now());
			IORWLockUnlock(lock);
		}
		free_secret(secret);
		return to_return(error);
	}
	if (request->kind != RECORD_SECRET || request->count != 1) {
		IOLog("apfs: unsupported unlock record %u, %u users\n", request->kind, request->count);
		return kIOReturnUnsupported;
	}
	error = copyin((user_addr_t)request->users, user, sizeof(user));
	if (error == 0) {
		uint64_t place;
		error = copyin((user_addr_t)request->records, &place, sizeof(place));
		if (error == 0) {
			error = copyin((user_addr_t)place, &record, sizeof(record));
		}
	}
	if (error == 0) {
		error = copy_secret(request->secret, &len, &known);
	}
	if (error == 0) {
		error = copy_secret(record.data, &record.len, &secret);
	}
	if (error == 0) {
		IORWLockWrite(lock);
		error = shared.fs == NULL ? ENXIO :
		    apfs_check_secret(shared.fs, request->index, request->user, known, (size_t)len, known_user);
		if (error == 0) {
			error = apfs_set_secret(shared.fs, request->index, known, (size_t)len, user, secret,
			    (size_t)record.len, apfs_now());
		}
		if (error == 0) {
			error = apfs_commit(shared.fs, false);
		}
		IORWLockUnlock(lock);
	}
	free_secret(known);
	free_secret(secret);
	if (error) {
		IOLog("apfs: changing a password: error %d\n", error);
	}
	return to_return(error);
}

template <typename T>
static bool
read_request(const IOExternalMethodArguments *args, T *request)
{
	if (args->structureInput == NULL || args->structureInputSize < sizeof(*request)) {
		return false;
	}
	memcpy(request, args->structureInput, sizeof(*request));
	return true;
}

static IOReturn
reply(IOExternalMethodArguments *args, const void *data, size_t size)
{
	if (args->structureOutput == NULL || args->structureOutputSize < size) {
		return kIOReturnNoSpace;
	}
	memcpy(args->structureOutput, data, size);
	args->structureOutputSize = (uint32_t)size;
	return kIOReturnSuccess;
}

IOReturn
AppleAPFSContainer::manage_users(uint32_t selector, IOExternalMethodArguments *args)
{
	uint32_t index;
	struct user_request request;
	struct { uint64_t size; char data[MAX_RECORD]; } found = {};
	struct collected all = { found.data, sizeof(found.data), 0 };

	if (!read_request(args, &index)) {
		return kIOReturnBadArgument;
	}
	struct apfs_target target = { 0, index };
	if ((selector == SELECT_USER_RECORD || selector == SELECT_REMOVE_USER) && !read_request(args, &request)) {
		return kIOReturnBadArgument;
	}
	IORWLockWrite(lock);
	int error = shared.fs == NULL ? ENXIO : 0;
	if (error == 0) {
		switch (selector) {
		case SELECT_USERS:
		case SELECT_USERS_SIZE:
			error = apfs_secret_users(shared.fs, index, collect, &all);
			break;
		case SELECT_USER_RECORD:
			error = request.kind == RECORD_HINT ? apfs_secret_hint(shared.fs, index, request.user, collect, &all) :
			    request.kind == RECORD_SECRET ? apfs_secret_record(shared.fs, index, request.user, collect, &all) :
			    ENOTSUP;
			break;
		case SELECT_REMOVE_USER:
			error = request.kind == RECORD_HINT ?
			    apfs_set_secret_hint(shared.fs, index, request.user, NULL, 0, apfs_now()) :
			    apfs_remove_secret(shared.fs, index, request.user, apfs_now());
			break;
		case SELECT_KEY_STATE: {
			struct apfs_info info;
			error = apfs_volume_info(shared.fs, &target, &info);
			found.data[0] = error == 0 && info.encrypted;
			break;
		}
		}
	}
	IORWLockUnlock(lock);
	if (error) {
		return to_return(error);
	}
	uint64_t size = sizeof(found.size) + all.used;
	switch (selector) {
	case SELECT_USERS_SIZE:
		return reply(args, &size, sizeof(size));
	case SELECT_USERS:
		found.size = all.used / 16;
		return reply(args, &found, (size_t)size);
	case SELECT_USER_RECORD:
		found.size = all.used;
		return reply(args, &found, (size_t)size);
	case SELECT_KEY_STATE:
		return reply(args, found.data, 2);
	default:
		return kIOReturnSuccess;
	}
}

#undef super
#define super IOUserClient

bool
AppleAPFSUserClient::start(IOService *provider)
{
	container = OSDynamicCast(AppleAPFSContainer, provider);
	return container != NULL && super::start(provider);
}

IOReturn
AppleAPFSUserClient::clientClose()
{
	terminate();
	return kIOReturnSuccess;
}

IOReturn
AppleAPFSUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
    OSObject *, void *)
{
	if (selector == SELECT_CREATE) {
		struct create_request request;
		uint32_t index;
		if (args->structureInput == NULL || args->structureInputSize < sizeof(request) ||
		    args->structureOutput == NULL || args->structureOutputSize < sizeof(index)) {
			return kIOReturnBadArgument;
		}
		if (clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
			return kIOReturnNotPrivileged;
		}
		memcpy(&request, args->structureInput, sizeof(request));
		request.name[sizeof(request.name) - 1] = 0;
		int error = container->create(&request, &index);
		if (error) {
			return error == ENOSPC ? kIOReturnNoSpace : kIOReturnError;
		}
		memcpy(args->structureOutput, &index, sizeof(index));
		args->structureOutputSize = sizeof(index);
		return kIOReturnSuccess;
	}
	if (selector == SELECT_ROLE) {
		uint32_t index;
		if (args->structureInput == NULL || args->structureInputSize < sizeof(index) ||
		    args->structureOutput == NULL || args->structureOutputSize < sizeof(uint16_t)) {
			return kIOReturnBadArgument;
		}
		memcpy(&index, args->structureInput, sizeof(index));
		uint16_t role;
		if (container->role(index, &role) != 0) {
			return kIOReturnNotFound;
		}
		memcpy(args->structureOutput, &role, sizeof(role));
		args->structureOutputSize = sizeof(uint16_t);
		return kIOReturnSuccess;
	}
	if (selector == SELECT_SPACE) {
		if (args->structureVariableOutputData == NULL) {
			return kIOReturnBadArgument;
		}
		OSDictionary *report = container->copy_space();
		OSSerialize *data = OSSerialize::withCapacity(4096);
		bool ok = report != NULL && data != NULL && report->serialize(data);
		OSSafeReleaseNULL(report);
		if (!ok) {
			OSSafeReleaseNULL(data);
			return kIOReturnNoMemory;
		}
		*args->structureVariableOutputData = data;
		return kIOReturnSuccess;
	}
	switch (selector) {
	case SELECT_DELETE: {
		uint32_t index;
		if (!read_request(args, &index)) {
			return kIOReturnBadArgument;
		}
		if (clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
			return kIOReturnNotPrivileged;
		}
		return to_return(container->remove(index));
	}
	case SELECT_USER_RECORD:
	case SELECT_REMOVE_USER:
		if (clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
			return kIOReturnNotPrivileged;
		}
	/* FALLTHROUGH */
	case SELECT_USERS:
	case SELECT_USERS_SIZE:
	case SELECT_KEY_STATE:
		return container->manage_users(selector, args);
	case SELECT_USER_STATE: {
		static const uint8_t no_delay[8] = {};
		return reply(args, no_delay, sizeof(no_delay));
	}
	case SELECT_CRYPTO: {
		static const uint8_t idle[32] = {};
		uint32_t request[2];
		if (!read_request(args, &request)) {
			return kIOReturnBadArgument;
		}
		return request[1] == CRYPTO_PROGRESS ? reply(args, idle, sizeof(idle)) : kIOReturnUnsupported;
	}
	case SELECT_CHECK_SECRET: {
		struct secret_request request;
		uint8_t user[16];
		if (!read_request(args, &request)) {
			return kIOReturnBadArgument;
		}
		IOReturn result = container->check_secret(&request, user);
		if (result != kIOReturnSuccess || args->structureOutputSize < sizeof(user)) {
			return result;
		}
		return reply(args, user, sizeof(user));
	}
	case SELECT_ADD_USER: {
		struct record_request request;
		if (!read_request(args, &request)) {
			return kIOReturnBadArgument;
		}
		if (clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
			return kIOReturnNotPrivileged;
		}
		return container->set_record(&request);
	}
	}
	IOLog("apfs: unsupported user client request %u, %u bytes in, %u out\n", selector, args->structureInputSize,
	    args->structureOutputSize);
	return kIOReturnUnsupported;
}

extern "C" struct apfs_container *
apfs_media_retain(uint32_t dev, uint32_t *index)
{
	struct apfs_container *found = NULL;
	OSDictionary *match = IOService::serviceMatching("AppleAPFSVolume");
	OSIterator *services = match != NULL ? IOService::getMatchingServices(match) : NULL;
	OSSafeReleaseNULL(match);
	while (services != NULL && found == NULL) {
		AppleAPFSVolume *volume = OSDynamicCast(AppleAPFSVolume, services->getNextObject());
		if (volume == NULL) {
			break;
		}
		OSNumber *major = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
		OSNumber *minor = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
		AppleAPFSContainer *container = OSDynamicCast(AppleAPFSContainer, volume->getProvider());
		if (major != NULL && minor != NULL && container != NULL && container->shared.fs != NULL &&
		    makedev(major->unsigned32BitValue(), minor->unsigned32BitValue()) == (int)dev) {
			container->retain();
			*index = volume->info.index;
			found = &container->shared;
		}
	}
	OSSafeReleaseNULL(services);
	return found;
}

extern "C" void
apfs_media_hold(struct apfs_container *shared)
{
	((AppleAPFSContainer *)shared->owner)->retain();
}

extern "C" void
apfs_media_set_locked(struct apfs_container *shared, uint32_t index, bool locked)
{
	((AppleAPFSContainer *)shared->owner)->set_locked(index, locked);
}

extern "C" int
apfs_media_find(struct apfs_container *shared, uint16_t role, const uint8_t group[16], uint32_t *index, uint32_t *dev,
    char *name, size_t size)
{
	return ((AppleAPFSContainer *)shared->owner)->find(role, group, index, dev, name, size);
}

extern "C" bool
apfs_media_name(struct apfs_container *shared, uint32_t index, char *name, size_t size)
{
	return ((AppleAPFSContainer *)shared->owner)->name(index, name, size);
}

extern "C" void
apfs_media_release(struct apfs_container *shared)
{
	((AppleAPFSContainer *)shared->owner)->release();
}
