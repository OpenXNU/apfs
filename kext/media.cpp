#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/storage/IOMedia.h>
#include <IOKit/storage/IOPartitionScheme.h>
#include <sys/errno.h>
#include <sys/types.h>
#include <uuid/uuid.h>

#include "apfs.h"

#define CONTAINER_GUID "EF57347C-0000-11AA-AA11-00306543ECAC"
#define VOLUME_GUID "41504653-0000-11AA-AA11-00306543ECAC"
#define PARTITION_ID "Partition ID"
#define BLOCK 4096
#define CACHE_BLOCKS 4096
#define COMMIT_SECONDS 5

enum {
	ROLE_SYSTEM = 0x0001,
	ROLE_PREBOOT = 0x0010,
	ROLE_DATA = 0x0040,
};

enum {
	SELECT_CREATE = 0,
	SELECT_SPACE = 8,
	SELECT_ROLE = 9,
};

struct cached_block {
	uint64_t offset;
	char *data;
};

struct media_device {
	struct apfs_device device;
	IOService *client;
	IOMedia *media;
	struct cached_block *cache;
};

struct create_request {
	uint8_t uuid[16];
	uint8_t unknown[38];
	uint16_t role;
	char name[256];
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
	IOLock *lock;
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
	int role(uint32_t index, uint16_t *role);
	int find(uint16_t role, const uint8_t *group, uint32_t *index, uint32_t *dev, char *name, size_t size);
	OSDictionary *copy_space();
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

static struct cached_block *
cached(struct media_device *disk, uint64_t offset)
{
	return disk->cache != NULL ? &disk->cache[offset / BLOCK % CACHE_BLOCKS] : NULL;
}

/* Keeps single blocks, which are mostly nodes of the trees. */
static int
read_media(struct apfs_device *device, uint64_t offset, void *buf, size_t len)
{
	struct media_device *disk = (struct media_device *)device;
	uint64_t start = offset - offset % BLOCK;
	struct cached_block *slot = cached(disk, offset);
	if (slot == NULL || offset + len > start + BLOCK) {
		return transfer(disk, offset, buf, len, false);
	}
	if (slot->data == NULL) {
		slot->data = (char *)IOMalloc(BLOCK);
		slot->offset = UINT64_MAX;
		if (slot->data == NULL) {
			return transfer(disk, offset, buf, len, false);
		}
	}
	if (slot->offset != start) {
		slot->offset = UINT64_MAX;
		int error = transfer(disk, start, slot->data, BLOCK, false);
		if (error) {
			return error;
		}
		slot->offset = start;
	}
	memcpy(buf, slot->data + (offset - start), len);
	return 0;
}

static int
write_media(struct apfs_device *device, uint64_t offset, const void *buf, size_t len)
{
	struct media_device *disk = (struct media_device *)device;
	int error = transfer(disk, offset, (void *)buf, len, true);
	for (uint64_t at = offset - offset % BLOCK; at < offset + len; at += BLOCK) {
		struct cached_block *slot = cached(disk, at);
		if (slot == NULL || slot->data == NULL || slot->offset != at) {
			continue;
		}
		if (error == 0 && at >= offset && at + BLOCK <= offset + len) {
			memcpy(slot->data, (const char *)buf + (at - offset), BLOCK);
		} else {
			slot->offset = UINT64_MAX;
		}
	}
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
	struct media_device disk = { { read_media, write_media, flush_media }, client, media, NULL };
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

	IOLockLock(lock);
	int error = apfs_volume_info(shared.fs, &target, &info);
	IOLockUnlock(lock);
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
		IOLockLock(lock);
		volumes->setObject(volume);
		IOLockUnlock(lock);
		volume->registerService();
	}
	volume->release();
	return ok;
}

/* Volumes share one open of the container, which this object keeps for itself. */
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

	IOLockLock(self->lock);
	while (!self->closing) {
		clock_interval_to_deadline(COMMIT_SECONDS, kSecondScale, (uint64_t *)&deadline);
		IOLockSleepDeadline(self->lock, &self->closing, deadline, THREAD_UNINT);
		if (!self->closing && apfs_has_changes(self->shared.fs)) {
			int error = apfs_commit(self->shared.fs, false);
			if (error) {
				IOLog("apfs: changes were not written: error %d\n", error);
				break;
			}
		}
	}
	self->running = false;
	IOLockWakeup(self->lock, &self->running, false);
	IOLockUnlock(self->lock);
	thread_terminate(current_thread());
}

bool
AppleAPFSContainer::open_container(IOMedia *media)
{
	bool writable = media->isWritable();
	thread_t thread;

	disk.device = { read_media, write_media, flush_media };
	disk.client = this;
	disk.media = media;
	disk.cache = (struct cached_block *)IOMalloc(CACHE_BLOCKS * sizeof(*disk.cache));
	if (disk.cache != NULL) {
		bzero(disk.cache, CACHE_BLOCKS * sizeof(*disk.cache));
	}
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
	IOLockLock(lock);
	closing = true;
	IOLockWakeup(lock, &closing, false);
	while (running) {
		IOLockSleep(lock, &running, THREAD_UNINT);
	}
	apfs_close(shared.fs);
	shared.fs = NULL;
	IOLockUnlock(lock);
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
	lock = IOLockAlloc();
	shared.owner = this;
	shared.lock = lock != NULL ? IOLockGetMachLock(lock) : NULL;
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
	for (unsigned i = 0; disk.cache != NULL && i < CACHE_BLOCKS; i++) {
		if (disk.cache[i].data != NULL) {
			IOFree(disk.cache[i].data, BLOCK);
		}
	}
	if (disk.cache != NULL) {
		IOFree(disk.cache, CACHE_BLOCKS * sizeof(*disk.cache));
	}
	if (lock != NULL) {
		IOLockFree(lock);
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
AppleAPFSContainer::role(uint32_t index, uint16_t *role)
{
	IOLockLock(lock);
	AppleAPFSVolume *found = volume(index);
	if (found != NULL) {
		*role = found->info.role;
	}
	IOLockUnlock(lock);
	return found != NULL ? 0 : ENOENT;
}

int
AppleAPFSContainer::find(uint16_t role, const uint8_t *group, uint32_t *index, uint32_t *dev, char *name, size_t size)
{
	static const uint8_t none[16] = {};
	bool grouped = (role == ROLE_SYSTEM || role == ROLE_DATA) && memcmp(group, none, sizeof(none)) != 0;
	int error = ENOENT;
	IOLockLock(lock);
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
	IOLockUnlock(lock);
	return error;
}

int
AppleAPFSContainer::create(const struct create_request *request, uint32_t *index)
{
	static const uint8_t none[16] = {};
	struct apfs_info info = {};

	info.role = request->role;
	info.case_insensitive = true;
	strlcpy(info.name, request->name, sizeof(info.name));
	memcpy(info.uuid, request->uuid, sizeof(info.uuid));
	if (memcmp(info.uuid, none, sizeof(none)) == 0) {
		uuid_generate_random(info.uuid);
	}
	IOLockLock(lock);
	int error = shared.fs == NULL ? ENXIO : apfs_create_volume(shared.fs, &info, apfs_now());
	if (error == 0) {
		error = apfs_commit(shared.fs, false);
	}
	IOLockUnlock(lock);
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
	IOLockLock(lock);
	if (shared.fs == NULL) {
		IOLockUnlock(lock);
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
	IOLockUnlock(lock);
	return report;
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

extern "C" int
apfs_media_find(struct apfs_container *shared, uint16_t role, const uint8_t group[16], uint32_t *index, uint32_t *dev,
    char *name, size_t size)
{
	return ((AppleAPFSContainer *)shared->owner)->find(role, group, index, dev, name, size);
}

extern "C" void
apfs_media_release(struct apfs_container *shared)
{
	((AppleAPFSContainer *)shared->owner)->release();
}
