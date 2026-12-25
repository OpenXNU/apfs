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
#define MIN_BLOCK 4096

enum {
	ROLE_SYSTEM = 0x0001,
	ROLE_PREBOOT = 0x0010,
};

enum {
	SELECT_SPACE = 8,
	SELECT_ROLE = 9,
};

struct media_device {
	struct apfs_device device;
	IOService *client;
	IOMedia *media;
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

public:
	struct apfs_info info;

	bool start(IOService *provider) override;
	void stop(IOService *provider) override;
	void free() override;
	void publish(const struct apfs_info *volume);
	AppleAPFSVolume *volume(uint32_t index);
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
read_media(struct apfs_device *device, uint64_t offset, void *buf, size_t len)
{
	struct media_device *disk = (struct media_device *)device;
	uint64_t unit = disk->media->getPreferredBlockSize();
	if (unit == 0 || len == 0) {
		return EIO;
	}
	uint64_t start = offset - offset % unit;
	uint64_t size = (offset + len - start + unit - 1) / unit * unit;
	IOBufferMemoryDescriptor *data = IOBufferMemoryDescriptor::withCapacity(size, kIODirectionIn);
	if (data == NULL) {
		return ENOMEM;
	}
	IOReturn status = disk->media->read(disk->client, start, data);
	if (status == kIOReturnSuccess) {
		memcpy(buf, (const char *)data->getBytesNoCopy() + (offset - start), len);
	}
	data->release();
	return status == kIOReturnSuccess ? 0 : EIO;
}

static int
scan(IOService *client, IOMedia *media, struct apfs_info *info, apfs_volume_fn *callback, void *context)
{
	struct media_device disk = { { read_media }, client, media };
	if (!media->open(client, 0, kIOStorageAccessReader)) {
		return EBUSY;
	}
	int error = apfs_scan(&disk.device, info, callback, context);
	media->close(client);
	return error;
}

static void
ignore_volume(void *, const struct apfs_info *)
{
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
	struct apfs_info info = {};
	bool ok = scan(this, media, &info, ignore_volume, NULL) == 0;
	uuid_unparse_upper(info.container, uuid);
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

void
AppleAPFSContainer::publish(const struct apfs_info *from)
{
	IOMedia *media = OSDynamicCast(IOMedia, getProvider());
	AppleAPFSVolume *volume = new AppleAPFSVolume;
	uuid_string_t uuid;
	char location[12];

	if (volume == NULL) {
		return;
	}
	if (!volume->init(0, media->getSize(), from->block_size, media->getAttributes(), false, media->isWritable(),
	    VOLUME_GUID)) {
		volume->release();
		return;
	}
	volume->info = *from;
	snprintf(location, sizeof(location), "%u", from->index + 1);
	volume->setName(from->name[0] != 0 ? from->name : "Untitled");
	volume->setLocation(location);
	volume->setProperty(PARTITION_ID, from->index + 1, 32);
	volume->setProperty("FullName", from->name);
	uuid_unparse_upper(from->uuid, uuid);
	volume->setProperty(kIOMediaUUIDKey, uuid);
	uuid_unparse_upper(from->group, uuid);
	volume->setProperty("VolGroupUUID", uuid);
	volume->setProperty("RoleValue", from->role, 16);
	set_strings(volume, "Role", role_name(from->role));
	volume->setProperty("Status", "Online");
	volume->setProperty("Sealed", from->sealed ? "Yes" : "No");
	volume->setProperty("CaseSensitive", !from->case_insensitive);
	volume->setProperty("Encrypted", from->encrypted);
	if (from->role == ROLE_SYSTEM) {
		volume->setProperty("VolBootable", true);
	}
	if (volume->attach(this)) {
		if (from->role == ROLE_PREBOOT) {
			char path[280];
			snprintf(path, sizeof(path), "%s@%s", volume->getName(), location);
			set_strings(this, "IOAPFSPreBootDevice", path);
		}
		volumes->setObject(volume);
		volume->registerService();
	}
	volume->release();
}

static void
publish_volume(void *context, const struct apfs_info *info)
{
	((AppleAPFSContainer *)context)->publish(info);
}

bool
AppleAPFSContainer::start(IOService *provider)
{
	IOMedia *media = OSDynamicCast(IOMedia, provider);
	uuid_string_t uuid;
	if (media == NULL || !super::start(provider)) {
		return false;
	}
	volumes = OSArray::withCapacity(4);
	if (volumes == NULL || scan(this, media, &info, publish_volume, this) != 0) {
		super::stop(provider);
		return false;
	}
	uuid_unparse_upper(info.container, uuid);
	setProperty("UUID", uuid);
	setProperty("ContainerBlockSize", info.block_size, 32);
	setProperty("Status", "Online");
	setProperty("IOUserClientClass", "AppleAPFSUserClient");
	registerService();
	return true;
}

void
AppleAPFSContainer::stop(IOService *provider)
{
	for (unsigned i = 0; volumes != NULL && i < volumes->getCount(); i++) {
		((IOMedia *)volumes->getObject(i))->terminate();
	}
	super::stop(provider);
}

void
AppleAPFSContainer::free()
{
	OSSafeReleaseNULL(volumes);
	super::free();
}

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
	uint64_t unit = info.block_size;
	uint64_t size = info.blocks * unit;
	uint64_t used = 0;

	if (report == NULL) {
		return NULL;
	}
	for (unsigned i = 0; i < volumes->getCount(); i++) {
		used += ((AppleAPFSVolume *)volumes->getObject(i))->info.used * unit;
	}
	for (unsigned i = 0; i < volumes->getCount(); i++) {
		AppleAPFSVolume *volume = (AppleAPFSVolume *)volumes->getObject(i);
		OSDictionary *entry = OSDictionary::withCapacity(6);
		if (entry == NULL) {
			continue;
		}
		set_number(entry, "fs_size", size, 64);
		set_number(entry, "fs_reserve", 0, 64);
		set_number(entry, "fs_quota", 0, 64);
		set_number(entry, "fs_free", size - used, 64);
		set_number(entry, "fs_used", volume->info.used * unit, 64);
		set_number(entry, "Role", volume->info.role, 16);
		add_entry(report, volume, entry);
	}
	OSDictionary *entry = OSDictionary::withCapacity(8);
	if (entry != NULL) {
		set_number(entry, "blksize", unit, 64);
		set_number(entry, "size", size, 64);
		set_number(entry, "reserve", 0, 64);
		set_number(entry, "free", size - used, 64);
		set_number(entry, "used", used, 64);
		set_number(entry, "Volume count", volumes->getCount(), 32);
		add_entry(report, getProvider(), entry);
	}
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
	if (selector == SELECT_ROLE) {
		uint32_t index;
		if (args->structureInput == NULL || args->structureInputSize < sizeof(index) ||
		    args->structureOutput == NULL || args->structureOutputSize < sizeof(uint16_t)) {
			return kIOReturnBadArgument;
		}
		memcpy(&index, args->structureInput, sizeof(index));
		AppleAPFSVolume *volume = container->volume(index);
		if (volume == NULL) {
			return kIOReturnNotFound;
		}
		memcpy(args->structureOutput, &volume->info.role, sizeof(uint16_t));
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

extern "C" int
apfs_media_index(uint32_t dev)
{
	int index = -1;
	OSDictionary *match = IOService::serviceMatching("AppleAPFSVolume");
	OSIterator *found = match != NULL ? IOService::getMatchingServices(match) : NULL;
	OSSafeReleaseNULL(match);
	while (found != NULL && index < 0) {
		AppleAPFSVolume *volume = OSDynamicCast(AppleAPFSVolume, found->getNextObject());
		if (volume == NULL) {
			break;
		}
		OSNumber *major = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
		OSNumber *minor = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
		if (major != NULL && minor != NULL &&
		    makedev(major->unsigned32BitValue(), minor->unsigned32BitValue()) == (int)dev) {
			index = (int)volume->info.index;
		}
	}
	OSSafeReleaseNULL(found);
	return index;
}
