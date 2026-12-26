#!/bin/sh
# CC, SDKROOT and KERNEL_HEADERS name an x86_64 Darwin clang, a macOS SDK and an XNU header install,
# IOSTORAGE the include directory of IOStorageFamily.
set -e
cd "$(dirname "$0")"
target=target/x86_64-xnu/release
bundle=target/apfs.kext/Contents
framework=$KERNEL_HEADERS/System/Library/Frameworks/Kernel.framework
# The kernel does not save vector registers for us.
[ -n "$SKIP_RUST" ] || RUSTFLAGS='--cfg aes_backend="soft" --cfg sha2_backend="soft"' \
	MACOSX_DEPLOYMENT_TARGET=11.0 cargo "+${RUST_NIGHTLY:-nightly}" build --release \
	-Z build-std=core,alloc -Z json-target-spec --target x86_64-xnu.json
[ -z "$SKIP_LINK" ] || exit 0
mkdir -p "$bundle/MacOS"
cp Info.plist "$bundle/"
compile() {
	source=$1
	shift
	"$CC" -mmacosx-version-min=11.0 -isysroot "$SDKROOT" -Os -Wall -Wextra -Werror=incompatible-pointer-types-discards-qualifiers -Wno-unused-parameter \
		-mkernel -mno-red-zone -fno-builtin -fno-common -fno-stack-protector -fvisibility=hidden -nostdinc \
		-DKERNEL=1 -DTARGET_OS_OSX=1 -D__APPLE_API_PRIVATE=1 "$@" \
		-isystem "$framework/Headers" -idirafter "$SDKROOT/usr/include" \
		-c "$source" -o "target/$source.o"
}
compile vfs.c -std=gnu11 -DKERNEL_PRIVATE=1 -isystem "$framework/PrivateHeaders"
compile media.cpp -std=gnu++17 -fapple-kext -isystem "$IOSTORAGE"
"$CC" -mmacosx-version-min=11.0 -isysroot "$SDKROOT" -bundle -undefined dynamic_lookup -nostdlib -lSystem \
	-Wl,-dead_strip target/vfs.c.o target/media.cpp.o "$target/libapfs_kext.a" -o "$bundle/MacOS/apfs"
