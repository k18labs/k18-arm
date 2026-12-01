CLANG ?= clang
LLD_LINK ?= lld-link
LD_LLD ?= ld.lld
HOST_CC ?= clang
READELF ?= llvm-readelf
PYTHON ?= python3
BUILD ?= build
SITE ?= $(BUILD)/SITE.BIN
IDENTITY ?= $(BUILD)/IDENTITY.BIN

COMMON_CFLAGS := -Oz -std=c11 -Wall -Wextra -Werror -ffreestanding \
	-fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-mgeneral-regs-only -Iinclude
EFI_CFLAGS := --target=aarch64-unknown-windows $(COMMON_CFLAGS)
KERNEL_CFLAGS := --target=aarch64-unknown-none-elf $(COMMON_CFLAGS) -fpie -fvisibility=hidden

.PHONY: all clean test qemu-check size-check FORCE

all: $(BUILD)/k18-arm.img size-check

$(BUILD):
	mkdir -p $@

$(BUILD)/loader.obj: src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -c $< -o $@

$(BUILD)/BOOTAA64.EFI: $(BUILD)/loader.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/entry.o: src/arm64/entry.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/kernel.o: src/kernel.c include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/KERNEL.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=4096 -z noexecstack -T $^ -o $@

# Smoke inputs are opaque fixtures. Real packed files can be supplied via SITE and IDENTITY.
$(BUILD)/SITE.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke site' > $@

$(BUILD)/IDENTITY.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke identity' > $@

# Repack even after switching to input paths whose timestamps precede the current image.
$(BUILD)/k18-arm.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"

FORCE:

size-check: $(BUILD)/KERNEL.ELF $(BUILD)/BOOTAA64.EFI $(SITE) $(IDENTITY)
	@set -e; \
	kernel=$$(wc -c < "$(BUILD)/KERNEL.ELF"); \
	identity=$$(wc -c < "$(IDENTITY)"); \
	site=$$(wc -c < "$(SITE)"); \
	loader=$$(wc -c < "$(BUILD)/BOOTAA64.EFI"); \
	payload=$$((kernel + identity)); \
	printf 'System payload %s bytes (kernel %s, identity %s)\nSite %s bytes\nEFI loader %s bytes\n' \
		"$$payload" "$$kernel" "$$identity" "$$site" "$$loader"; \
	if [ "$$payload" -ge 18000 ]; then \
		printf '%s\n' 'System payload must be strictly below 18,000 bytes' >&2; \
		exit 1; \
	fi

$(BUILD)/test_loader: test/test_loader.c src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< -o $@

test: all $(BUILD)/test_loader
	BUILD_DIR="$(BUILD)" READELF="$(READELF)" SITE="$(SITE)" IDENTITY="$(IDENTITY)" $(PYTHON) -m unittest discover -s test -v

qemu-check: all
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm.img

clean:
	rm -f -- "$(BUILD)/loader.obj" "$(BUILD)/BOOTAA64.EFI" "$(BUILD)/entry.o" \
		"$(BUILD)/kernel.o" "$(BUILD)/KERNEL.ELF" "$(BUILD)/SITE.BIN" \
		"$(BUILD)/IDENTITY.BIN" "$(BUILD)/k18-arm.img" "$(BUILD)/test_loader"
