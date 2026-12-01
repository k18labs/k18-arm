CLANG ?= clang
LLD_LINK ?= lld-link
LD_LLD ?= ld.lld
LLVM_STRIP ?= llvm-strip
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

all: $(BUILD)/k18-arm.img

$(BUILD):
	mkdir -p $@

$(BUILD)/loader.obj: src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -c $< -o $@

$(BUILD)/BOOTAA64.EFI: $(BUILD)/loader.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/entry.o: src/arm64/entry.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/kernel.o: src/kernel.c include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/fdt.o: src/fdt.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/memory.o: src/memory.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/mmu.o: src/mmu.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/timer.o: src/timer.c include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/KERNEL.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=4096 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all --keep-symbol=kernel_entry --keep-symbol=kernel_main $@

# Smoke inputs are opaque fixtures. Real packed files can be supplied via SITE and IDENTITY.
$(BUILD)/SITE.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke site' > $@

$(BUILD)/IDENTITY.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke identity' > $@

# Repack even after switching to input paths whose timestamps precede the current image.
$(BUILD)/k18-arm.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"

FORCE:

size-check: tools/mkdisk.py $(BUILD)/KERNEL.ELF $(BUILD)/BOOTAA64.EFI $(SITE) $(IDENTITY)
	$(PYTHON) $< --size-check $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"

$(BUILD)/test_loader: test/test_loader.c src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< -o $@

$(BUILD)/test_fdt: test/test_fdt.c src/fdt.c include/platform.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_fdt.c src/fdt.c -o $@

test: all $(BUILD)/test_loader $(BUILD)/test_fdt
	$(BUILD)/test_fdt
	BUILD_DIR="$(BUILD)" READELF="$(READELF)" SITE="$(SITE)" IDENTITY="$(IDENTITY)" $(PYTHON) -m unittest discover -s test -v

qemu-check: all
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm.img

clean:
	rm -f -- "$(BUILD)/loader.obj" "$(BUILD)/BOOTAA64.EFI" "$(BUILD)/entry.o" \
		"$(BUILD)/kernel.o" "$(BUILD)/KERNEL.ELF" "$(BUILD)/SITE.BIN" \
		"$(BUILD)/IDENTITY.BIN" "$(BUILD)/k18-arm.img" "$(BUILD)/test_loader" "$(BUILD)/test_fdt" \
		"$(BUILD)/fdt.o" "$(BUILD)/memory.o" "$(BUILD)/mmu.o" "$(BUILD)/timer.o"
