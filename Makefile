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
NET_SRC := src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c
NET_OBJ := $(patsubst src/net/%.c,$(BUILD)/net-%.o,$(NET_SRC))
CRYPTO_SRC := src/crypto/aesgcm.c src/crypto/curves.c src/crypto/drbg.c src/crypto/hash.c src/crypto/platform.c
CRYPTO_OBJ := $(patsubst src/crypto/%.c,$(BUILD)/crypto-%.o,$(CRYPTO_SRC))

COMMON_CFLAGS := -Oz -std=c11 -Wall -Wextra -Werror -ffreestanding \
	-fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-mgeneral-regs-only -Iinclude
EFI_CFLAGS := --target=aarch64-unknown-windows $(COMMON_CFLAGS)
KERNEL_CFLAGS := --target=aarch64-unknown-none-elf $(COMMON_CFLAGS) -fpie -fvisibility=hidden -flto

.PHONY: all clean test qemu-check fault-check net-check net-protocol-check net-renewal-check net-objects crypto-check crypto-objects size-check FORCE

all: $(BUILD)/k18-arm.img

$(BUILD):
	mkdir -p $@

$(BUILD)/loader.obj: src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -c $< -o $@

$(BUILD)/BOOTAA64.EFI: $(BUILD)/loader.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/loader-nettest.obj: src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -DK18_TEST_NET -c $< -o $@

$(BUILD)/BOOTAA64-NETTEST.EFI: $(BUILD)/loader-nettest.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/loader-cryptotest.obj: src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -DK18_TEST_CRYPTO -c $< -o $@

$(BUILD)/BOOTAA64-CRYPTOTEST.EFI: $(BUILD)/loader-cryptotest.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/entry.o: src/arm64/entry.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/kernel.o: src/kernel.c include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/kernel-fault.o: src/kernel.c include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_TERMINAL_FAULT -c $< -o $@

$(BUILD)/fdt.o: src/fdt.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/memory.o: src/memory.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/mmu.o: src/mmu.c include/platform.h include/boot_info.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/timer.o: src/timer.c include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/virtio_mmio.o: src/virtio_mmio.c include/virtio.h include/dma.h include/frame.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/dma.o: src/dma.c include/dma.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/net-%.o: src/net/%.c src/net/internal.h include/net.h include/frame.h include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -Isrc/net -c $< -o $@

net-objects: $(NET_OBJ)

$(BUILD)/crypto-%.o: src/crypto/%.c include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/crypto-aesgcm-asm.o: src/arm64/aesgcm.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/crypto-rndr.o: src/arm64/rndr.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/crypto-drbg-qemu.o: src/crypto/drbg.c include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_DRBG_QEMU_TEST -c $< -o $@

$(BUILD)/crypto-platform-qemu.o: src/crypto/platform.c include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -c $< -o $@

$(BUILD)/crypto-rndr-test.o: src/crypto/rndr_test.c | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

crypto-objects: $(CRYPTO_OBJ) $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-rndr.o

$(BUILD)/KERNEL.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all --keep-symbol=kernel_entry --keep-symbol=kernel_main $@

$(BUILD)/KERNEL-FAULT.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel-fault.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all --keep-symbol=kernel_entry --keep-symbol=kernel_main $@

$(BUILD)/test-virtio.o: src/kernel.c include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_VIRTIO -c $< -o $@

$(BUILD)/KERNEL-NET.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-virtio.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-network.o: src/kernel.c include/net.h include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_NET -c $< -o $@

$(BUILD)/KERNEL-NETWORK.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-network.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o $(NET_OBJ) $(BUILD)/crypto-hash.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-crypto.o: src/kernel.c include/crypto.h include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -c $< -o $@

$(BUILD)/KERNEL-CRYPTO.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-crypto.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/net-memory.o $(BUILD)/crypto-aesgcm.o $(BUILD)/crypto-curves.o $(BUILD)/crypto-drbg-qemu.o $(BUILD)/crypto-hash.o $(BUILD)/crypto-platform-qemu.o $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-rndr-test.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-crypto-hw.o: src/kernel.c include/crypto.h include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -DK18_TEST_CRYPTO_HW -c $< -o $@

$(BUILD)/KERNEL-CRYPTO-HW.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-crypto-hw.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/net-memory.o $(BUILD)/crypto-aesgcm.o $(BUILD)/crypto-curves.o $(BUILD)/crypto-drbg.o $(BUILD)/crypto-hash.o $(BUILD)/crypto-platform.o $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-rndr.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

# Smoke inputs are opaque fixtures. Real packed files can be supplied via SITE and IDENTITY.
$(BUILD)/SITE.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke site' > $@

$(BUILD)/IDENTITY.BIN: | $(BUILD)
	printf '%s\n' 'K18 ARM smoke identity' > $@

# Repack even after switching to input paths whose timestamps precede the current image.
$(BUILD)/k18-arm.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"

$(BUILD)/k18-arm-fault.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-FAULT.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-FAULT.ELF "$(SITE)" "$(IDENTITY)"

$(BUILD)/k18-arm-net.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-NET.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-NET.ELF "$(SITE)" "$(IDENTITY)"

# A test-only over-limit image proves the protocol path independently of the release size gate.
$(BUILD)/k18-arm-network-test.img: $(BUILD)/k18-arm.img $(BUILD)/KERNEL-NETWORK.ELF $(BUILD)/BOOTAA64-NETTEST.EFI
	cp $(BUILD)/k18-arm.img $@
	mcopy -o -i $@ $(BUILD)/KERNEL-NETWORK.ELF ::/KERNEL.ELF
	mcopy -o -i $@ $(BUILD)/BOOTAA64-NETTEST.EFI ::/EFI/BOOT/BOOTAA64.EFI

# This crypto image deliberately uses the test-only loader; it is never an `all`/release artifact.
$(BUILD)/k18-arm-crypto-test.img: $(BUILD)/k18-arm.img $(BUILD)/KERNEL-CRYPTO.ELF $(BUILD)/BOOTAA64-CRYPTOTEST.EFI
	cp $(BUILD)/k18-arm.img $@
	mcopy -o -i $@ $(BUILD)/KERNEL-CRYPTO.ELF ::/KERNEL.ELF
	mcopy -o -i $@ $(BUILD)/BOOTAA64-CRYPTOTEST.EFI ::/EFI/BOOT/BOOTAA64.EFI

$(BUILD)/k18-arm-crypto-hw-test.img: $(BUILD)/k18-arm.img $(BUILD)/KERNEL-CRYPTO-HW.ELF $(BUILD)/BOOTAA64-CRYPTOTEST.EFI
	cp $(BUILD)/k18-arm.img $@
	mcopy -o -i $@ $(BUILD)/KERNEL-CRYPTO-HW.ELF ::/KERNEL.ELF
	mcopy -o -i $@ $(BUILD)/BOOTAA64-CRYPTOTEST.EFI ::/EFI/BOOT/BOOTAA64.EFI

FORCE:

size-check: tools/mkdisk.py $(BUILD)/KERNEL.ELF $(BUILD)/KERNEL-NET.ELF $(BUILD)/KERNEL-NETWORK.ELF $(BUILD)/BOOTAA64.EFI $(SITE) $(IDENTITY)
	$(PYTHON) $< --size-check $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"
	$(PYTHON) $< --size-check $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-NET.ELF "$(SITE)" "$(IDENTITY)"
	$(PYTHON) $< --size-check $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-NETWORK.ELF "$(SITE)" "$(IDENTITY)"

$(BUILD)/test_loader: test/test_loader.c src/uefi/loader.c include/efi.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< -o $@

$(BUILD)/test_fdt: test/test_fdt.c src/fdt.c include/platform.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_fdt.c src/fdt.c -o $@

$(BUILD)/test_memory: test/test_memory.c src/memory.c include/platform.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_memory.c src/memory.c -o $@

$(BUILD)/test_timer: test/test_timer.c src/timer.c include/platform.h | $(BUILD)
	$(HOST_CC) -DK18_TIMER_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude test/test_timer.c src/timer.c -o $@

$(BUILD)/test_virtqueue: test/test_virtqueue.c src/virtio_mmio.c src/dma.c include/virtio.h include/dma.h include/frame.h | $(BUILD)
	$(HOST_CC) -DK18_VIRTIO_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude test/test_virtqueue.c src/virtio_mmio.c src/dma.c -o $@

$(BUILD)/test_net: test/test_net.c $(NET_SRC) src/crypto/hash.c src/net/internal.h include/net.h include/crypto.h include/frame.h include/virtio.h include/platform.h | $(BUILD)
	$(HOST_CC) -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude -Isrc/net test/test_net.c $(NET_SRC) src/crypto/hash.c -o $@

$(BUILD)/test_crypto_hash: test/test_crypto_hash.c src/crypto/hash.c include/crypto.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/hash.c -o $@

$(BUILD)/test_crypto_aes: test/test_crypto_aes.c src/crypto/aesgcm.c include/crypto.h | $(BUILD)
	$(HOST_CC) -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/aesgcm.c -o $@

$(BUILD)/test_crypto_curves: test/test_crypto_curves.c src/crypto/curves.c include/crypto.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/curves.c -o $@

$(BUILD)/test_crypto_drbg: test/test_crypto_drbg.c src/crypto/drbg.c src/crypto/aesgcm.c include/crypto.h | $(BUILD)
	$(HOST_CC) -DK18_DRBG_HOST_TEST -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/drbg.c src/crypto/aesgcm.c -o $@

test: all $(BUILD)/test_loader $(BUILD)/test_fdt $(BUILD)/test_memory $(BUILD)/test_timer $(BUILD)/test_virtqueue $(BUILD)/test_net $(BUILD)/test_crypto_hash $(BUILD)/test_crypto_aes $(BUILD)/test_crypto_curves $(BUILD)/test_crypto_drbg
	$(BUILD)/test_fdt
	$(BUILD)/test_memory
	$(BUILD)/test_timer
	$(BUILD)/test_virtqueue
	$(BUILD)/test_net
	$(BUILD)/test_crypto_hash
	$(BUILD)/test_crypto_aes
	$(BUILD)/test_crypto_curves
	$(BUILD)/test_crypto_drbg
	BUILD_DIR="$(BUILD)" READELF="$(READELF)" SITE="$(SITE)" IDENTITY="$(IDENTITY)" $(PYTHON) -m unittest discover -s test -v

qemu-check: all
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm.img
	$(MAKE) fault-check
	$(MAKE) net-check
	$(MAKE) net-protocol-check
	$(MAKE) net-renewal-check
	$(MAKE) crypto-check

net-check: $(BUILD)/k18-arm-net.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-net.img

net-protocol-check: $(BUILD)/k18-arm-network-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-network-test.img --protocol

net-renewal-check: $(BUILD)/k18-arm-network-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-network-test.img --renewal --timeout 35

crypto-check: $(BUILD)/k18-arm-crypto-hw-test.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-crypto-hw-test.img --cpu neoverse-n2 --crypto-test --require-rndr

crypto-check-mock: $(BUILD)/k18-arm-crypto-test.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-crypto-test.img --cpu cortex-a710 --crypto-test

fault-check: $(BUILD)/k18-arm-fault.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-fault.img --terminal-fault

clean:
	rm -f -- "$(BUILD)/loader.obj" "$(BUILD)/BOOTAA64.EFI" "$(BUILD)/entry.o" \
		"$(BUILD)/kernel.o" "$(BUILD)/kernel-fault.o" "$(BUILD)/KERNEL.ELF" "$(BUILD)/KERNEL-FAULT.ELF" "$(BUILD)/SITE.BIN" \
		"$(BUILD)/IDENTITY.BIN" "$(BUILD)/k18-arm.img" "$(BUILD)/test_loader" "$(BUILD)/test_fdt" "$(BUILD)/test_memory" "$(BUILD)/test_timer" \
		"$(BUILD)/test_virtqueue" "$(BUILD)/test_net" "$(BUILD)/test_crypto_hash" "$(BUILD)/test_crypto_aes" "$(BUILD)/test_crypto_curves" "$(BUILD)/test_crypto_drbg" "$(BUILD)/test-network.o" "$(BUILD)/KERNEL-NETWORK.ELF" "$(BUILD)/k18-arm-network-test.img" "$(BUILD)/loader-nettest.obj" "$(BUILD)/BOOTAA64-NETTEST.EFI" "$(BUILD)/net-arp.o" "$(BUILD)/net-checksum.o" "$(BUILD)/net-dhcp.o" "$(BUILD)/net-ethernet.o" "$(BUILD)/net-ipv4.o" "$(BUILD)/net-memory.o" "$(BUILD)/net-tcp.o" "$(BUILD)/test-crypto.o" "$(BUILD)/test-crypto-hw.o" "$(BUILD)/KERNEL-CRYPTO.ELF" "$(BUILD)/KERNEL-CRYPTO-HW.ELF" "$(BUILD)/k18-arm-crypto-test.img" "$(BUILD)/k18-arm-crypto-hw-test.img" "$(BUILD)/loader-cryptotest.obj" "$(BUILD)/BOOTAA64-CRYPTOTEST.EFI" "$(BUILD)/crypto-aesgcm.o" "$(BUILD)/crypto-curves.o" "$(BUILD)/crypto-drbg.o" "$(BUILD)/crypto-drbg-qemu.o" "$(BUILD)/crypto-hash.o" "$(BUILD)/crypto-platform.o" "$(BUILD)/crypto-platform-qemu.o" "$(BUILD)/crypto-rndr.o" "$(BUILD)/crypto-rndr-test.o" "$(BUILD)/crypto-aesgcm-asm.o" "$(BUILD)/k18-arm-fault.img" "$(BUILD)/k18-arm-net.img" "$(BUILD)/fdt.o" "$(BUILD)/memory.o" "$(BUILD)/mmu.o" "$(BUILD)/timer.o" "$(BUILD)/virtio_mmio.o" "$(BUILD)/dma.o" "$(BUILD)/test-virtio.o" "$(BUILD)/KERNEL-NET.ELF"
