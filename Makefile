CLANG ?= clang
LLD_LINK ?= lld-link
LD_LLD ?= ld.lld
LLVM_STRIP ?= llvm-strip
HOST_CC ?= clang
READELF ?= llvm-readelf
PYTHON ?= python3
BUILD ?= build
TLS_FUZZ_RUNS ?= 50000
SITE ?= $(BUILD)/SITE.BIN
IDENTITY ?= $(BUILD)/IDENTITY.BIN
NET_SRC := src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/ipv6.c src/net/memory.c src/net/tcp.c
NET_OBJ := $(patsubst src/net/%.c,$(BUILD)/net-%.o,$(NET_SRC))
CRYPTO_SRC := src/crypto/aesgcm.c src/crypto/curves.c src/crypto/drbg.c src/crypto/hash.c src/crypto/platform.c
CRYPTO_OBJ := $(patsubst src/crypto/%.c,$(BUILD)/crypto-%.o,$(CRYPTO_SRC))
TLS_SRC := src/tls/client_hello.c src/tls/key_schedule.c src/tls/record.c src/tls/server.c src/tls/stream.c
TLS_OBJ := $(patsubst src/tls/%.c,$(BUILD)/tls-%.o,$(TLS_SRC))
HTTP_SRC := src/http/site.c

COMMON_CFLAGS := -Oz -std=c11 -Wall -Wextra -Werror -ffreestanding \
	-fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-mgeneral-regs-only -Iinclude
EFI_CFLAGS := --target=aarch64-unknown-windows $(COMMON_CFLAGS)
KERNEL_CFLAGS := --target=aarch64-unknown-none-elf $(COMMON_CFLAGS) -fpie -fvisibility=hidden -flto

.PHONY: all clean test tls-fuzz product-tlsfuzzer-test product-tls-timeout-stress qemu-check fault-check net-check net-protocol-check net-renewal-check net-ipv6-check smp-check net-objects crypto-check crypto-check-mock crypto-objects size-check product product-test product-http-test product-http-slow-test product-tls-slow-test product-tls-stall-test product-tls-404-test product-tls-large-test product-image-test product-auth-check FORCE

all: $(BUILD)/k18-arm.img

$(BUILD):
	mkdir -p $@

$(BUILD)/loader.obj: src/uefi/loader.c src/kernel_pack.c include/kernel_pack.h include/efi.h include/boot_info.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -c $< -o $@

$(BUILD)/BOOTAA64.EFI: $(BUILD)/loader.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

# Production loader pins the exact packed kernel, site, and identity bytes.
$(BUILD)/KERNEL-PRODUCT.K18Z: $(BUILD)/KERNEL-PRODUCT.ELF tools/kernel_pack.py
	$(PYTHON) tools/kernel_pack.py pack $(BUILD)/KERNEL-PRODUCT.ELF $@

$(BUILD)/artifact_pins.h: tools/artifact_pins.py $(BUILD)/KERNEL-PRODUCT.K18Z $(SITE) $(IDENTITY) FORCE
	$(PYTHON) tools/artifact_pins.py --kernel $(BUILD)/KERNEL-PRODUCT.K18Z --site "$(SITE)" --identity "$(IDENTITY)" --output $@

$(BUILD)/crypto-hash-efi.obj: src/crypto/hash.c include/crypto.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -c $< -o $@

$(BUILD)/loader-sealed.obj: src/uefi/loader.c src/kernel_pack.c include/kernel_pack.h include/efi.h include/boot_info.h include/crypto.h $(BUILD)/artifact_pins.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -DK18_SEALED -DK18_ARTIFACT_PINS_HEADER='"artifact_pins.h"' -I$(BUILD) -c $< -o $@

$(BUILD)/BOOTAA64-SEALED.EFI: $(BUILD)/loader-sealed.obj $(BUILD)/crypto-hash-efi.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $^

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

$(BUILD)/test-smp.o: src/kernel.c include/boot_info.h include/platform.h include/smp.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_SMP -c $< -o $@

$(BUILD)/smp.o: src/smp.c include/smp.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/smp-asm.o: src/arm64/smp.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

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

$(BUILD)/net-%.o: src/net/%.c src/net/internal.h include/net.h include/net_ipv6.h include/frame.h include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -Isrc/net -c $< -o $@

net-objects: $(NET_OBJ)

$(BUILD)/crypto-%.o: src/crypto/%.c include/crypto.h include/crypto_internal.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_SHA2_ASM -c $< -o $@

$(BUILD)/tls-%.o: src/tls/%.c include/tls.h include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/http-%.o: src/http/%.c include/http.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/crypto-aesgcm-asm.o: src/arm64/aesgcm.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/crypto-sha256-asm.o: src/arm64/sha256.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/crypto-rndr.o: src/arm64/rndr.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-none-elf -c $< -o $@

$(BUILD)/crypto-drbg-qemu.o: src/crypto/drbg.c include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_DRBG_QEMU_TEST -c $< -o $@

$(BUILD)/crypto-platform-qemu.o: src/crypto/platform.c include/crypto.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -c $< -o $@

$(BUILD)/crypto-rndr-test.o: src/crypto/rndr_test.c | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

crypto-objects: $(CRYPTO_OBJ) $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-sha256-asm.o $(BUILD)/crypto-rndr.o

$(BUILD)/KERNEL.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all --keep-symbol=kernel_entry --keep-symbol=kernel_main $@

$(BUILD)/KERNEL-FAULT.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/kernel-fault.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all --keep-symbol=kernel_entry --keep-symbol=kernel_main $@

$(BUILD)/KERNEL-SMP.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-smp.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/smp.o $(BUILD)/smp-asm.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-virtio.o: src/kernel.c include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_VIRTIO -c $< -o $@

$(BUILD)/KERNEL-NET.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-virtio.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-network.o: src/kernel.c include/net.h include/virtio.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_NET -c $< -o $@

$(BUILD)/KERNEL-NETWORK.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-network.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o $(NET_OBJ) $(BUILD)/crypto-hash.o $(BUILD)/crypto-sha256-asm.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-crypto.o: src/kernel.c include/crypto.h include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -c $< -o $@

$(BUILD)/KERNEL-CRYPTO.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-crypto.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/net-memory.o $(BUILD)/crypto-aesgcm.o $(BUILD)/crypto-curves.o $(BUILD)/crypto-drbg-qemu.o $(BUILD)/crypto-hash.o $(BUILD)/crypto-platform-qemu.o $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-sha256-asm.o $(BUILD)/crypto-rndr-test.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/test-crypto-hw.o: src/kernel.c include/crypto.h include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_TEST_CRYPTO -DK18_TEST_CRYPTO_HW -c $< -o $@

$(BUILD)/product-kernel.o: src/kernel.c include/service.h include/crypto.h include/boot_info.h include/platform.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -DK18_PRODUCT_SERVICE -c $< -o $@

$(BUILD)/service.o: src/service.c include/service.h include/http.h include/tls.h include/net.h include/crypto.h include/smp.h | $(BUILD)
	$(CLANG) $(KERNEL_CFLAGS) -c $< -o $@

$(BUILD)/KERNEL-PRODUCT.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/product-kernel.o $(BUILD)/service.o $(BUILD)/smp.o $(BUILD)/smp-asm.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/virtio_mmio.o $(BUILD)/dma.o $(NET_OBJ) $(CRYPTO_OBJ) $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-sha256-asm.o $(BUILD)/crypto-rndr.o $(TLS_OBJ) $(BUILD)/http-site.o
	$(LD_LLD) -pie --no-undefined --build-id=none -z max-page-size=1 -z noexecstack -Map=$(BUILD)/KERNEL-PRODUCT.map -T src/arm64/kernel.ld $(filter %.o,$^) -o $@
	$(LLVM_STRIP) --strip-all $@

$(BUILD)/k18-arm-product.img: tools/mkdisk.py $(BUILD)/BOOTAA64-SEALED.EFI $(BUILD)/KERNEL-PRODUCT.K18Z $(BUILD)/artifact_pins.h $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< --kernel-packed --pins-header $(BUILD)/artifact_pins.h $@ $(BUILD)/BOOTAA64-SEALED.EFI $(BUILD)/KERNEL-PRODUCT.K18Z "$(SITE)" "$(IDENTITY)"

product: $(BUILD)/k18-arm-product.img size-check

$(BUILD)/loader-servicetest.obj: src/uefi/loader.c include/efi.h include/boot_info.h include/kernel_pack.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -DK18_TEST_SERVICE -c $< -o $@

$(BUILD)/BOOTAA64-SERVICETEST.EFI: $(BUILD)/loader-servicetest.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $<

$(BUILD)/artifact_pins_service_test.h: tools/artifact_pins.py $(BUILD)/KERNEL-PRODUCT.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) tools/artifact_pins.py --kernel $(BUILD)/KERNEL-PRODUCT.ELF --site "$(SITE)" --identity "$(IDENTITY)" --output $@

$(BUILD)/loader-sealed-servicetest.obj: src/uefi/loader.c src/kernel_pack.c include/kernel_pack.h include/efi.h include/boot_info.h include/crypto.h $(BUILD)/artifact_pins_service_test.h | $(BUILD)
	$(CLANG) $(EFI_CFLAGS) -DK18_SEALED -DK18_TEST_SERVICE -DK18_ARTIFACT_PINS_HEADER='"artifact_pins_service_test.h"' -I$(BUILD) -c $< -o $@

$(BUILD)/BOOTAA64-SEALED-SERVICETEST.EFI: $(BUILD)/loader-sealed-servicetest.obj $(BUILD)/crypto-hash-efi.obj
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /out:$@ $^

$(BUILD)/k18-arm-service-test.img: $(BUILD)/k18-arm.img $(BUILD)/BOOTAA64-SERVICETEST.EFI $(BUILD)/KERNEL-PRODUCT.ELF
	cp $(BUILD)/k18-arm.img $@
	mcopy -o -i $@ $(BUILD)/KERNEL-PRODUCT.ELF ::/KERNEL.ELF
	mcopy -o -i $@ $(BUILD)/BOOTAA64-SERVICETEST.EFI ::/EFI/BOOT/BOOTAA64.EFI

$(BUILD)/k18-arm-auth-test-base.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) tools/mkdisk.py $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL.ELF "$(SITE)" "$(IDENTITY)"

$(BUILD)/k18-arm-sealed-service-test.img: $(BUILD)/k18-arm-auth-test-base.img $(BUILD)/BOOTAA64-SEALED-SERVICETEST.EFI $(BUILD)/KERNEL-PRODUCT.ELF $(BUILD)/artifact_pins_service_test.h
	cp $< $@
	mcopy -o -i $@ $(BUILD)/KERNEL-PRODUCT.ELF ::/KERNEL.ELF
	mcopy -o -i $@ $(BUILD)/BOOTAA64-SEALED-SERVICETEST.EFI ::/EFI/BOOT/BOOTAA64.EFI

product-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --expect "$(TLS_MARKER)" --cpu neoverse-n2 --cpus 4

product-auth-check: $(BUILD)/k18-arm-sealed-service-test.img
	$(PYTHON) tools/qemu-artifact-pins.py $(BUILD)/k18-arm-sealed-service-test.img

product-http-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-service-test.img --http-service --cpu neoverse-n2 --http-method GET --http-path / --http-body K18-ARM-SERVICE-QEMU
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-service-test.img --http-service --cpu neoverse-n2 --http-method HEAD --http-path /

product-http-slow-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-service-test.img --http-slow-prefix --cpu neoverse-n2 --timeout 15

product-tls-slow-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --slow-http-prefix --cpu neoverse-n2 --cpus 4 --timeout 30

product-tls-stall-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /stream.bin --stall-response --cpu neoverse-n2 --cpus 4 --timeout 35

product-tls-404-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /missing --status 404 --cpu neoverse-n2 --cpus 4

product-tls-large-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /stream.bin --expect K18-ARM-LARGE-MARKER --cpu neoverse-n2 --cpus 4
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /large.bin --accept-gzip --expect K18-ARM-GZIP-MARKER --cpu neoverse-n2 --cpus 4
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-service-test.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /large.bin --accept-br --expect K18-ARM-BROTLI-MARKER --cpu neoverse-n2 --cpus 4

product-tlsfuzzer-test: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu_tlsfuzzer.py $(BUILD)/k18-arm-service-test.img --cpu neoverse-n2 --cpus 4

product-tls-timeout-stress: $(BUILD)/k18-arm-service-test.img
	$(PYTHON) tools/qemu-tls-timeout-stress.py $(BUILD)/k18-arm-service-test.img "$(BUILD)/test-site.crt" --rounds 2 --concurrency 4 --timeout 70

product-image-test: $(BUILD)/k18-arm-product.img
	$(PYTHON) tools/qemu-tls-smoke.py $(BUILD)/k18-arm-product.img "$(TLS_CERT)" --server-name "$(TLS_HOST)" --path /large.bin --accept-br --expect K18-ARM-BROTLI-MARKER --cpu neoverse-n2 --cpus 4

$(BUILD)/test-site/index.html: | $(BUILD)
	mkdir -p $(BUILD)/test-site
	printf '%s\n' '<!doctype html><title>K18 ARM</title><p>K18-ARM-SERVICE-QEMU</p>' > $@

$(BUILD)/test-site/large.bin: | $(BUILD)
	mkdir -p $(BUILD)/test-site
	python3 -c 'from pathlib import Path; import random; r=random.Random(18); block=bytes(r.getrandbits(8) for _ in range(256)); Path("$@").write_bytes(b"K18-ARM-GZIP-MARKER\\nK18-ARM-BROTLI-MARKER\\n"+block*96)'

$(BUILD)/test-site/stream.bin: | $(BUILD)
	mkdir -p $(BUILD)/test-site
	python3 -c 'from pathlib import Path; import random; r=random.Random(19); Path("$@").write_bytes(b"K18-ARM-LARGE-MARKER\\n"+bytes(r.getrandbits(8) for _ in range(24576)))'

$(BUILD)/test-site.crt: | $(BUILD)
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $(BUILD)/test-site.key -out $@ -days 3 -subj /CN=k18.test -addext subjectAltName=DNS:k18.test

$(BUILD)/test-site.key: $(BUILD)/test-site.crt
	test -f $@

$(BUILD)/test-site.identity: $(BUILD)/test-site.key $(BUILD)/test-site.crt tools/mkidentity.py
	$(PYTHON) tools/mkidentity.py --key $(BUILD)/test-site.key --chain $(BUILD)/test-site.crt --output $@

$(BUILD)/test-site.bin: $(BUILD)/test-site/index.html $(BUILD)/test-site/large.bin $(BUILD)/test-site/stream.bin tools/site_pack.py
	$(PYTHON) tools/site_pack.py $(BUILD)/test-site $@ --name k18.test

$(BUILD)/KERNEL-CRYPTO-HW.ELF: src/arm64/kernel.ld $(BUILD)/entry.o $(BUILD)/test-crypto-hw.o $(BUILD)/fdt.o $(BUILD)/memory.o $(BUILD)/mmu.o $(BUILD)/timer.o $(BUILD)/net-memory.o $(BUILD)/crypto-aesgcm.o $(BUILD)/crypto-curves.o $(BUILD)/crypto-drbg.o $(BUILD)/crypto-hash.o $(BUILD)/crypto-platform.o $(BUILD)/crypto-aesgcm-asm.o $(BUILD)/crypto-sha256-asm.o $(BUILD)/crypto-rndr.o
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

$(BUILD)/k18-arm-smp.img: tools/mkdisk.py $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-SMP.ELF $(SITE) $(IDENTITY) FORCE
	$(PYTHON) $< $@ $(BUILD)/BOOTAA64.EFI $(BUILD)/KERNEL-SMP.ELF "$(SITE)" "$(IDENTITY)"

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

size-check: tools/mkdisk.py $(BUILD)/KERNEL-PRODUCT.K18Z $(BUILD)/BOOTAA64-SEALED.EFI $(BUILD)/artifact_pins.h $(SITE) $(IDENTITY)
	$(PYTHON) $< --size-check --kernel-packed --pins-header $(BUILD)/artifact_pins.h $(BUILD)/BOOTAA64-SEALED.EFI $(BUILD)/KERNEL-PRODUCT.K18Z "$(SITE)" "$(IDENTITY)"

$(BUILD)/kernel-test.k18z: $(BUILD)/KERNEL.ELF tools/kernel_pack.py | $(BUILD)
	$(PYTHON) tools/kernel_pack.py pack $(BUILD)/KERNEL.ELF $@

$(BUILD)/artifact_pins_test.h: tools/artifact_pins.py $(BUILD)/kernel-test.k18z $(SITE) $(IDENTITY) FORCE
	$(PYTHON) tools/artifact_pins.py --kernel $(BUILD)/kernel-test.k18z --site "$(SITE)" --identity "$(IDENTITY)" --output $@

$(BUILD)/test_loader: test/test_loader.c src/uefi/loader.c src/kernel_pack.c src/crypto/hash.c include/kernel_pack.h include/efi.h include/boot_info.h include/crypto.h $(BUILD)/artifact_pins_test.h | $(BUILD)
	$(HOST_CC) -DK18_TEST_PIN_CHECK -DK18_ARTIFACT_PINS_HEADER='"artifact_pins_test.h"' -I$(BUILD) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/hash.c -o $@

$(BUILD)/test_kernel_pack: test/test_kernel_pack.c src/kernel_pack.c include/kernel_pack.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/kernel_pack.c -o $@

$(BUILD)/test_fdt: test/test_fdt.c src/fdt.c include/platform.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_fdt.c src/fdt.c -o $@

$(BUILD)/test_memory: test/test_memory.c src/memory.c include/platform.h include/boot_info.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_memory.c src/memory.c -o $@

$(BUILD)/test_timer: test/test_timer.c src/timer.c include/platform.h | $(BUILD)
	$(HOST_CC) -DK18_TIMER_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude test/test_timer.c src/timer.c -o $@

$(BUILD)/test_virtqueue: test/test_virtqueue.c src/virtio_mmio.c src/dma.c include/virtio.h include/dma.h include/frame.h | $(BUILD)
	$(HOST_CC) -DK18_VIRTIO_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude test/test_virtqueue.c src/virtio_mmio.c src/dma.c -o $@

$(BUILD)/test_net: test/test_net.c $(NET_SRC) src/crypto/hash.c src/net/internal.h include/net.h include/net_ipv6.h include/crypto.h include/frame.h include/virtio.h include/platform.h | $(BUILD)
	$(HOST_CC) -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude -Isrc/net test/test_net.c $(NET_SRC) src/crypto/hash.c -o $@

$(BUILD)/test_ipv6: test/test_ipv6.c src/net/ipv6.c include/net_ipv6.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/net/ipv6.c -o $@

$(BUILD)/test_smp: test/test_smp.c src/smp.c include/smp.h include/platform.h | $(BUILD)
	$(HOST_CC) -DSMP_HOST_TEST -pthread -std=c11 -Wall -Wextra -Werror -Iinclude $< src/smp.c -o $@

$(BUILD)/test_tls: test/test_tls.c $(TLS_SRC) src/crypto/hash.c src/crypto/aesgcm.c src/crypto/curves.c src/crypto/drbg.c include/tls.h include/crypto.h | $(BUILD)
	$(HOST_CC) -DK18_AES_HOST_TEST -DK18_DRBG_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude test/test_tls.c $(TLS_SRC) src/crypto/hash.c src/crypto/aesgcm.c src/crypto/curves.c src/crypto/drbg.c -o $@

$(BUILD)/tls-client-hello-fuzz: test/tls_client_hello_fuzz.c src/tls/client_hello.c src/crypto/hash.c include/tls.h include/crypto.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer test/tls_client_hello_fuzz.c src/tls/client_hello.c src/crypto/hash.c -o $@

tls-fuzz: $(BUILD)/tls-client-hello-fuzz
	$(PYTHON) tools/run_tls_fuzz.py $< --runs $(TLS_FUZZ_RUNS)

$(BUILD)/test_http: test/test_http.c $(HTTP_SRC) include/http.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude test/test_http.c $(HTTP_SRC) -o $@

$(BUILD)/test_crypto_hash: test/test_crypto_hash.c src/crypto/hash.c include/crypto.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/hash.c -o $@

$(BUILD)/test_crypto_aes: test/test_crypto_aes.c src/crypto/aesgcm.c include/crypto.h | $(BUILD)
	$(HOST_CC) -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/aesgcm.c -o $@

$(BUILD)/test_crypto_curves: test/test_crypto_curves.c src/crypto/curves.c include/crypto.h | $(BUILD)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/curves.c -o $@

$(BUILD)/test_crypto_drbg: test/test_crypto_drbg.c src/crypto/drbg.c src/crypto/aesgcm.c include/crypto.h | $(BUILD)
	$(HOST_CC) -pthread -DK18_DRBG_HOST_TEST -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/drbg.c src/crypto/aesgcm.c -o $@

$(BUILD)/libk18_crypto_test.so: src/crypto/aesgcm.c src/crypto/curves.c include/crypto.h | $(BUILD)
	$(HOST_CC) -shared -fPIC -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude src/crypto/aesgcm.c src/crypto/curves.c -o $@

$(BUILD)/test_constant_time: test/test_constant_time.c src/crypto/hash.c src/crypto/aesgcm.c src/crypto/curves.c include/crypto.h | $(BUILD)
	$(HOST_CC) -DK18_AES_HOST_TEST -std=c11 -Wall -Wextra -Werror -Iinclude $< src/crypto/hash.c src/crypto/aesgcm.c src/crypto/curves.c -o $@

test: all $(BUILD)/test_loader $(BUILD)/test_kernel_pack $(BUILD)/kernel-test.k18z $(BUILD)/test_fdt $(BUILD)/test_memory $(BUILD)/test_timer $(BUILD)/test_virtqueue $(BUILD)/test_net $(BUILD)/test_ipv6 $(BUILD)/test_smp $(BUILD)/test_tls $(BUILD)/test_http $(BUILD)/test_crypto_hash $(BUILD)/test_crypto_aes $(BUILD)/test_crypto_curves $(BUILD)/test_crypto_drbg $(BUILD)/test_constant_time $(BUILD)/libk18_crypto_test.so
	$(BUILD)/test_loader $(BUILD)/KERNEL.ELF $(BUILD)/kernel-test.k18z "$(SITE)" "$(IDENTITY)"
	$(BUILD)/test_kernel_pack $(BUILD)/kernel-test.k18z $(BUILD)/KERNEL.ELF
	$(BUILD)/test_fdt
	$(BUILD)/test_memory
	$(BUILD)/test_timer
	$(BUILD)/test_virtqueue
	$(BUILD)/test_net
	$(BUILD)/test_ipv6
	$(BUILD)/test_smp
	$(BUILD)/test_tls
	$(BUILD)/test_http
	$(BUILD)/test_crypto_hash
	$(BUILD)/test_crypto_aes
	$(BUILD)/test_crypto_curves
	$(BUILD)/test_crypto_drbg
	bash tools/check-constant-time.sh $(BUILD)/test_constant_time
	BUILD_DIR="$(BUILD)" READELF="$(READELF)" SITE="$(SITE)" IDENTITY="$(IDENTITY)" K18_CRYPTO_LIB="$(BUILD)/libk18_crypto_test.so" $(PYTHON) -m unittest discover -s test -v

qemu-check: all $(BUILD)/test-site.bin $(BUILD)/test-site.identity $(BUILD)/test-site.crt
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm.img
	$(MAKE) fault-check
	$(MAKE) net-check
	$(MAKE) net-protocol-check
	$(MAKE) net-renewal-check
	$(MAKE) net-ipv6-check
	$(MAKE) smp-check
	$(MAKE) crypto-check
	$(MAKE) product-http-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product-http-slow-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test TLS_MARKER=K18-ARM-SERVICE-QEMU
	$(MAKE) product-tls-slow-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test
	$(MAKE) product-tls-stall-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test
	$(MAKE) product-tls-404-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test
	$(MAKE) product-tls-large-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test
	$(MAKE) product-tlsfuzzer-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product-tls-timeout-stress SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product-auth-check SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity
	$(MAKE) product-image-test SITE=$(BUILD)/test-site.bin IDENTITY=$(BUILD)/test-site.identity TLS_CERT=$(BUILD)/test-site.crt TLS_HOST=k18.test

net-check: $(BUILD)/k18-arm-net.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-net.img

net-protocol-check: $(BUILD)/k18-arm-network-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-network-test.img --protocol

net-renewal-check: $(BUILD)/k18-arm-network-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-network-test.img --renewal --timeout 35

net-ipv6-check: $(BUILD)/k18-arm-network-test.img
	$(PYTHON) tools/qemu-net-smoke.py $(BUILD)/k18-arm-network-test.img --ipv6 --timeout 40

smp-check: $(BUILD)/k18-arm-smp.img
	$(PYTHON) tools/qemu-smp-smoke.py $(BUILD)/k18-arm-smp.img --cpus 4 --timeout 30

crypto-check: $(BUILD)/k18-arm-crypto-hw-test.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-crypto-hw-test.img --cpu neoverse-n2 --crypto-test --require-rndr

crypto-check-mock: $(BUILD)/k18-arm-crypto-test.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-crypto-test.img --cpu cortex-a710 --crypto-test

fault-check: $(BUILD)/k18-arm-fault.img
	$(PYTHON) tools/qemu-smoke.py $(BUILD)/k18-arm-fault.img --terminal-fault

clean:
	rm -f -- "$(BUILD)/libk18_crypto_test.so"
	rm -f -- "$(BUILD)/product-kernel.o" "$(BUILD)/service.o" "$(BUILD)/KERNEL-PRODUCT.ELF" "$(BUILD)/KERNEL-PRODUCT.map" "$(BUILD)/KERNEL-PRODUCT.K18Z" "$(BUILD)/k18-arm-product.img" "$(BUILD)/artifact_pins.h" "$(BUILD)/artifact_pins_service_test.h" "$(BUILD)/artifact_pins_test.h" "$(BUILD)/loader-sealed.obj" "$(BUILD)/BOOTAA64-SEALED.EFI" "$(BUILD)/loader-sealed-servicetest.obj" "$(BUILD)/BOOTAA64-SEALED-SERVICETEST.EFI" "$(BUILD)/crypto-hash-efi.obj" "$(BUILD)/k18-arm-sealed-service-test.img" "$(BUILD)/k18-arm-auth-test-base.img" "$(BUILD)/loader-servicetest.obj" "$(BUILD)/BOOTAA64-SERVICETEST.EFI" "$(BUILD)/k18-arm-service-test.img" "$(BUILD)/http-site.o" "$(BUILD)/test_http" "$(BUILD)/test-site/index.html" "$(BUILD)/test-site.bin" "$(BUILD)/test-site.identity" "$(BUILD)/test-site.key" "$(BUILD)/test-site.crt"
	rm -f -- "$(BUILD)/loader.obj" "$(BUILD)/BOOTAA64.EFI" "$(BUILD)/entry.o" \
		"$(BUILD)/kernel.o" "$(BUILD)/kernel-fault.o" "$(BUILD)/KERNEL.ELF" "$(BUILD)/KERNEL-FAULT.ELF" "$(BUILD)/SITE.BIN" \
		"$(BUILD)/IDENTITY.BIN" "$(BUILD)/k18-arm.img" "$(BUILD)/test_loader" "$(BUILD)/test_kernel_pack" "$(BUILD)/kernel-test.k18z" "$(BUILD)/test_fdt" "$(BUILD)/test_memory" "$(BUILD)/test_timer" "$(BUILD)/test_ipv6" \
		"$(BUILD)/test_virtqueue" "$(BUILD)/test_net" "$(BUILD)/test_crypto_hash" "$(BUILD)/test_crypto_aes" "$(BUILD)/test_crypto_curves" "$(BUILD)/test_crypto_drbg" "$(BUILD)/test_tls" "$(BUILD)/test_http" "$(BUILD)/test-network.o" "$(BUILD)/KERNEL-NETWORK.ELF" "$(BUILD)/k18-arm-network-test.img" "$(BUILD)/loader-nettest.obj" "$(BUILD)/BOOTAA64-NETTEST.EFI" "$(BUILD)/net-arp.o" "$(BUILD)/net-checksum.o" "$(BUILD)/net-dhcp.o" "$(BUILD)/net-ethernet.o" "$(BUILD)/net-ipv4.o" "$(BUILD)/net-ipv6.o" "$(BUILD)/net-memory.o" "$(BUILD)/net-tcp.o" "$(BUILD)/test-crypto.o" "$(BUILD)/test-crypto-hw.o" "$(BUILD)/KERNEL-CRYPTO.ELF" "$(BUILD)/KERNEL-CRYPTO-HW.ELF" "$(BUILD)/k18-arm-crypto-test.img" "$(BUILD)/k18-arm-crypto-hw-test.img" "$(BUILD)/loader-cryptotest.obj" "$(BUILD)/BOOTAA64-CRYPTOTEST.EFI" "$(BUILD)/crypto-aesgcm.o" "$(BUILD)/crypto-curves.o" "$(BUILD)/crypto-drbg.o" "$(BUILD)/crypto-drbg-qemu.o" "$(BUILD)/crypto-hash.o" "$(BUILD)/crypto-platform.o" "$(BUILD)/crypto-platform-qemu.o" "$(BUILD)/crypto-rndr.o" "$(BUILD)/crypto-rndr-test.o" "$(BUILD)/crypto-aesgcm-asm.o" "$(BUILD)/crypto-sha256-asm.o" "$(BUILD)/k18-arm-fault.img" "$(BUILD)/k18-arm-net.img" "$(BUILD)/fdt.o" "$(BUILD)/memory.o" "$(BUILD)/mmu.o" "$(BUILD)/timer.o" "$(BUILD)/virtio_mmio.o" "$(BUILD)/dma.o" "$(BUILD)/test-virtio.o" "$(BUILD)/KERNEL-NET.ELF" "$(BUILD)/test_ipv6" "$(BUILD)/test_smp" "$(BUILD)/test-smp.o" "$(BUILD)/smp.o" "$(BUILD)/smp-asm.o" "$(BUILD)/KERNEL-SMP.ELF" "$(BUILD)/k18-arm-smp.img" "$(BUILD)/tls-client_hello.o" "$(BUILD)/tls-key_schedule.o" "$(BUILD)/tls-record.o" "$(BUILD)/tls-server.o" "$(BUILD)/tls-stream.o" "$(BUILD)/http-site.o"
