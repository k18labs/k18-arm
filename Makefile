CLANG ?= clang
LLD_LINK ?= lld-link
LD_LLD ?= ld.lld
LLVM_READELF ?= llvm-readelf
LLVM_READOBJ ?= llvm-readobj
PYTHON ?= python3
QEMU ?= qemu-system-aarch64
FIRMWARE_CODE ?= /usr/share/AAVMF/AAVMF_CODE.fd
FIRMWARE_VARS ?= /usr/share/AAVMF/AAVMF_VARS.fd
BUILD ?= build

PHASE1_BUILD := $(BUILD)/phase1
PRODUCT_DIR := $(PHASE1_BUILD)/product
EFI_IMAGE := $(PRODUCT_DIR)/BOOTAA64.EFI
KERNEL_ELF := $(PRODUCT_DIR)/KERNEL.ELF
TEST_EFI := $(PHASE1_BUILD)/sha256/BOOTAA64.EFI
ELF_TEST_EFI := $(PHASE1_BUILD)/elf_validate/BOOTAA64.EFI
FAULT_EFI := $(PHASE1_BUILD)/fault/BOOTAA64.EFI
FAULT_KERNEL := $(PHASE1_BUILD)/fault/KERNEL.ELF

.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
.PHONY: all asm-smoke product check-assembly-only kernel-elf-check test-artifacts \
	host-check sha256-check elf-validator-check qemu-check qemu-kernel-tamper-check \
	qemu-handoff-reject-check qemu-stale-map-check qemu-fault-check qemu-el2-check \
	qemu-vhe-check check reproduce-check clean

all: product
asm-smoke: product
product:
	BUILD="$(BUILD)" CLANG="$(CLANG)" LLD_LINK="$(LLD_LINK)" LD_LLD="$(LD_LLD)" \
	LLVM_READELF="$(LLVM_READELF)" LLVM_READOBJ="$(LLVM_READOBJ)" PYTHON="$(PYTHON)" \
		bash tools/build_phase1.sh product

check-assembly-only: product
	$(PYTHON) tools/check_assembly_only.py --response-file "$(PRODUCT_DIR)/BOOTAA64.rsp" \
		--map "$(PRODUCT_DIR)/BOOTAA64.map" --source src/arm64/sha256.S \
		--source src/arm64/elf_validate.S --source src/arm64/uefi_handoff.S

kernel-elf-check: product
	$(PYTHON) tools/check_kernel_elf.py "$(KERNEL_ELF)"
	$(LLVM_READELF) -h -l -r "$(KERNEL_ELF)"
	@if $(LLVM_READELF) --symbols "$(KERNEL_ELF)" | grep -Eq 'UND[[:space:]]+[^[:space:]]'; then \
		echo 'kernel ELF has undefined symbols' >&2; exit 1; fi
	@if $(LLVM_READELF) -l "$(KERNEL_ELF)" | grep -E 'LOAD.*RWE'; then \
		echo 'kernel ELF contains a writable and executable segment' >&2; exit 1; fi

test-artifacts: product
	BUILD="$(BUILD)" CLANG="$(CLANG)" LLD_LINK="$(LLD_LINK)" LD_LLD="$(LD_LLD)" \
	LLVM_READELF="$(LLVM_READELF)" LLVM_READOBJ="$(LLVM_READOBJ)" PYTHON="$(PYTHON)" \
		bash tools/build_phase1.sh tests

host-check:
	$(PYTHON) -m unittest discover -s test -p 'test_*.py' -v

sha256-check: test-artifacts
	$(PYTHON) tools/qemu_sha256_smoke.py --efi "$(TEST_EFI)" --qemu "$(QEMU)" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

elf-validator-check: test-artifacts
	$(PYTHON) tools/qemu_elf_validate_smoke.py --efi "$(ELF_TEST_EFI)" --qemu "$(QEMU)" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

qemu-check: product
	$(PYTHON) tools/qemu_asm_smoke.py --efi "$(EFI_IMAGE)" --kernel "$(KERNEL_ELF)" \
		--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

qemu-kernel-tamper-check: product
	$(PYTHON) tools/qemu_handoff_reject.py --case tamper --efi "$(EFI_IMAGE)" \
		--kernel "$(KERNEL_ELF)" --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)"

qemu-handoff-reject-check: test-artifacts
	$(PYTHON) tools/qemu_handoff_reject.py --case invalid-elf \
		--efi "$(PHASE1_BUILD)/invalid-elf/BOOTAA64.EFI" \
		--kernel "$(PHASE1_BUILD)/invalid-elf/KERNEL.ELF" --qemu "$(QEMU)" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"
	@set -e; for n in 2 3 4 5 6 8 9 10 11 12 13 19; do \
		$(PYTHON) tools/qemu_handoff_reject.py --case invalid-fdt \
			--efi "$(PHASE1_BUILD)/fdt-$$n/BOOTAA64.EFI" --kernel "$(KERNEL_ELF)" \
			--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" \
			--firmware-vars "$(FIRMWARE_VARS)"; \
	done
	@set -e; for n in 15 16; do \
		$(PYTHON) tools/qemu_handoff_reject.py --case fdt-service-error \
			--efi "$(PHASE1_BUILD)/fdt-$$n/BOOTAA64.EFI" --kernel "$(KERNEL_ELF)" \
			--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" \
			--firmware-vars "$(FIRMWARE_VARS)"; \
	done
	@set -e; for n in 1 7 14 17 18; do \
		$(PYTHON) tools/qemu_asm_smoke.py --efi "$(PHASE1_BUILD)/fdt-$$n/BOOTAA64.EFI" \
			--kernel "$(KERNEL_ELF)" --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" \
			--firmware-vars "$(FIRMWARE_VARS)"; \
	done

qemu-stale-map-check: test-artifacts
	$(PYTHON) tools/qemu_stale_map_smoke.py --mode recover-once \
		--efi "$(PHASE1_BUILD)/stale-recover-once/BOOTAA64.EFI" --kernel "$(KERNEL_ELF)" \
		--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"
	$(PYTHON) tools/qemu_stale_map_smoke.py --mode exhaustion \
		--efi "$(PHASE1_BUILD)/stale-exhaustion/BOOTAA64.EFI" --kernel "$(KERNEL_ELF)" \
		--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

qemu-fault-check: test-artifacts
	$(PYTHON) tools/qemu_fault_smoke.py --efi "$(FAULT_EFI)" --kernel "$(FAULT_KERNEL)" \
		--qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

qemu-el2-check: test-artifacts
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_asm_smoke.py --efi "$(PHASE1_BUILD)/el2/BOOTAA64.EFI" \
		--kernel "$(KERNEL_ELF)" --qemu "$(PHASE1_BUILD)/qemu-el2" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

qemu-vhe-check: test-artifacts
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_asm_smoke.py --efi "$(PHASE1_BUILD)/el2/BOOTAA64.EFI" \
		--kernel "$(KERNEL_ELF)" --qemu "$(PHASE1_BUILD)/qemu-vhe" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

check: check-assembly-only kernel-elf-check host-check sha256-check elf-validator-check \
	qemu-check qemu-kernel-tamper-check qemu-handoff-reject-check qemu-stale-map-check \
	qemu-fault-check qemu-el2-check qemu-vhe-check

reproduce-check: product
	@first=$$(sha256sum "$(EFI_IMAGE)" "$(KERNEL_ELF)"); \
	$(MAKE) clean; $(MAKE) product; \
	test "$$first" = "$$(sha256sum "$(EFI_IMAGE)" "$(KERNEL_ELF)")"

clean:
	rm -rf -- "build/phase1"
