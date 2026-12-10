# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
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
LIVE_PROFILE_STATUS ?= 3
STRICT_QEMU ?= tools/qemu-profile/qemu-virt-no-acpi
STRICT_FIRMWARE_CODE ?= build/qemu-strict-firmware/STRICT_ARMVIRT_CODE.fd

PHASE1_BUILD := $(BUILD)/phase1
PRODUCT_DIR := $(PHASE1_BUILD)/product
EFI_IMAGE := $(PRODUCT_DIR)/BOOTAA64.EFI
KERNEL_ELF := $(PRODUCT_DIR)/KERNEL.ELF
TEST_EFI := $(PHASE1_BUILD)/sha256/BOOTAA64.EFI
ELF_TEST_EFI := $(PHASE1_BUILD)/elf_validate/BOOTAA64.EFI
FAULT_EFI := $(PHASE1_BUILD)/fault/BOOTAA64.EFI
FAULT_KERNEL := $(PHASE1_BUILD)/fault/KERNEL.ELF
PHASE2_BUILD := build/phase2
PHASE2_PRODUCT_DIR := $(PHASE2_BUILD)/product-image
PHASE2_MANIFESTS := mmio-probe fdt-test platform-test memory-test mmu-tables-test mmu-test clock-test

.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
.PHONY: all asm-smoke product check-assembly-only kernel-elf-check test-artifacts \
	host-check sha256-check elf-validator-check qemu-check qemu-kernel-tamper-check \
	qemu-handoff-reject-check qemu-stale-map-check qemu-fault-check qemu-el2-check \
	qemu-vhe-check check reproduce-check phase2-product phase2-builds phase2-check \
	phase2-qemu-check phase2-mmio-check phase2-fdt-check phase2-platform-check \
	phase2-memory-check phase2-mmu-tables-check phase2-mmu-check phase2-clock-check \
	phase2-build-mmio-probe phase2-build-fdt-test phase2-build-platform-test \
	phase2-build-memory-test phase2-build-mmu-tables-test phase2-build-mmu-test \
	phase2-build-clock-test phase2-build-virtio-hw-probe phase2-virtio-hw-probe-check \
	phase2-build-tcp-echo-test phase2-tcp-echo-check \
	phase2-concurrent-https-harness-check \
	phase2-build-smp-state-test phase2-smp-state-reorder-check phase2-smp-fault-check phase2-smp-start-check phase2-smp-worker-assignment-check phase2-smp-queue-check phase2-smp-dispatch-check phase2-smp-bridge-check phase2-smp-demux-check \
	phase2-build-arm-product phase2-product-check phase2-live-dhcp-check \
	phase2-https-product-check phase2-ipv4-only-https-check phase2-dhcp-maintenance-check \
	phase2-concurrent-https-product-check phase2-concurrent-https-cpu-matrix-check phase2-client-lifecycle-check \
	phase2-ipv6-https-check phase2-network-recovery-check \
	phase2-build-p256-test p256-test ipv6-neighbor-model-check net-client-model-check \
	phase2-net-client-check phase2-net-service-worker-check \
	phase2-net-https-client-api-check \
	clean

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
	mkdir -p "$(PHASE2_BUILD)"
	$(PYTHON) -m unittest discover -s test -p 'test_*.py' -v

ipv6-neighbor-model-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_net_ipv6_control_model.py -v

net-client-model-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_net_client_model.py -v

phase2-net-client-check: net-client-model-check

phase2-smp-demux-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_net_smp_demux.py -v

# DMA-free, caller-context TCP frame processing used by network workers.
phase2-net-service-worker-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_net_service_worker.py -v

# Explicit bounded TLS client-state API model with a test-only deterministic signer.
phase2-net-https-client-api-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_net_https_client_api.py -v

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
	@set -e; for n in 2 3 4 5 6 7 8 9 10 11 12 13 20; do \
		echo "QEMU invalid-FDT fixture $$n"; \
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
	@set -e; for n in 1 14 17 18 19 21; do \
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

# Build a separate Phase 2 product pair. The ordinary `product` target and its
# Phase 1 artifact paths remain unchanged until the strict and stock QEMU gates
# have both passed.
phase2-build-arm-product:
	$(PYTHON) tools/build_phase2_variant.py --product-policy --manifest tools/phase2-build/arm-product.json --out $(PHASE2_PRODUCT_DIR)

phase2-product: phase2-build-arm-product
	$(PYTHON) tools/check_kernel_elf.py "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF"
	$(LLVM_READELF) -h -l -r "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF"
	@if $(LLVM_READELF) --symbols "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF" | grep -Eq 'UND[[:space:]]+[^[:space:]]'; then \
		echo 'Phase 2 product kernel has undefined symbols' >&2; exit 1; fi
	@if $(LLVM_READELF) -l "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF" | grep -E 'LOAD.*RWE'; then \
		echo 'Phase 2 product kernel contains a writable and executable segment' >&2; exit 1; fi

phase2-product-check: phase2-product
	$(PYTHON) tools/qemu_phase2_product_smoke.py --efi "$(PHASE2_PRODUCT_DIR)/BOOTAA64.EFI" \
		--kernel "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF" --strict-qemu "$(STRICT_QEMU)" \
		--strict-firmware-code "$(STRICT_FIRMWARE_CODE)" --stock-qemu "$(QEMU)" \
		--stock-firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"
	$(MAKE) phase2-live-dhcp-check PHASE2_PRODUCT_DIR="$(PHASE2_PRODUCT_DIR)"

phase2-live-dhcp-check: phase2-build-arm-product
	$(PYTHON) tools/qemu_product_dhcp_smoke.py --efi "$(PHASE2_PRODUCT_DIR)/BOOTAA64.EFI" \
		--kernel "$(PHASE2_PRODUCT_DIR)/KERNEL.ELF" --strict-qemu "$(STRICT_QEMU)" \
		--strict-firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# Local credentials and packed test content are generated under ignored build/.
phase2-https-product-check:
	$(PYTHON) tools/qemu_https_product_smoke.py --strict-qemu "$(STRICT_QEMU)" \
		--strict-firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

phase2-ipv4-only-https-check:
	$(PYTHON) tools/qemu_https_product_smoke.py --ipv4-only --strict-qemu "$(STRICT_QEMU)" \
		--strict-firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# This live peer needs an isolated, rootless Linux TAP network.
phase2-dhcp-maintenance-check:
	K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_product_dhcp_smoke.py \
		--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)" --maintenance all

# Strict two-vCPU product gate: concurrent TLS handshakes, partial HTTP overlap,
# renewal while sessions are live, and wire-observed tuple overlap.
phase2-concurrent-https-product-check:
	K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_product_dhcp_smoke.py \
		--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)" --maintenance renew --lease 12,4,8 \
		--smp-cpus 2 --concurrent-clients

# Exercise overlapping client traffic with one and three worker CPUs. The
# separate single-core HTTPS gate covers the no-worker single-client profile.
# Use a longer synthetic lease here because creating two parallel OpenSSL
# handshakes can consume the short 12-second DHCP T1 window at four vCPUs.
phase2-concurrent-https-cpu-matrix-check:
	@set -e; for cpus in 2 4; do \
		K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_product_dhcp_smoke.py \
			--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
			--firmware-vars "$(FIRMWARE_VARS)" --maintenance renew --lease 30,10,20 \
			--smp-cpus "$$cpus" --concurrent-clients; \
	done

# Prove a clean TLS/TCP close, client-row reap, and a third distinct verified
# HTTPS lifetime on the strict two-CPU product.
phase2-client-lifecycle-check:
	K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_https_client_lifecycle.py \
		--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)"

# The private wire supplies DHCPv4 and Router Advertisements to the default HTTPS build.
phase2-ipv6-https-check:
	K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_ipv6_https_smoke.py \
		--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)"

# Test-only trigger in a disposable strict-QEMU image with two HTTPS workers.
phase2-network-recovery-check:
	K18_TEST_SCRATCH_ROOT=/tmp/k18-arm-test-scratch unshare --user --map-root-user --net $(PYTHON) tools/qemu_network_recovery.py \
		--strict-qemu "$(STRICT_QEMU)" --strict-firmware-code "$(STRICT_FIRMWARE_CODE)" \
		--firmware-vars "$(FIRMWARE_VARS)"

# Isolated test image: deterministic entropy and echo handling never enter the
# normal arm-product manifest.
phase2-build-tcp-echo-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/tcp-echo-test.json --out $(PHASE2_BUILD)/tcp-echo-test

# Directly exercise boot-CPU-last state-slot remapping with synthetic topology.
phase2-build-smp-state-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/smp-state-test.json --out $(PHASE2_BUILD)/smp-state-test

phase2-smp-state-reorder-check: phase2-build-smp-state-test
	$(PYTHON) tools/qemu_smp_state_reorder_smoke.py --efi $(PHASE2_BUILD)/smp-state-test/BOOTAA64.EFI \
		--kernel $(PHASE2_BUILD)/smp-state-test/KERNEL.ELF --qemu "$(QEMU)" \
		--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# Run production vectors on multiple CPUs with a separate, test-only PSCI caller.
phase2-smp-fault-check:
	$(PYTHON) tools/qemu_smp_fault_smoke.py --clang "$(CLANG)" --qemu "$(QEMU)"

phase2-smp-start-check:
	$(PYTHON) tools/qemu_smp_start_smoke.py --qemu "$(STRICT_QEMU)" \
		--firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# Strict multi-CPU assignment fixture and its relocation diagnostic unit checks.
phase2-smp-worker-assignment-check:
	$(PYTHON) -m unittest discover -s test -p test_qemu_smp_worker_assignment.py -v
	$(PYTHON) tools/qemu_smp_worker_assignment_smoke.py --qemu "$(STRICT_QEMU)" \
		--firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# Isolated CPU-owned SPSC queue vectors; this model is never linked to product.
phase2-smp-queue-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_smp_queue.py -v

# Isolated copied-frame CPU0/worker ownership gate; never linked to product.
phase2-smp-dispatch-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_smp_dispatch.py -v

# Isolated CPU0 runtime-borrow to copied-ingress bridge ownership gate.
phase2-smp-bridge-check:
	CLANG="$(CLANG)" QEMU="$(QEMU)" $(PYTHON) -m unittest discover -s test -p test_smp_bridge.py -v

# Host-only harness gate for overlapping OpenSSL sessions and TAP TCP tuple evidence.
# It does not claim the current guest product supports concurrent clients.
phase2-concurrent-https-harness-check:
	$(PYTHON) -m unittest discover -s test -p test_qemu_concurrent_https_clients.py -v

phase2-tcp-echo-check: phase2-build-tcp-echo-test
	$(PYTHON) tools/qemu_tcp_service_smoke.py --efi $(PHASE2_BUILD)/tcp-echo-test/BOOTAA64.EFI \
		--kernel $(PHASE2_BUILD)/tcp-echo-test/KERNEL.ELF --strict-qemu "$(STRICT_QEMU)" \
		--strict-firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

# The P-256 signer model is built separately with test-only explicit-nonce hooks.
phase2-build-p256-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/p256-test.json --out $(PHASE2_BUILD)/p256-test

p256-test: phase2-build-p256-test
	$(PYTHON) -m unittest discover -s test -p 'test_p256_*.py' -v
	$(PYTHON) -m unittest discover -s test -p 'test_ecdsa_der.py' -v

phase2-builds: $(addprefix phase2-build-,$(PHASE2_MANIFESTS))

phase2-build-mmio-probe:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/mmio-probe.json --out $(PHASE2_BUILD)/mmio-probe

phase2-build-fdt-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/fdt-test.json --out $(PHASE2_BUILD)/fdt-test

phase2-build-platform-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/platform-test.json --out $(PHASE2_BUILD)/platform-test

phase2-build-memory-test:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/memory-test.json --out $(PHASE2_BUILD)/memory-test

phase2-build-mmu-tables-test:
	LIVE_PROFILE_STATUS="$(LIVE_PROFILE_STATUS)" $(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/mmu-tables-test.json --out $(PHASE2_BUILD)/mmu-tables-test

phase2-build-mmu-test:
	LIVE_PROFILE_STATUS="$(LIVE_PROFILE_STATUS)" $(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/mmu-test.json --out $(PHASE2_BUILD)/mmu-test

phase2-build-clock-test:
	LIVE_PROFILE_STATUS="$(LIVE_PROFILE_STATUS)" $(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/clock-test.json --out $(PHASE2_BUILD)/clock-test

# Isolated hardware transport probe. This manifest is deliberately separate
# from arm-product.json so test hook code can never enter the regular product.
phase2-build-virtio-hw-probe:
	$(PYTHON) tools/build_phase2_variant.py --manifest tools/phase2-build/virtio-hw-probe-test.json --out $(PHASE2_BUILD)/virtio-hw-probe

phase2-virtio-hw-probe-check: phase2-build-virtio-hw-probe
	$(PYTHON) tools/qemu_virtio_hw_probe_smoke.py --efi $(PHASE2_BUILD)/virtio-hw-probe/BOOTAA64.EFI \
		--kernel $(PHASE2_BUILD)/virtio-hw-probe/KERNEL.ELF --qemu "$(STRICT_QEMU)" \
		--firmware-code "$(STRICT_FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

phase2-mmio-check: phase2-build-mmio-probe
	@set -e; mkdir -p $(PHASE2_BUILD)/integration; \
	for source_el in 1 2; do \
		for transport in attached detached; do \
			if [ "$$transport" = attached ]; then net_flag=--virtio-net; else net_flag=--no-virtio-net; fi; \
			$(PYTHON) tools/qemu_mmio_map_probe.py --efi $(PHASE2_BUILD)/mmio-probe/BOOTAA64.EFI \
				--kernel $(PHASE2_BUILD)/mmio-probe/KERNEL.ELF --qemu "$(QEMU)" \
				--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" \
				--source-el "$$source_el" "$$net_flag" --expect-live-status $(LIVE_PROFILE_STATUS) \
				--report $(PHASE2_BUILD)/integration/mmio-el"$$source_el"-"$$transport".md; \
		done; \
	done

phase2-fdt-check: phase2-build-fdt-test
	$(PYTHON) tools/qemu_fdt_smoke.py --efi $(PHASE2_BUILD)/fdt-test/BOOTAA64.EFI --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)"

phase2-platform-check: phase2-build-platform-test
	$(PYTHON) tools/qemu_platform_smoke.py --efi $(PHASE2_BUILD)/platform-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/platform-test/KERNEL.ELF --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)

phase2-memory-check: phase2-build-memory-test
	$(PYTHON) tools/qemu_memory_smoke.py --efi $(PHASE2_BUILD)/memory-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/memory-test/KERNEL.ELF --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)

phase2-mmu-tables-check: phase2-build-mmu-tables-test
	$(PYTHON) tools/qemu_mmu_table_audit.py --efi $(PHASE2_BUILD)/mmu-tables-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/mmu-tables-test/KERNEL.ELF --qemu "$(QEMU)" --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)

phase2-mmu-check: phase2-build-mmu-test test-artifacts
	@set -e; for source_el in 1 2; do \
		for case_id in 0 1 2 3 4 5 6 7; do \
			if [ "$$source_el" = 1 ]; then qemu="$(QEMU)"; else qemu="$(PHASE1_BUILD)/qemu-el2"; fi; \
			K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_mmu_smoke.py --efi $(PHASE2_BUILD)/mmu-test/BOOTAA64.EFI \
				--kernel $(PHASE2_BUILD)/mmu-test/KERNEL.ELF --qemu "$$qemu" \
				--firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" \
				--case "$$case_id" --source-el "$$source_el" \
				--expect-live-status "$(LIVE_PROFILE_STATUS)"; \
		done; \
	done

phase2-clock-check: phase2-build-clock-test test-artifacts
	$(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(QEMU)" --profile el1 --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(PHASE1_BUILD)/qemu-el2" --profile el2 --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(PHASE1_BUILD)/qemu-vhe" --profile vhe --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	$(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(QEMU)" --profile el1 --case bad-frequency-zero --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	$(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(QEMU)" --profile el1 --case bad-frequency-low --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	$(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(QEMU)" --profile el1 --case bad-frequency-high --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(PHASE1_BUILD)/qemu-el2" --profile el2 --case trap-counter --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)
	K18_QEMU="$(QEMU)" $(PYTHON) tools/qemu_clock_smoke.py --efi $(PHASE2_BUILD)/clock-test/BOOTAA64.EFI --kernel $(PHASE2_BUILD)/clock-test/KERNEL.ELF --qemu "$(PHASE1_BUILD)/qemu-vhe" --profile vhe --case trap-counter --firmware-code "$(FIRMWARE_CODE)" --firmware-vars "$(FIRMWARE_VARS)" --expect-live-status $(LIVE_PROFILE_STATUS)

phase2-qemu-check: phase2-mmio-check phase2-fdt-check phase2-platform-check \
	phase2-memory-check phase2-mmu-tables-check phase2-mmu-check phase2-clock-check

phase2-check: check phase2-product phase2-builds phase2-qemu-check \
	phase2-https-product-check phase2-ipv4-only-https-check \
	phase2-dhcp-maintenance-check phase2-ipv6-https-check phase2-network-recovery-check \
	phase2-concurrent-https-product-check phase2-concurrent-https-cpu-matrix-check phase2-client-lifecycle-check

reproduce-check: product
	@first=$$(sha256sum "$(EFI_IMAGE)" "$(KERNEL_ELF)"); \
	$(MAKE) clean; $(MAKE) product; \
	test "$$first" = "$$(sha256sum "$(EFI_IMAGE)" "$(KERNEL_ELF)")"

clean:
	rm -rf -- "build/phase1" "build/phase2"
