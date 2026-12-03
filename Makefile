CLANG ?= clang
LLD_LINK ?= lld-link
LLVM_READOBJ ?= llvm-readobj
BUILD ?= build

ASM_SOURCES := src/arm64/uefi_smoke.S src/arm64/kernel_smoke.S
ASM_OBJECTS := $(patsubst src/arm64/%.S,$(BUILD)/%.obj,$(ASM_SOURCES))
EFI_IMAGE := $(BUILD)/BOOTAA64.EFI
EFI_MAP := $(BUILD)/BOOTAA64.map
EFI_RESPONSE := $(BUILD)/BOOTAA64.rsp

.DEFAULT_GOAL := asm-smoke
.DELETE_ON_ERROR:
.PHONY: asm-smoke check-assembly-only clean

asm-smoke: $(EFI_IMAGE) $(EFI_MAP)

check-assembly-only: asm-smoke
	python3 tools/check_assembly_only.py --response-file "$(EFI_RESPONSE)" --map "$(EFI_MAP)" $(foreach source,$(ASM_SOURCES),--source "$(source)")

clean:
	$(RM) $(ASM_OBJECTS) "$(EFI_IMAGE)" "$(EFI_MAP)" "$(EFI_RESPONSE)"

$(BUILD):
	mkdir -p "$@"

$(BUILD)/%.obj: src/arm64/%.S | $(BUILD)
	$(CLANG) --target=aarch64-unknown-windows -fintegrated-as -c "$<" -o "$@"

$(EFI_RESPONSE): Makefile | $(BUILD)
	printf '"%s"\n' $(foreach object,$(ASM_OBJECTS),"$(object)") > "$@"

$(EFI_IMAGE) $(EFI_MAP) &: $(ASM_OBJECTS) $(EFI_RESPONSE) Makefile
	@set -e; for object in $(ASM_OBJECTS); do \
		headers=$$($(LLVM_READOBJ) --file-headers "$$object"); \
		if ! printf '%s\n' "$$headers" | grep -q 'Machine: IMAGE_FILE_MACHINE_ARM64 (0xAA64)'; then \
			printf '%s is not AArch64 COFF\n' "$$object" >&2; \
			exit 1; \
		fi; \
	done
	$(LLD_LINK) /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /map:"$(EFI_MAP)" /out:"$(EFI_IMAGE)" @"$(EFI_RESPONSE)"
