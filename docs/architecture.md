# Assembly-first architecture

The build produces one AArch64 PE/COFF EFI application. Clang's integrated assembler emits one COFF object per explicitly listed assembly unit. LLD links the objects with `efi_main` as the entry point, the EFI application subsystem, a zero timestamp and default libraries disabled. The build checks each object's machine type. The build derives the complete object list from the declared assembly sources and writes it to `BOOTAA64.rsp`. LLD reads its object inputs from that file. The guard checks each response-file path against the expected build directory and source stem, then compares the map's symbol origins with the same list.

## Firmware call sequence

1. AAVMF loads `EFI/BOOT/BOOTAA64.EFI`. At entry, x0 holds the image handle and x1 holds the system table.
2. `efi_main` checks the system table, console output protocol and OutputString pointers. A null pointer returns EFI_LOAD_ERROR.
3. The entry prints the first UTF-16 console line and calls `kernel_smoke` with the system table in x0 and the console pointer in x1.
4. The stub prints its marker through the firmware console and returns. The entry prints the success marker and returns EFI_SUCCESS.

Firmware retains ownership throughout this call. The smoke test observes console output. Firmware handoff, exception handling, independent kernel execution and services require separate implementations. [Roadmap](roadmap.md)
