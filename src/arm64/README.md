# AArch64 assembly

`uefi_smoke.S` exports the PE entry point `efi_main`. It checks firmware console pointers, prints the entry and success lines, and preserves the system table and console across calls in callee-saved registers.

`kernel_smoke.S` exports the linked function `kernel_smoke`. It receives the system table in x0 and the console pointer in x1, invokes OutputString with a UTF-16 marker and returns to its caller. Both functions keep the stack 16-byte aligned across calls.

Build from the repository root with `make`. Run `make check-assembly-only` to check the link response file and symbol map against the Makefile's declared assembly inputs. [Firmware call sequence](../../docs/architecture.md)
