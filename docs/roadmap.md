# Subsystem roadmap

The current milestone ends when the UEFI entry calls the linked assembly stub and all three console markers appear. Each following milestone needs its own design, implementation and validation.

| Milestone | Planned scope and acceptance evidence |
| --- | --- |
| Firmware handoff and exceptions | Define the kernel entry ABI, acquire the memory map, exit boot services with retry handling, and demonstrate exception-vector diagnostics. |
| Memory, MMU, FDT and timer | Validate firmware and device-tree input bounds, enforce writable/executable separation and exercise timer interrupts. |
| Virtio, DMA and networking | Bound queue and buffer ownership, validate packet lengths and test device and network behavior under QEMU. |
| Assembly crypto and TLS/HTTP | Check primitives against reference vectors, fail closed on entropy failure, wipe secrets, and exercise bounded handshake and request deadlines. |
| SMP and release validation | Test per-CPU state, ownership and synchronization under concurrency. Validate reproducible artifacts and document supported deployment targets before release. |
