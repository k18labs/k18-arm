# Contributing

Keep executable product code in explicitly listed AArch64 `.S` files. Add each new assembly unit to `ASM_SOURCES` in the Makefile. Give every unit a unique stem and a named symbol so its contribution appears in the COFF link map. Python and shell serve as host tooling.

For an assembly change, describe the calling convention, affected firmware state and expected observable behavior. Include the applicable build, host-test and QEMU results from the [README](README.md). Propose each new subsystem with its own interface and acceptance tests. [Roadmap](docs/roadmap.md)
