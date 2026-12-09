# Contributing

Keep executable product code in explicitly listed AArch64 `.S` files. Add each new assembly unit to the source list for the build that uses it.

- Phase 1 boot builds use the source lists in [tools/build_phase1.sh](tools/build_phase1.sh).
- Phase 2 product and test variants use the appropriate JSON manifest under [tools/phase2-build](tools/phase2-build/).
- The configured HTTPS product uses the source lists in [tools/arm_https_manifest.py](tools/arm_https_manifest.py).

Give each unit a unique filename stem within its build and a named symbol so its contribution appears in the link map. Python and shell serve as host tooling.

For an assembly change, describe the calling convention, affected firmware state and expected observable behavior. Include the applicable build, host-test and QEMU results from the [README](README.md). Propose each new subsystem with its own interface and acceptance tests. [Roadmap](docs/roadmap.md)
