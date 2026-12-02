# Contributing

K18 ARM is a separate AArch64 port. Keep its source and build changes self-contained;
do not copy x86-specific boot, interrupt, or crypto instructions into the ARM target.

## Before submitting a change

1. Follow the setup in [README.md](README.md) and use the pinned build dependencies.
2. Run `make test PYTHON=.venv/bin/python` for host-side checks.
3. Run `make qemu-check PYTHON=.venv/bin/python` for the UEFI, network, crypto, and
   service integration checks when the required QEMU/AAVMF packages are available.
4. Run `make tls-fuzz PYTHON=.venv/bin/python` when changing TLS parsing or handshake
   code.
5. Describe the behavior change, tests run, and any hardware assumptions in the PR.

Do not commit generated build output, deployment identities, private keys, or other
credentials. Do not attach deployment images to source releases. The checked-in test
vectors and their attribution are documented in `test/vectors/README.md`.

Changes are licensed under Apache-2.0, as described in [LICENSE](LICENSE).
