# Deployment operations

This document describes a cautious deployment flow for people building K18 ARM from
source. GitHub source releases do not include EFI or disk-image binaries. Hardware
boot, UEFI Secure Boot enforcement, and signing are deployment-owner responsibilities;
QEMU tests do not prove those platform settings.

## Tested reference setup

- QEMU validation uses AAVMF with QEMU `virt`, AArch64, virtio-net MMIO, DHCP,
  and an emulated CPU model that provides AES, PMULL, and RNDR. The system rejects
  startup when required crypto features or entropy are unavailable.
- Host-forwarded QEMU checks establish service behavior in that emulated setup; they
  do not certify any physical board, UEFI firmware, NIC, switch, or firewall.

## Hardware deployment considerations (not validated by QEMU)

- Before deployment, qualify the target UEFI AArch64 platform, MMIO virtio-net
  device, AES/PMULL/RNDR CPU features, firmware memory map, and entropy source.
- Place the service NIC on a dedicated, trusted network segment. The current service
  acquires IPv4 configuration with DHCP. IPv6 is supported when enabled in the build
  and the network provides IPv6 neighbor discovery and routing.
- Permit only intended web traffic to the service (TCP 443 for TLS; TCP 80 only when
  the chosen HTTP behavior needs it). Restrict outbound access at the network
  boundary; the kernel has no remote administration interface.
- DHCP relay/off-link server support is not implemented. Use a directly reachable
  DHCP server or a local reservation. Confirm assigned addresses and upstream
  firewall rules before serving traffic.
- Build `SITE.BIN` from public site content and `IDENTITY.BIN` from the matching
  certificate and private key. Treat `IDENTITY.BIN` as a secret because it contains
  the P-256 private scalar. Keep the key and identity file out of source control,
  test logs, and shared build artifacts.

## Build and verify an update

1. From a reviewed source revision, create a clean toolchain environment using the
   pinned dependencies in `requirements-build.txt` and build the sealed product
   with the selected site and identity files.
2. Run `make test`, `make qemu-check`, and `make size-check` with those same inputs.
   Run `tools/check-reproducible.py --kernel-packed --pins-header ...` with the
   generated sealed EFI, packed kernel, site, and identity. The tool builds two FAT
   images with different input modification times and checks that their SHA-256
   digests match.
3. Review the exact artifact hashes and system payload report. The generated sealed
   EFI pins the kernel, site, and identity bytes together. Build or copy the EFI and
   all three pinned artifacts as one release set; mixing files from different builds
   must fail closed.
4. Deployment owner step, not performed or validated by this repository: sign
   `BOOTAA64-SEALED.EFI` using the organization’s approved UEFI signing process.
   Verify the signature with the trust chain intended for the target. Protect signing
   keys in an approved key store; never add them to the repository or build image.
5. Deployment owner step, not performed or validated here: enroll the intended
   certificate and enable Secure Boot on a staging device. Confirm the signed image
   boots and a deliberately modified pinned artifact is rejected before kernel entry.
   Then test the site and TLS certificate from an external client on the target network.
6. Deployment owner step, not performed or validated here: deploy the complete image
   as a unit during a maintenance window and verify boot, network assignment, TLS
   certificate, and site response. Keep a known-good signed recovery image under
   physical or administrative control.

Do not treat unsigned QEMU firmware, the default development loader, or the artifact
pin test as proof of Secure Boot authenticity. The pin test proves only that the
sealed loader rejects data which does not match its compiled hashes.

## Rollback and recovery limits

The current loader has no monotonic version counter or anti-rollback policy. Secure
Boot signature verification alone can still accept an older, correctly signed image.
Until a future authenticated version policy is implemented and tested, restrict
physical boot-media access, track deployed image versions externally, and do not
claim protection from downgrade attacks. Restoring a previous image is a manual,
owner-controlled recovery action and can restore known vulnerabilities too.

## Release-owner checklist

- [ ] Sign the sealed EFI with the approved organizational key.
- [ ] Enroll and verify the matching Secure Boot trust certificate on each target.
- [ ] Validate boot, CPU features, virtio-net, DHCP/IPv6, and TLS on the actual hardware.
- [ ] Define an external release-version and recovery process that accounts for the
  loader's lack of anti-rollback enforcement.
- [ ] Record image hashes and deployment results without recording private keys.
