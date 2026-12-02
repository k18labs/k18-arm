# Boot artifact authentication

The release loader is built with SHA-256 pins for the exact `KERNEL.KZ`, `SITE.BIN`,
and `IDENTITY.BIN` files. The pins are generated in `build/artifact_pins.h` and compiled
into `BOOTAA64-SEALED.EFI`. At boot, the loader hashes all three files after reading
them and rejects a mismatch before it decompresses, copies, or executes the kernel.
The image builder checks the same generated header against the bytes it is about to put
on disk, so a changed input causes the build to stop.

## Trust conditions

The hashes are public integrity pins; they are not a digital signature or a secret. An
attacker who can replace both the EFI application and its artifacts can also build a
loader containing replacement pins. To use this as an authenticity chain:

1. Build the sealed loader after selecting the kernel, site, and identity files.
2. Sign the resulting EFI application with an organization-controlled UEFI signing key.
3. Enroll the corresponding trust certificate in firmware and enable Secure Boot
   enforcement.
4. Put that signed EFI application and the exact matching artifacts on the boot volume.

The repository does not contain the signing key, enroll firmware keys, or sign the
generated EFI file. `BOOTAA64-SEALED.EFI` is therefore an unsigned build output until
the deployment owner signs it. The default development and QEMU test loaders are
unsealed and do not verify artifact hashes.

There is no rollback protection. A previously signed loader can boot its previously
pinned files unless deployment policy separately prevents rollback. The image builder
and QEMU test do not prove that a platform enforces Secure Boot or trusts the correct
signing key.

## Checks

`make test` generates temporary pins for its loader fixtures and verifies that the
matching kernel, site, and identity pass, while changing any one of the three fails.
`make product-auth-check SITE=... IDENTITY=...` boots a sealed test loader under QEMU,
then changes `SITE.BIN` and checks that the guest kernel never starts. This tests the
loader's pin behavior; it does not test signed EFI verification or key enrollment.
