# Third-party notices

K18-ARM source is licensed under the [Apache License 2.0](LICENSE). The
optional strict QEMU firmware profile includes a
[patch](tools/qemu-profile/strict-edk2.patch) with excerpts from EDK II's
`EmbeddedPkg/Drivers/FdtClientDxe/FdtClientDxe.c` and `FdtClientDxe.inf` at
[revision `46548b1adac82211d8d11da12dd914f41e7aa775`](https://github.com/tianocore/edk2/tree/46548b1adac82211d8d11da12dd914f41e7aa775/EmbeddedPkg/Drivers/FdtClientDxe).
Those excerpts retain their upstream BSD-2-Clause-Patent terms. The
[EDK II license](tools/qemu-profile/LICENSE.edk2) accompanies the patch.

Copyright (c) 2016, Linaro Ltd. All rights reserved.
