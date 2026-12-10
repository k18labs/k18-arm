// SPDX-License-Identifier: Apache-2.0
// Private ABI for the bounded, directly mapped virtio-mmio backend.
.ifndef K18_VIRTIO_MMIO_HW_ABI_INC
.equ K18_VIRTIO_MMIO_HW_ABI_INC, 1

.equ K18_VMIO_HW_APERTURE,          0x200
.equ K18_VMIO_HW_CTX_MAGIC,         0x3158544338314b
.equ K18_VMIO_HW_CTX_BYTES,         64
.equ K18_VMIO_HW_CTX_PLATFORM,      K18_VMIO_AUTH_PLATFORM
.equ K18_VMIO_HW_CTX_MMU,           K18_VMIO_AUTH_MMU
.equ K18_VMIO_HW_CTX_CANDIDATE,     K18_VMIO_AUTH_CANDIDATE
.equ K18_VMIO_HW_CTX_BASE,          24
.equ K18_VMIO_HW_CTX_BYTES_OFF,     32
.equ K18_VMIO_HW_CTX_MAGIC_OFF,     40
.equ K18_VMIO_HW_CTX_TRANSPORT,     48

.equ K18_VMIO_HW_BIND_OK,           0
.equ K18_VMIO_HW_BIND_ARGUMENT,     1
.equ K18_VMIO_HW_BIND_AUTH,         2

// k18_virtio_mmio_hw_bind(platform, mmu, candidate_index, transport_state)
// -> x0=status, x1=ops pointer, x2=0x200 aperture, x3=authorization pointer.
// k18_virtio_mmio_hw_rebind_after_reset has the same inputs/outputs, preserves
// the transport's confirmed-reset proof, and revalidates the exact canonical
// binding before rebuilding the callback vector without a device write.
// The singleton backend is for the current single-core K18 runtime.
// Config reads require this exact state to have FEATURES_OK/DRIVER_OK and
// the negotiated virtio-net MAC feature.

.endif
