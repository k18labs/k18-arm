# SPDX-License-Identifier: Apache-2.0
"""Structural contracts for recovery failure paths not injectable in QEMU."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


def block(source, start, end):
    return source.split(start, 1)[1].split(end, 1)[0]


class RecoveryFailClosedContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runtime = (ROOT / "src/arm64/net_runtime.S").read_text(encoding="utf-8")
        cls.virtio = (ROOT / "src/arm64/virtio_mmio.S").read_text(encoding="utf-8")

    def test_global_pause_precedes_reset_and_reset_confirmation_precedes_rekey(self):
        recovery = block(self.runtime, "k18_net_runtime_recover:", ".size k18_net_runtime_recover")
        pause = recovery.index("bl      k18_net_smp_product_pause")
        reset = recovery.index("bl      k18_virtio_mmio_reset")
        reset_result = recovery.index("cbnz    x0, .Lrecover_reset_fail", reset)
        rekey = recovery.index("bl      k18_net_smp_product_rekey")
        attach = recovery.index("bl      k18_net_runtime_attach_epoch")
        self.assertLess(pause, reset)
        self.assertLess(reset, reset_result)
        self.assertLess(reset_result, rekey)
        self.assertLess(rekey, attach)
        self.assertRegex(recovery, r"cmp\s+w9,\s*#1\s+b\.ne\s+\.Lrecover_state_fail")

    def test_coordinator_and_reset_failures_share_disabled_locked_cleanup(self):
        recovery = block(self.runtime, "k18_net_runtime_recover:", ".size k18_net_runtime_recover")
        coordinator = block(recovery, ".Lrecover_coordinator_fail:", ".Lrecover_reset_fail:")
        failures = block(recovery, ".Lrecover_reset_fail:", ".Lrecover_argument:")
        for label in (coordinator, failures):
            self.assertIn("K18_NETRT_ST_RECOVERY_LOCKED", label)
            self.assertIn("K18_NETRT_DISABLED", label)
            self.assertIn("K18_NETRT_ST_DRIVER_OK", label)
            self.assertIn("K18_NETRT_ST_LEASE", label)
        self.assertIn("K18_NETRT_ERR_RECOVERY", coordinator)
        self.assertIn("b       .Lrecover_failed", failures)
        self.assertIn(".Lrecover_rekey_fail:", failures)
        self.assertIn(".Lrecover_attach_fail:", failures)
        cleanup = block(recovery, ".Lrecover_failed:", ".Lrecover_argument:")
        self.assertRegex(cleanup, r"ldr\s+w10,\s*\[x19, #K18_NETRT_ST_DRIVER_OK\]\s+cbz\s+w10, 2f")
        self.assertIn("bl      k18_virtio_mmio_reset", cleanup)
        self.assertIn("str     w0, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]", cleanup)
        self.assertLess(cleanup.index("K18_NETRT_ST_RECOVERY_LOCKED"),
                        cleanup.index("K18_NETRT_ST_STATUS"))

    def test_replacement_epoch_capacity_is_checked_before_allocation(self):
        attach = block(self.runtime, "k18_net_runtime_attach_epoch:", ".size k18_net_runtime_attach_epoch")
        capacity = attach.index("b.hs    .Lnet_attach_epoch_capacity")
        first_alloc = attach.index("bl      k18_dma_alloc")
        publish = attach.index("K18_NETRT_ST_DMA_RECORDS")
        self.assertLess(capacity, first_alloc)
        self.assertLess(first_alloc, publish)
        self.assertIn("K18_NETRT_DMA_MAX_EPOCHS", attach)
        self.assertIn("K18_NETRT_ST_DMA_BANKS", attach)

    def test_reset_proof_requires_status_readback_and_fails_without_a_second_reset_write(self):
        init = block(self.virtio, "k18_virtio_mmio_init:", ".size k18_virtio_mmio_init")
        proof = block(init, "// A caller may carry the exact successful reset proof",
                      ".Lvmio_init_reset:")
        self.assertIn("bl      .Lread32", proof)
        self.assertIn("cbnz    x1, .Lvmio_reset_proof_backend", proof)
        self.assertIn("cbnz    w0, .Lvmio_reset_proof_invalid", proof)
        self.assertIn("b       .Lreset_done", proof)
        invalid = block(self.virtio, ".Lvmio_reset_proof_invalid:", ".Lvmio_done:")
        self.assertIn(".Lvmio_reset_proof_backend:", invalid)
        self.assertIn(".Lvmio_reset_proof_no_write:", invalid)
        self.assertNotIn("bl      .Lwrite32", invalid)
        self.assertNotIn("K18_VMIO_REG_STATUS", invalid)

    def test_recovery_failure_keeps_old_banks_pinned(self):
        recovery = block(self.runtime, "k18_net_runtime_recover:", ".size k18_net_runtime_recover")
        failure = block(recovery, ".Lrecover_failed:", ".Lrecover_argument:")
        attach = block(self.runtime, "k18_net_runtime_attach_epoch:", ".size k18_net_runtime_attach_epoch")
        self.assertNotRegex(failure, r"bl\s+k18_dma_(?:free|release)")
        self.assertNotRegex(attach, r"bl\s+k18_dma_(?:free|release)")
        capacity = block(attach, ".Lnet_attach_epoch_capacity:", ".Lnet_attach_epoch_state:")
        self.assertIn("mov     x0, #K18_DMA_STATUS_CAPACITY", capacity)


if __name__ == "__main__":
    unittest.main()
