# SPDX-License-Identifier: Apache-2.0
"""Host checks for the strict-QEMU network recovery harness."""

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools import qemu_network_recovery as recovery


wire = recovery.wire
INITIAL_XID = bytes.fromhex("12345678")
NEXT_XID = bytes.fromhex("23456789")


def dhcp_frame(xid, address=None):
    payload = bytearray(240)
    payload[0:4] = b"\x01\x01\x06\0"
    payload[4:8] = xid
    payload[10:12] = b"\x80\0"
    payload[28:34] = wire.GUEST_MAC
    payload[236:240] = wire.COOKIE
    if address is None:
        payload += bytes((53, 1, 1, 255))
    else:
        payload += bytes((53, 1, 3, 50, 4)) + address
        payload += bytes((54, 4)) + wire.PRIMARY + bytes((255,))
    length = len(payload) + 8
    udp = struct.pack("!HHHH", 68, 67, length, 0) + payload
    pseudo = struct.pack("!4s4sBBH", bytes(4), wire.BROADCAST, 0, 17, length)
    udp = udp[:6] + struct.pack("!H", wire.checksum(pseudo + udp) or 0xffff) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length + 20, 0, 0, 64, 17, 0,
                     bytes(4), wire.BROADCAST)
    ip = ip[:10] + struct.pack("!H", wire.checksum(ip)) + ip[12:]
    return wire.BROADCAST_MAC + wire.GUEST_MAC + b"\x08\x00" + ip + udp


class RecoveryPeerTests(unittest.TestCase):
    def initial_lease(self):
        peer = recovery.RecoveryPeer(None, None)
        peer.guest_frame(dhcp_frame(INITIAL_XID))
        ack = peer.guest_frame(dhcp_frame(INITIAL_XID, wire.GUEST))
        self.assertEqual(ack[46:50], INITIAL_XID)
        self.assertEqual(ack[58:62], wire.GUEST)
        return peer

    def test_recovery_gives_a_changed_address_and_gates_matching_ack(self):
        peer = self.initial_lease()
        peer.arm()
        offer = peer.guest_frame(dhcp_frame(NEXT_XID))
        self.assertEqual(offer[46:50], NEXT_XID)
        self.assertEqual(offer[58:62], recovery.REPLACEMENT_ADDRESS)
        self.assertIsNone(peer.guest_frame(dhcp_frame(NEXT_XID, recovery.REPLACEMENT_ADDRESS)))
        self.assertIsNone(peer.guest_frame(dhcp_frame(NEXT_XID, recovery.REPLACEMENT_ADDRESS)))
        with patch.object(peer, "inject") as send:
            peer.send_stale_ack()
            peer.send_matching_ack()
            stale, matching = (call.args[0] for call in send.call_args_list)
        self.assertEqual(stale[46:50], INITIAL_XID)
        self.assertEqual(matching[46:50], NEXT_XID)
        self.assertEqual(stale[58:62], recovery.REPLACEMENT_ADDRESS)
        self.assertEqual(stale[:40], matching[:40])
        self.assertEqual(stale[50:], matching[50:])

    def test_recovery_rejects_zero_and_original_xids(self):
        for xid in (bytes(4), INITIAL_XID):
            with self.subTest(xid=xid):
                peer = self.initial_lease()
                peer.arm()
                with self.assertRaisesRegex(RuntimeError, "fresh nonzero DHCP transaction ID"):
                    peer.guest_frame(dhcp_frame(xid))

    def test_recovery_request_must_match_offer_address_and_xid(self):
        for xid, address in ((INITIAL_XID, recovery.REPLACEMENT_ADDRESS), (NEXT_XID, wire.GUEST)):
            with self.subTest(xid=xid, address=address):
                peer = self.initial_lease()
                peer.arm()
                peer.guest_frame(dhcp_frame(NEXT_XID))
                with self.assertRaisesRegex(RuntimeError, "selection changed|incorrect addressing"):
                    peer.guest_frame(dhcp_frame(xid, address))


class RecoveryAuditTests(unittest.TestCase):
    def test_reset_trace_requires_one_whole_device_reset_before_ready(self):
        reset = b"virtio_mmio_write_offset virtio_mmio_write offset 0x70 value 0x0\n"
        observation = b"virtio_mmio_read virtio_mmio_read offset 0x70\n"
        driver_ok = b"virtio_mmio_write_offset virtio_mmio_write offset 0x70 value 0xf\n"
        recovery.verify_reset_trace(reset + observation + driver_ok)
        for incomplete in (observation + driver_ok, reset + driver_ok,
                           reset + observation + reset + driver_ok):
            with self.subTest(incomplete=incomplete):
                with self.assertRaisesRegex(RuntimeError, "virtio-mmio trace"):
                    recovery.verify_reset_trace(incomplete)

    def test_dma_recovery_rejects_a_reused_handle_or_page(self):
        def records(base):
            result = []
            for index in range(8):
                record = bytearray(64)
                struct.pack_into("<QIIQQI", record, 0, 0x31414d4438314b, 1, 0,
                                 base + index * 4096, 4096, 1)
                struct.pack_into("<I", record, 48, 1)
                result.append(bytes(record))
            return tuple(result)

        old = SimpleNamespace(dma_handles=tuple(range(0x40000000, 0x40000200, 64)))
        new = SimpleNamespace(dma_handles=tuple(range(0x40000200, 0x40000400, 64)))
        old_records = records(0x41000000)
        new_records = records(0x42000000)
        qmp = SimpleNamespace(read_physical=lambda _dir, handle, _size, _name:
                              old_records[old.dma_handles.index(handle)])
        self.assertEqual(recovery.read_dma(qmp, None, old.dma_handles), old_records)
        recovery.verify_dma_replacement(old, old_records, new, new_records)
        with self.assertRaisesRegex(RuntimeError, "reused an old DMA page or record"):
            recovery.verify_dma_replacement(old, old_records, old, new_records)
        with self.assertRaisesRegex(RuntimeError, "reused an old DMA page or record"):
            recovery.verify_dma_replacement(old, old_records, new, old_records)


if __name__ == "__main__":
    unittest.main()
