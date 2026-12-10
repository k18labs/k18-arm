#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Run TCP service behavior and borrowed RX lifetime checks under AArch64 QEMU."""
from pathlib import Path
import os
from ipaddress import IPv4Address, IPv6Address
import struct
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
SOURCES = (
    "src/arm64/net_service.S",
    "src/arm64/net_tcp_frame.S",
    "src/arm64/net_tcp.S",
    "src/arm64/net_tcp_conn.S",
    "src/arm64/net_ip.S",
    "src/arm64/net_l2.S",
    "src/arm64/net_udp.S",
    "test/net_service_model.S",
)
IPV6_SOURCES = (
    "src/arm64/net_icmp6.S", "src/arm64/net_tcp_frame6.S", "src/arm64/net_ipv6_control.S",
)


def ipv6_vectors() -> str:
    local_mac = bytes.fromhex("020000000001")
    peer_mac = bytes.fromhex("020000000002")
    local = IPv6Address("2001:db8:1:2:1022:3344:5566:7788").packed
    peer = IPv6Address("2001:db8:1:2::2").packed
    router = IPv6Address("fe80::2").packed
    all_nodes = IPv6Address("ff02::1").packed
    multicast = bytes.fromhex("333300000001")
    solicited_group = IPv6Address("ff02::1:ff66:7788").packed

    def checksum(words):
        words += b"\0" * (len(words) % 2)
        total = sum(struct.unpack(f"!{len(words) // 2}H", words))
        while total > 0xffff:
            total = (total & 0xffff) + (total >> 16)
        return struct.pack("!H", total ^ 0xffff)

    def frame(source, destination, mac, protocol, data, offset, hop=255, *, sender=peer_mac):
        pseudo = source + destination + struct.pack("!I3xB", len(data), protocol)
        data = data[:offset] + checksum(pseudo + data) + data[offset + 2:]
        return mac + sender + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(data),
               protocol, hop) + source + destination + data

    def ipv4_packet(data, protocol=6):
        source = IPv4Address("192.0.2.2").packed
        destination = IPv4Address("192.0.2.1").packed
        pseudo = source + destination + struct.pack("!xBH", protocol, len(data))
        header = struct.pack("!BBHHHBBH", 0x45, 0, len(data) + 20, 0, 0, 64, protocol, 0)
        header += source + destination
        header = header[:10] + checksum(header) + header[12:]
        if protocol == 6:
            data = data[:16] + checksum(pseudo + data) + data[18:]
        return local_mac + peer_mac + b"\x08\x00" + header + data

    def dhcp_reply(message):
        bootp = bytearray(240)
        bootp[:4] = bytes((2, 1, 6, 0))
        bootp[4:8] = bytes.fromhex("12345678")
        if message == 5:
            bootp[16:20] = IPv4Address("192.0.2.1").packed
        bootp[28:34] = local_mac
        bootp[236:240] = bytes.fromhex("63825363")
        opts = bytes((53, 1, message, 54, 4, 192, 0, 2, 2, 51, 4, 0, 0, 0, 77, 255))
        data = bootp + opts
        return ipv4_packet(struct.pack("!HHHH", 67, 68, 8 + len(data), 0) + data, 17)

    ra = (struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 20, 0, 0)
          + b"\x01\x01" + peer_mac
          + struct.pack("!BBBBIII", 3, 4, 64, 0xc0, 20, 20, 0) + local[:8] + b"\0" * 8)
    withdraw = ra[:28] + bytes(8) + ra[36:]
    shorten = ra[:6] + struct.pack("!H", 2) + ra[8:]
    na = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + peer + b"\x02\x01" + peer_mac
    ns = struct.pack("!BBHI", 135, 0, 0, 0) + local + b"\x01\x01" + peer_mac
    dad = struct.pack("!BBHI", 135, 0, 0, 0) + local
    syn = struct.pack("!HHIIBBHHH", 40000, 80, 3000, 0, 0x50, 2, 1024, 0, 0)
    ack = struct.pack("!HHIIBBHHH", 40000, 80, 3001, 0x11223345, 0x50, 16, 1024, 0, 0)
    vectors = {
        "ra": frame(router, all_nodes, multicast, 58, ra, 2),
        "bad_ra": frame(router, all_nodes, multicast, 58, ra, 2, hop=64),
        "bad_ra_mac": frame(router, all_nodes, local_mac, 58, ra, 2),
        "ns": frame(peer, solicited_group, bytes.fromhex("3333ff667788"), 58, ns, 2),
        "na": frame(peer, local, local_mac, 58, na, 2),
        "syn": frame(peer, local, local_mac, 6, syn, 16),
        "wrong_dest": frame(peer, IPv6Address("2001:db8:1:2::9").packed, local_mac, 6, syn, 16),
        "ack": frame(peer, local, local_mac, 6, ack, 16),
        "ack_wrong_mac": frame(peer, local, local_mac, 6, ack, 16,
                               sender=bytes.fromhex("020000000003")),
        "ack_ipv4": ipv4_packet(ack),
        "syn_ipv4": ipv4_packet(syn),
        "dhcp_ack": dhcp_reply(5),
        "dhcp_nak": dhcp_reply(6),
        "withdraw": frame(router, all_nodes, multicast, 58, withdraw, 2),
        "shorten": frame(router, all_nodes, multicast, 58, shorten, 2),
        "dad": frame(bytes(16), solicited_group, bytes.fromhex("3333ff667788"), 58, dad, 2),
        "offlink_syn": frame(IPv6Address("2001:db8:100::2").packed, local, local_mac, 6, syn, 16),
        "router_na": frame(router, local, local_mac, 58,
                           struct.pack("!BBHI", 136, 0, 0, 0xe0000000) + router
                           + b"\x02\x01" + peer_mac, 2),
        "other_router_na": frame(router, local, local_mac, 58,
                                 struct.pack("!BBHI", 136, 0, 0, 0xe0000000) + router
                                 + b"\x02\x01" + bytes.fromhex("020000000003"), 2,
                                 sender=bytes.fromhex("020000000003")),
    }
    return "\n".join(f"test6_{name}:\n.byte {','.join(map(str, packet))}\n"
                     f".equ test6_{name}_bytes, .-test6_{name}"
                     for name, packet in vectors.items())


class TcpServiceModelTests(unittest.TestCase):
    def test_bounded_service_vectors(self):
        self.run_model(False)

    def test_dual_stack_service_vectors(self):
        self.run_model(True)

    def test_closed_dual_stack_listener(self):
        self.run_model(True, product="K18_SMP_PRODUCT_ROUTE_CANDIDATE")

    def test_closed_bootstrap_only_listener(self):
        self.run_model(True, product="K18_SMP_PRODUCT_CANDIDATE")

    def run_model(self, ipv6, product=False):
        sources = (*SOURCES, *IPV6_SOURCES) if ipv6 else SOURCES
        defines = ["-DK18_IPV6_SERVICE=1"] if ipv6 else []
        if product:
            defines.append(f"-D{product}=1")
        required = (*sources, "test/net_service_model.ld")
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if ipv6:
                (Path(temporary) / "service_ipv6_vectors.inc").write_text(ipv6_vectors(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                source_paths = [shlex.quote(root + "/" + path) for path in sources]
                image = out + "/net-service-model.elf"
                command = " ".join([
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out), *defines,
                    "-Wl,-T," + shlex.quote(root + "/test/net_service_model.ld"),
                    *source_paths,
                    "-o", shlex.quote(image), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                ])
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=30,
                )
            else:
                image = Path(temporary) / "net-service-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64",
                    "-I" + temporary, *defines,
                    "-Wl,-T,test/net_service_model.ld",
                    *sources, "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)

            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_SERVICE_MODEL_PENDING_DHCP_POLL_PASS", output)
            self.assertIn("NET_SERVICE_MODEL_PASS", output)
            self.assertIn("NET_SERVICE_MODEL_EARLY_FIN_REUSE_PASS", output)
            if ipv6:
                self.assertIn("NET_SERVICE_MODEL_IPV6_PASS", output)


if __name__ == "__main__":
    unittest.main()
