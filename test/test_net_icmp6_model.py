#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the isolated ICMPv6 assembly model under QEMU."""
from pathlib import Path
from ipaddress import IPv6Address
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big")
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def write_ra_vectors(path):
    source = IPv6Address("fe80::1").packed
    dest = IPv6Address("ff02::1").packed
    header = bytes.fromhex("86000000 40801234 00010203 00040506")
    slla = bytes.fromhex("0101020304050607")
    prefix = IPv6Address("2001:db8:12:34::").packed
    pio = bytes.fromhex("030440c0 00123456 00010203 00000000") + prefix
    unknown = bytes.fromhex("fe01000000000000")
    valid = header + slla + unknown + pio
    vectors = []

    def add(name, packet, expected, src=source, dst=dest, hop=255, corrupt=False):
        pseudo = src + dst + len(packet).to_bytes(4, "big") + b"\0\0\0\x3a"
        wire = packet[:2] + checksum(pseudo + packet).to_bytes(2, "big") + packet[4:]
        if corrupt:
            wire = wire[:3] + bytes([wire[3] ^ 1]) + wire[4:]
        vectors.append((name, wire, src, dst, hop, expected))

    expected = bytearray(80)
    expected[:3] = bytes.fromhex("860080")
    expected[4:8] = bytes.fromhex("34128040")
    expected[24:30] = slla[2:]
    expected[42:44] = bytes([64, 5])
    expected[44:60] = prefix
    expected[60:80] = bytes.fromhex("c0403412 56341200 03020100 03020100 06050400")
    # Negative vectors seed every output byte with a nonzero sentinel.
    add("valid", valid, expected)
    add("unicast", valid, expected, dst=IPv6Address("fe80::2").packed)
    add("valid_mtu", valid + bytes.fromhex("05010000000005dc"), expected)
    no_prefix = bytearray(expected)
    no_prefix[42:61] = bytes(19)
    no_prefix[43] = 1
    no_prefix[64:72] = bytes(8)
    add("no_prefix", header + slla, no_prefix)
    for lifetime in (0, 65535):
        boundary = bytearray(expected)
        boundary[4:6] = boundary[62:64] = lifetime.to_bytes(2, "little")
        add(f"lifetime_{lifetime}", valid[:6] + lifetime.to_bytes(2, "big") + valid[8:], boundary)
    for lifetime in (0, 0xffffffff):
        boundary = bytearray(expected)
        boundary[64:72] = lifetime.to_bytes(4, "little") * 2
        boundary_pio = pio[:4] + lifetime.to_bytes(4, "big") * 2 + pio[12:]
        add(f"prefix_lifetime_{lifetime}", header + slla + boundary_pio, boundary)
    add("source", valid, 3, src=IPv6Address("fec0::1").packed)
    add("destination", valid, 3, dst=IPv6Address("ff05::1").packed)
    add("unspecified_destination", valid, 3, dst=bytes(16))
    add("hop", valid, 3, hop=254)
    add("checksum", valid, 4, corrupt=True)
    add("code", b"\x86\x01" + valid[2:], 3)
    add("type", b"\x89" + valid[1:], 5)
    add("short_header", header[:15], 2)
    add("short_option_header", valid + b"\xff", 2)
    add("truncated_pio", valid[:-1], 2)
    add("zero_length", valid + b"\xff\0", 3)
    add("slla_length", header + bytes([1, 2]) + bytes(14), 3)
    add("pio_length", header + slla + bytes([3, 1]) + bytes(6), 3)
    add("prefix_length", header + pio[:2] + bytes([129]) + pio[3:], 3)
    add("preferred_exceeds_valid", header + pio[:8] + b"\xff" * 4 + pio[12:], 3)
    add("duplicate_slla", valid + slla, 3)
    add("duplicate_pio", valid + pio, 3)
    add("target_ll_option", valid + b"\x02" + slla[1:], 3)
    add("mtu_length", valid + bytes([5, 2]) + bytes(14), 3)

    def emit_bytes(data):
        return ".byte " + ",".join(map(str, data))

    lines = [".balign 8", "ra_vectors:"]
    for name, wire, src, dst, hop, result in vectors:
        status = result if isinstance(result, int) else 0
        lines.extend((f".quad ra_{name}, name_{name}, expected_{name}",
                      f".word {len(wire)}, {hop}, {status}, 0",
                      emit_bytes(src), emit_bytes(dst)))
    lines.append("ra_vectors_end:")
    for name, wire, _, _, _, result in vectors:
        # Exercise byte-aligned packet reads with a deliberately unaligned address.
        lines.extend((".balign 8", ".byte 0", f"ra_{name}:", emit_bytes(wire),
                      f'name_{name}: .asciz "NET_ICMP6_FAIL_RA_{name}\\n"',
                      f"expected_{name}:",
                      emit_bytes(bytes([0xa5]) * 80 if isinstance(result, int) else result)))
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


class Icmp6ModelTests(unittest.TestCase):
    def test_vectors_and_qemu_model(self):
        for relative in ("src/arm64/net_icmp6.S", "src/arm64/net_icmp6_abi.inc",
                         "src/arm64/net_udp.S", "test/net_icmp6_model.S",
                         "test/net_icmp6_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        source = bytes.fromhex("20010db8000000000000000000000001")
        dest = bytes.fromhex("20010db8000000000000000000000002")
        rs = bytes.fromhex("85000000 00000000")
        pseudo = source + dest + len(rs).to_bytes(4, "big") + b"\0\0\0\x3a"
        self.assertEqual(checksum(pseudo + rs), 0x1f48)
        with tempfile.TemporaryDirectory() as temporary:
            write_ra_vectors(Path(temporary) / "net_icmp6_ra_vectors.inc")
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/net_icmp6_model.ld"),
                    shlex.quote(root + "/src/arm64/net_udp.S"),
                    shlex.quote(root + "/src/arm64/net_icmp6.S"),
                    shlex.quote(root + "/test/net_icmp6_model.S"),
                    "-o", shlex.quote(out + "/net-icmp6-model.elf"), "&&",
                    shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/net-icmp6-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "net-icmp6-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-I" + temporary,
                    "-Wl,-T,test/net_icmp6_model.ld",
                    "src/arm64/net_udp.S", "src/arm64/net_icmp6.S",
                    "test/net_icmp6_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_ICMP6_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
