#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU checks for CPU0 IPv4 TCP tuple routing and SYN allocation."""

from pathlib import Path
import os
import shlex
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def frame(flags, seq, ack, source_port=54321, dest_ip=b"\xc0\x00\x02\x01",
          source_ip=bytes((192, 0, 2, 2)), dest_port=443,
          bad_ip=False, bad_tcp=False):
    peer_mac = bytes.fromhex("02 00 00 00 00 02")
    local_mac = bytes.fromhex("02 00 00 00 00 01")
    peer_ip = source_ip
    tcp = struct.pack("!HHIIBBHHH", source_port, dest_port, seq, ack,
                      0x50, flags, 8192, 0, 0)
    tcp_sum = checksum(peer_ip + dest_ip + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_sum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x4000,
                     64, 6, 0, peer_ip, dest_ip)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    out = bytearray(local_mac + peer_mac + b"\x08\x00" + ip + tcp)
    if bad_ip:
        out[24] ^= 1
    if bad_tcp:
        out[50] ^= 1
    return bytes(out)


def vectors_include():
    vectors = {
        "route_good_syn": frame(0x02, 0x01020304, 0),
        "route_second_syn": frame(0x02, 0x01020304, 0, source_port=54322),
        "route_bad_ip_checksum": frame(0x02, 0x01020304, 0, bad_ip=True),
        "route_bad_tcp_checksum": frame(0x02, 0x01020304, 0, bad_tcp=True),
        "route_loopback_source": frame(0x02, 0x01020304, 0,
                                       source_ip=bytes((127, 0, 0, 1))),
        "route_local_source": frame(0x02, 0x01020304, 0,
                                    source_ip=bytes((192, 0, 2, 1))),
        "route_good_ack": frame(0x10, 0x01020305, 0x11223345),
        "route_unknown_ack": frame(0x10, 0x01020305, 0x11223345,
                                    source_port=54322),
        "route_wrong_local_ip": frame(0x02, 0x01020304, 0,
                                      dest_ip=b"\xc0\x00\x02\x09"),
        "route_wrong_port": frame(0x02, 0x01020304, 0, dest_port=8443),
    }
    out = ['.section .rodata,"a"']
    for name, value in vectors.items():
        out.extend((".balign 2", name + ":", ".byte " + ",".join(map(str, value))))
    return "\n".join(out) + "\n"


class NetSmpRouteTests(unittest.TestCase):
    def test_ipv4_route_validates_before_allocation_and_pins_owner(self):
        sources = (
            "src/arm64/net_smp_route.S",
            "src/arm64/net_client.S",
            "test/smp_worker_sched_state.S",
            "src/arm64/net_service_worker.S",
            "src/arm64/net_ip.S",
            "src/arm64/net_udp.S",
            "src/arm64/net_tcp.S",
            "src/arm64/net_tcp_conn.S",
            "src/arm64/net_tcp_frame.S",
            "src/arm64/net_tcp_frame6.S",
            "test/smp_route_model.S",
            "test/net_service_model.ld",
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "route_vectors.inc").write_text(
                vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                image = out + "/smp_route_model.elf"
                command = " ".join((
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -DK18_IPV6_SERVICE=1 -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-Wl,--wrap=k18_net_service_worker_step",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/net_service_model.ld"),
                    *[shlex.quote(root + "/" + item) for item in sources[:-1]],
                    "-o", shlex.quote(image),
                ))
                run = " ".join((shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -smp 1 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image + ",cpu-num=0")))
                result = subprocess.run(["wsl", "-e", "sh", "-lc",
                    "TMPDIR=" + shlex.quote(out) + " " + command + " && TMPDIR="
                    + shlex.quote(out) + " " + run], capture_output=True,
                    text=True, timeout=20)
            else:
                image = Path(temporary) / "smp_route_model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf",
                    "-DK18_IPV6_SERVICE=1", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--wrap=k18_net_service_worker_step",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-I" + temporary,
                    "-Wl,-T,test/net_service_model.ld", *sources[:-1], "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                try:
                    result = subprocess.run([
                        *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                        "-smp", "1", "-m", "128M", "-nographic", "-semihosting-config",
                        "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                    ], cwd=ROOT, capture_output=True, text=True, timeout=12)
                except subprocess.TimeoutExpired as error:
                    captured = error.stdout or b""
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU route model timed out: {captured}")
            output = (result.stdout or "") + (result.stderr or "")
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_SMP_ROUTE_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
