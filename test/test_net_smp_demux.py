#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU model for valid-SYN-only client allocation and sticky tuple lookup."""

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


def ipv4_tcp_frame(flags, seq, ack, source_port=54321, payload=b""):
    peer_mac = bytes.fromhex("02 00 00 00 00 02")
    local_mac = bytes.fromhex("02 00 00 00 00 01")
    peer_ip = bytes((192, 0, 2, 2))
    local_ip = bytes((192, 0, 2, 1))
    tcp = struct.pack("!HHIIBBHHH", source_port, 80, seq, ack,
                      0x50, flags, 8192, 0, 0) + payload
    pseudo = peer_ip + local_ip + struct.pack("!BBH", 0, 6, len(tcp))
    tcp_sum = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_sum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000,
                     64, 6, 0, peer_ip, local_ip)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return local_mac + peer_mac + b"\x08\x00" + ip + tcp


def vectors_include():
    good_syn = ipv4_tcp_frame(0x02, 0x01020304, 0)
    bad_syn = bytearray(good_syn)
    bad_syn[24] ^= 1
    good_ack = ipv4_tcp_frame(0x10, 0x01020305, 0x11223345)
    unknown_ack = ipv4_tcp_frame(0x10, 0x01020305, 0x11223345,
                                 source_port=54322)

    def label(name, frame):
        return (".balign 2\n" + name + ":\n.byte "
                + ",".join(str(byte) for byte in frame) + "\n")

    return (".section .rodata,\"a\"\n"
            + label("good_syn", good_syn)
            + label("bad_syn", bytes(bad_syn))
            + label("good_ack", good_ack)
            + label("unknown_ack", unknown_ack))


class NetSmpDemuxTests(unittest.TestCase):
    def test_syn_only_allocation_and_sticky_lookup(self):
        sources = (
            "src/arm64/net_client.S",
            "test/smp_worker_sched_state.S",
            "src/arm64/net_service_worker.S",
            "src/arm64/net_ip.S",
            "src/arm64/net_udp.S",
            "src/arm64/net_tcp.S",
            "src/arm64/net_tcp_conn.S",
            "src/arm64/net_tcp_frame.S",
            "src/arm64/net_tcp_frame6.S",
            "test/net_smp_demux_model.S",
            "test/net_service_model.ld",
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "demux_vectors.inc").write_text(
                vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/net_smp_demux_model.elf"
                compile_command = " ".join((
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -DK18_IPV6_SERVICE=1 -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/net_service_model.ld"),
                    *[shlex.quote(root + "/" + item) for item in sources[:-1]],
                    "-o", shlex.quote(image),
                ))
                run_command = " ".join((
                    shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -smp 1 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                try:
                    result = subprocess.run(
                        ["wsl", "-e", "sh", "-lc",
                         "TMPDIR=" + shlex.quote(out) + " " + compile_command
                         + " && TMPDIR=" + shlex.quote(out) + " " + run_command],
                        capture_output=True, text=True, timeout=15,
                    )
                except subprocess.TimeoutExpired as error:
                    captured = error.stdout or b""
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU demux model timed out: {captured}")
            else:
                image = Path(temporary) / "net_smp_demux_model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf",
                    "-DK18_IPV6_SERVICE=1", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-I" + temporary,
                    "-Wl,-T,test/net_service_model.ld", *sources[:-1],
                    "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0,
                                 compiled.stdout + compiled.stderr)
                try:
                    result = subprocess.run([
                        *shlex.split(QEMU), "-machine", "virt", "-cpu",
                        "cortex-a57", "-smp", "1", "-m", "128M", "-nographic",
                        "-semihosting-config", "enable=on,target=native",
                        "-device", f"loader,file={image},cpu-num=0",
                    ], cwd=ROOT, capture_output=True, text=True, timeout=8)
                except subprocess.TimeoutExpired as error:
                    captured = error.stdout or b""
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU demux model timed out: {captured}")
            output = (result.stdout or "") + (result.stderr or "")
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_SMP_DEMUX_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
