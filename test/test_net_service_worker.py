#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the DMA-free worker TCP frame interface under AArch64 QEMU."""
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


def ipv4_tcp_frame(flags, seq, ack, payload=b""):
    peer_mac = bytes.fromhex("02 00 00 00 00 02")
    local_mac = bytes.fromhex("02 00 00 00 00 01")
    peer_ip = bytes((192, 0, 2, 2))
    local_ip = bytes((192, 0, 2, 1))
    tcp = struct.pack("!HHIIBBHHH", 54321, 80, seq, ack,
                      0x50, flags, 8192, 0, 0) + payload
    pseudo = peer_ip + local_ip + struct.pack("!BBH", 0, 6, len(tcp))
    tcp_sum = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_sum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000,
                     64, 6, 0, peer_ip, local_ip)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return local_mac + peer_mac + b"\x08\x00" + ip + tcp


def syn_frame():
    frame = ipv4_tcp_frame(0x02, 0x01020304, 0)
    bad = bytearray(frame)
    bad[24] ^= 0x01
    return frame, bytes(bad)


def ipv6_tcp_frame(flags, seq, ack, payload=b""):
    peer_mac = bytes.fromhex("02 00 00 00 00 02")
    local_mac = bytes.fromhex("02 00 00 00 00 01")
    peer_ip = bytes.fromhex("2001 0db8 0000 0000 0000 0000 0000 0002")
    local_ip = bytes.fromhex("2001 0db8 0000 0000 0000 0000 0000 0001")
    tcp = struct.pack("!HHIIBBHHH", 54321, 80, seq, ack,
                      0x50, flags, 8192, 0, 0) + payload
    pseudo = peer_ip + local_ip + struct.pack("!I3xB", len(tcp), 6)
    tcp_sum = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_sum) + tcp[18:]
    ipv6 = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), 6, 64,
                       peer_ip, local_ip)
    return local_mac + peer_mac + b"\x86\xdd" + ipv6 + tcp


def syn6_frame(payload=b""):
    return ipv6_tcp_frame(0x02, 0x01020304, 0, payload)


def vectors_include():
    good, bad = syn_frame()
    good6 = syn6_frame()
    oversize6 = syn6_frame(b"x" * 1241)
    ack = ipv4_tcp_frame(0x10, 0x01020305, 0x11223345)
    data = ipv4_tcp_frame(0x18, 0x01020305, 0x11223345, b"abc")
    data2 = ipv4_tcp_frame(0x18, 0x01020308, 0x11223345, b"XYZ")
    tx_ack = ipv4_tcp_frame(0x10, 0x0102030b, 0x11223348)
    tx_ack2 = ipv4_tcp_frame(0x10, 0x0102030b, 0x11223349)
    oversize_syn4 = ipv4_tcp_frame(0x02, 0x01020304, 0, b"x" * 29)
    fmt = lambda frame: ".byte " + ",".join(str(byte) for byte in frame)
    return (".balign 2\ngood_syn:\n" + fmt(good) + "\n"
            ".balign 2\nbad_syn:\n" + fmt(bad) + "\n"
            ".balign 2\ngood_ack:\n" + fmt(ack) + "\n"
            ".balign 2\ngood_data:\n" + fmt(data) + "\n"
            ".balign 2\ngood_data2:\n" + fmt(data2) + "\n"
            ".balign 2\ngood_tx_ack:\n" + fmt(tx_ack) + "\n"
            ".balign 2\ngood_tx_ack2:\n" + fmt(tx_ack2) + "\n"
            ".balign 2\noversize_syn4:\n" + fmt(oversize_syn4) + "\n"
            ".balign 2\noversize_syn6:\n" + fmt(oversize6) + "\n"
            ".balign 2\ngood_syn6:\n" + fmt(good6) + "\n")


class NetServiceWorkerTests(unittest.TestCase):
    def test_worker_api_has_no_dma_or_global_runtime_references(self):
        source = (ROOT / "src/arm64/net_service_worker.S").read_text(encoding="utf-8")
        calls = "\n".join(line for line in source.splitlines()
                           if "bl      " in line.lower())
        self.assertNotIn("k18_net_runtime", calls.lower())
        self.assertNotIn("virtio", calls.lower())
        self.assertNotIn("dma", calls.lower())

    def test_bounded_valid_and_malformed_ipv4_frames(self):
        sources = (
            "src/arm64/net_ip.S",
            "src/arm64/net_udp.S",
            "src/arm64/net_tcp.S",
            "src/arm64/net_tcp_conn.S",
            "src/arm64/net_tcp_frame.S",
            "src/arm64/net_tcp_frame6.S",
            "src/arm64/net_service_worker.S",
            "test/net_service_worker_model.S",
        )
        for relative in (*sources, "test/net_service_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            out_dir = Path(temporary)
            (out_dir / "worker_vectors.inc").write_text(vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True).strip()
                image = out + "/net-service-worker-model.elf"
                command = " ".join([
                    *[shlex.quote(arg) for arg in shlex.split(CLANG)],
                    "--target=aarch64-none-elf -DK18_IPV6_SERVICE=1 -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/net_service_model.ld"),
                    *[shlex.quote(root + "/" + item) for item in sources],
                    "-o", shlex.quote(image), "&&",
                    *[shlex.quote(arg) for arg in shlex.split(QEMU)],
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                ])
                try:
                    result = subprocess.run(
                        ["wsl.exe", "-e", "sh", "-lc", command],
                        capture_output=True, text=True, timeout=30)
                except subprocess.TimeoutExpired as error:
                    captured = error.stdout or b""
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU worker model timed out: {captured}")
            else:
                image = out_dir / "net-service-worker-model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-DK18_IPV6_SERVICE=1", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64", "-I" + temporary,
                    "-Wl,-T,test/net_service_model.ld", *sources, "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                try:
                    result = subprocess.run([
                        *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                        "-nographic", "-semihosting-config", "enable=on,target=native",
                        "-device", f"loader,file={image},cpu-num=0",
                    ], cwd=ROOT, text=True, capture_output=True, timeout=30)
                except subprocess.TimeoutExpired as error:
                    captured = error.stdout or b""
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU worker model timed out: {captured}")
            output = (result.stdout or "") + (result.stderr or "")
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_SERVICE_WORKER_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
