#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Interleave two real HTTPS connections through the AArch64 TCP worker."""

import json
import os
from pathlib import Path
import re
import shlex
import socket
import struct
import subprocess
import tempfile
import unittest

from test_net_service_worker import vectors_include
from test_tls13_connection import fixture
from tools.arm_site_pack import pack_site

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
TLS_MODULES = """tls13_connection tls13_stream tls13_parse tls13_transcript tls13_server tls13_schedule net_http
tls13_hkdf_label tls13_application_keys tls13_flight tls13_finished tls13_record
tls13_record_aead hmac_hkdf sha256 aes_gcm x25519 p256 ecdsa_der""".split()
TCP_MODULES = "net_ip net_udp net_tcp net_tcp_conn net_tcp_frame net_tcp_frame6 net_service_worker".split()


def _wsl_path(path):
    if os.name != "nt":
        return str(path)
    return subprocess.check_output(["wsl.exe", "-e", "wslpath", "-a", str(path)],
                                   text=True).strip()


def _extract_vector(path, name):
    source = path.read_text(encoding="ascii")
    match = re.search(rf"\.equ {re.escape(name)}_len,(\d+)\n{re.escape(name)}:\n((?:\.byte[^\n]*\n)+)",
                      source)
    if not match:
        raise AssertionError(f"missing TLS fixture vector {name}")
    data = bytes(int(value) for line in match.group(2).splitlines()
                 for value in line.removeprefix(".byte").strip().split(","))
    if len(data) != int(match.group(1)):
        raise AssertionError(f"bad length for TLS fixture vector {name}")
    return data


def _checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(value for (value,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def _tcp4(peer_port, seq, ack, flags, payload=b""):
    peer_mac = bytes.fromhex("02 00 00 00 00 02")
    local_mac = bytes.fromhex("02 00 00 00 00 01")
    peer_ip = bytes((192, 0, 2, 2))
    local_ip = bytes((192, 0, 2, 1))
    tcp = struct.pack("!HHIIBBHHH", peer_port, 443, seq, ack, 0x50, flags,
                      65535, 0, 0) + payload
    pseudo = peer_ip + local_ip + struct.pack("!BBH", 0, 6, len(tcp))
    tcp_sum = _checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_sum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000,
                     64, 6, 0, peer_ip, local_ip)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return local_mac + peer_mac + b"\x08\x00" + ip + tcp


def _emit_vector(lines, name, data):
    lines.append(f".equ {name}_len,{len(data)}")
    lines.append(f".balign 2\n{name}:")
    for offset in range(0, len(data), 32):
        lines.append(".byte " + ",".join(str(value) for value in data[offset:offset + 32]))


def _write_tcp_vectors(path, vectors):
    lines = []
    for name, data in vectors.items():
        _emit_vector(lines, name, data)
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


class HttpsWorkerTests(unittest.TestCase):
    def test_two_client_tls_finished_split_http_and_encrypted_responses(self):
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            site_root = directory / "site"
            site_root.mkdir()
            body = b"two independent K18 clients\n"
            (site_root / "index.html").write_bytes(body)
            packed = directory / "packed-site"
            pack_site(site_root, packed)
            metadata = json.loads((packed / "site.json").read_text(encoding="utf-8"))
            response = metadata["paths"]["/index.html"]["head"].encode("latin-1") + body
            request = b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"
            fixture(directory, api_http_request=request, api_http_response=response)
            (directory / "identity.inc").write_bytes(
                (directory / "conn_identity.inc").read_bytes())
            site_lines = [(packed / "site.inc").read_text(encoding="ascii"),
                          '\n.section .rodata,"a"\n.balign 16\n.global k18_https_site_blob\nk18_https_site_blob:\n']
            site_blob = (packed / "site.bin").read_bytes()
            for offset in range(0, len(site_blob), 32):
                site_lines.append(".byte " + ",".join(map(str, site_blob[offset:offset + 32])) + "\n")
            (directory / "site.inc").write_text("".join(site_lines), encoding="ascii")
            (directory / "worker_vectors.inc").write_text(vectors_include(), encoding="ascii")

            conn_file = directory / "conn_vectors.inc"
            hello = _extract_vector(conn_file, "ch")
            flight = _extract_vector(conn_file, "direct_flight")
            finished = _extract_vector(conn_file, "direct_finished")
            http_a = _extract_vector(conn_file, "direct_api_http_a")
            http_b = _extract_vector(conn_file, "direct_api_http_b")
            response_wire = _extract_vector(conn_file, "direct_api_http_response")
            close_wire = _extract_vector(conn_file, "direct_api_http_close")
            unexpected_wire = _extract_vector(conn_file, "direct_api_http_unexpected")
            tcp_vectors = {
                "syn_a": _tcp4(54321, 0x01020304, 0, 0x02),
                "syn_b": _tcp4(54322, 0x01020304, 0, 0x02),
                "ack_a": _tcp4(54321, 0x01020305, 0x11223345, 0x10),
                "ack_b": _tcp4(54322, 0x01020305, 0x55667789, 0x10),
                "frame_ch_a": _tcp4(54321, 0x01020305, 0x11223345, 0x18, hello),
                "frame_ch_b": _tcp4(54322, 0x01020305, 0x55667789, 0x18, hello),
            }
            client_seq_a = client_seq_b = 0x01020305 + len(hello)
            server_base_a = 0x11223345
            server_base_b = 0x55667789
            offset = min(1024, len(flight))
            flight_steps = []
            while offset < len(flight):
                for prefix, port, cseq, server_base in (
                        ("a", 54321, client_seq_a, server_base_a),
                        ("b", 54322, client_seq_b, server_base_b)):
                    name = f"{prefix}_flight_ack_{offset}"
                    tcp_vectors[name] = _tcp4(port, cseq, server_base + offset, 0x10)
                    flight_steps.append((prefix.upper(), name, offset))
                offset += min(1024, len(flight) - offset)
            tcp_vectors.update({
                "finished_a": _tcp4(54321, client_seq_a, server_base_a + len(flight), 0x18, finished),
                "finished_b": _tcp4(54322, client_seq_b, server_base_b + len(flight), 0x18, finished),
            })
            client_seq_a += len(finished)
            client_seq_b += len(finished)
            tcp_vectors["http_a_a"] = _tcp4(54321, client_seq_a, server_base_a + len(flight), 0x18, http_a)
            tcp_vectors["http_a_b"] = _tcp4(54322, client_seq_b, server_base_b + len(flight), 0x18, http_a)
            client_seq_a += len(http_a)
            client_seq_b += len(http_a)
            tcp_vectors["http_b_b"] = _tcp4(54322, client_seq_b, server_base_b + len(flight), 0x18, http_b)
            tcp_vectors["http_b_a"] = _tcp4(54321, client_seq_a, server_base_a + len(flight), 0x18, http_b)
            client_seq_a += len(http_b)
            client_seq_b += len(http_b)
            server_after_response_a = server_base_a + len(flight) + len(response_wire)
            server_after_response_b = server_base_b + len(flight) + len(response_wire)
            tcp_vectors["close_a"] = _tcp4(54321, client_seq_a, server_after_response_a,
                                            0x18, close_wire)
            tcp_vectors["unexpected_b"] = _tcp4(54322, client_seq_b, server_after_response_b,
                                                 0x18, unexpected_wire)
            tcp_vectors["ack_close_a"] = _tcp4(54321, client_seq_a,
                                                server_after_response_a + 24, 0x10)
            tcp_vectors["ack_alert_b"] = _tcp4(54322, client_seq_b,
                                                server_after_response_b + 24, 0x10)
            _write_tcp_vectors(directory / "https_tcp_vectors.inc", tcp_vectors)
            flight_program = []
            for prefix, name, offset in flight_steps:
                flight_program.extend((
                    f"STEP_{prefix} {name}, {name}_len, 21",
                    f"ASSERT_FLIGHT_{prefix} {offset}, direct_flight_len",
                ))
            (directory / "flight_steps.inc").write_text("\n".join(flight_program) + "\n",
                                                          encoding="ascii")

            sources = [*(f"src/arm64/{module}.S" for module in TLS_MODULES),
                       *(f"src/arm64/{module}.S" for module in TCP_MODULES),
                       "src/arm64/net_https_worker.S", "src/arm64/net_https_app.S",
                       "test/net_https_worker_model.S"]
            image = _wsl_path(directory / "https-worker.elf")
            build = [*shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                     "-nostdlib", "-Wl,--build-id=none", "-Wl,--wrap=k18_p256_sign_hash",
                     "-Wl,-T," + _wsl_path(ROOT / "test/net_service_model.ld"),
                     "-I" + _wsl_path(ROOT / "src/arm64"), "-I", _wsl_path(directory),
                     *(_wsl_path(ROOT / source) for source in sources), "-o", image]
            if os.name == "nt":
                command = " ".join(shlex.quote(arg) for arg in build)
                result = subprocess.run(["wsl.exe", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=60)
            else:
                result = subprocess.run(build, cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            run = [*shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                   "-m", "512M", "-nographic", "-semihosting-config",
                   "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0"]
            if os.name == "nt":
                command = " ".join(shlex.quote(arg) for arg in run)
                result = subprocess.run(["wsl.exe", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=90)
            else:
                result = subprocess.run(run, cwd=ROOT, capture_output=True, text=True, timeout=90)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("HTTPS_WORKER_MODEL_PASS", output)
            self.assertEqual(len(response_wire), len(_extract_vector(conn_file, "direct_api_http_response")))


if __name__ == "__main__":
    unittest.main()
