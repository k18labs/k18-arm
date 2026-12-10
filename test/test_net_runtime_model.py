# SPDX-License-Identifier: Apache-2.0
"""Build and run the product network proof/config RAM model under QEMU."""
from pathlib import Path
import os
import re
import shlex
import struct
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total >> 16) + (total & 0xffff)
    return ~total & 0xffff


def _write_dhcp_vectors(path):
    client = bytes.fromhex("02 11 22 33 44 55")
    server_mac = bytes.fromhex("02 00 00 00 00 02")
    leased_ip = bytes((192, 0, 2, 1))
    server = bytes((192, 0, 2, 2))
    relay = bytes((192, 0, 2, 3))
    alternate = bytes((192, 0, 2, 4))
    zero_ip = bytes(4)

    def reply(*, src=server, relay_ip=zero_ip, server_id=server, mac=server_mac,
              ports=(67, 68), checksum="valid", bad_ip_checksum=False,
              udp_length_delta=0, truncate=0, bootp_len=240, malformed=False,
              xid=0x12345678, chaddr=client, message=5, broadcast=False):
        bootp = bytearray(240)
        bootp[:8] = struct.pack("!BBBBI", 2, 1, 6, 0, xid)
        bootp[16:20] = zero_ip if message == 6 else leased_ip
        bootp[24:34] = relay_ip + chaddr
        bootp[236:240] = bytes.fromhex("63 82 53 63")
        options = bytes((53, 1, message, 54, 4)) + server_id
        if message != 6:
            options += bytes((51, 4)) + struct.pack("!I", 7200)
            options += bytes((1, 4, 255, 255, 255, 128, 3, 4, 192, 0, 2, 126,
                              6, 8, 192, 0, 2, 16, 192, 0, 2, 17))
            options += bytes((58, 4)) + struct.pack("!I", 2400)
            options += bytes((59, 4)) + struct.pack("!I", 6400)
        options += bytes((54, 4, 192, 0, 2, 2)) if malformed else b""
        payload = bytes(bootp) + options + b"\xff" if bootp_len == 240 else bootp[:bootp_len]
        udp_size = 8 + len(payload)
        dest = b"\xff" * 4 if broadcast else leased_ip
        udp = struct.pack("!HHHH", *ports, udp_size + udp_length_delta, 0) + payload
        pseudoheader = src + dest + struct.pack("!BBH", 0, 17, udp_size)
        udp_sum = _checksum(pseudoheader + udp) or 0xffff
        if checksum == "corrupt":
            udp_sum = 1 if udp_sum != 1 else 2
        elif checksum == "omitted":
            udp_sum = 0
        udp = udp[:6] + struct.pack("!H", udp_sum) + udp[8:]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + udp_size, 0, 0, 64, 17, 0)
        ip += src + dest
        ip = ip[:10] + struct.pack("!H", _checksum(ip) ^ bad_ip_checksum) + ip[12:]
        eth = (b"\xff" * 6 if broadcast else client) + mac + b"\x08\x00"
        frame = eth + ip + udp
        return frame[:len(frame) - truncate]

    relayed_reply = reply(src=relay, relay_ip=relay)
    vectors = [
        ("wrong direct source", False, False, reply(src=relay)),
        ("wrong relay source", False, False, reply(relay_ip=relay)),
        ("multicast Ethernet source", False, False, reply(mac=b"\x03" + server_mac[1:])),
        ("zero Ethernet source", False, False, reply(mac=bytes(6))),
        ("broadcast Ethernet source", False, False, reply(mac=b"\xff" * 6)),
        ("zero IPv4 source", False, False, reply(src=zero_ip, server_id=zero_ip)),
        ("multicast IPv4 source", False, False,
         reply(src=bytes((224, 0, 2, 3)), relay_ip=bytes((224, 0, 2, 3)))),
        ("bad IPv4 checksum", False, False, reply(bad_ip_checksum=True)),
        ("bad UDP checksum", False, False, reply(checksum="corrupt")),
        ("truncated IPv4 packet", False, False, reply(truncate=1)),
        ("truncated UDP datagram", False, False, reply(udp_length_delta=1)),
        ("truncated DHCP payload", False, False, reply(bootp_len=239)),
        ("wrong UDP source port", False, False, reply(ports=(68, 68))),
        ("wrong UDP destination port", False, False, reply(ports=(67, 67))),
        ("malformed DHCP options", False, False, reply(malformed=True)),
        ("wrong transaction ID", False, False, reply(xid=1)),
        ("wrong DHCP client MAC", False, False, reply(chaddr=server_mac)),
        ("unexpected DHCP message type", False, False, reply(message=2)),
        ("T1 alternate server", False, False, reply(src=alternate, server_id=alternate)),
        ("direct ACK", True, False, reply()),
        ("relayed ACK", True, False, relayed_reply),
        ("T2 alternate server with omitted IPv4 UDP checksum", True, True,
         reply(src=alternate, server_id=alternate, broadcast=True, checksum="omitted")),
    ]
    # Reuse the same relay reply with a lease whose subnet ends at the relay IP.
    cases = [(*vector, bytes((255, 255, 255, 0)), 3200000 if vector[2] else 1900000)
             for vector in vectors]
    cases.append(("relay at the lease's directed broadcast", False, False, relayed_reply,
                  bytes((255, 255, 255, 252)), 1900000))
    cases.append(("T2 same-address ACK one tick before cutoff", True, True,
                  reply(src=alternate, server_id=alternate, broadcast=True),
                  bytes((255, 255, 255, 0)), 3598998))
    lines = [".pushsection .rodata,\"a\"", ".balign 8", "dhcp_vectors:"]
    for index, (_, accepted, rebind, frame, subnet, request_at) in enumerate(cases):
        expected_server = alternate if rebind else server
        lines.append(f".xword dhcp_frame_{index}, dhcp_name_{index}")
        lines.append(f".word {len(frame)}, {int(accepted)}, {int(rebind)}, "
                     f"{int.from_bytes(expected_server, 'little')}")
        lines.append(f".word {int.from_bytes(subnet, 'little')}, {request_at}")
    lines.append("dhcp_vectors_end:")
    for index, (name, _, _, frame, _, _) in enumerate(cases):
        lines.append(f'dhcp_name_{index}: .asciz "{name}\\n"')
        lines.append(f"dhcp_frame_{index}:")
        for offset in range(0, len(frame), 24):
            lines.append(".byte " + ",".join(str(byte) for byte in frame[offset:offset + 24]))
    _append_maintenance_vectors(lines, reply)
    for name, frame in (("lease_nak", reply(message=6, broadcast=True)),
                        ("late_ack", reply())):
        lines.extend((f"{name}:", ".byte " + ",".join(map(str, frame)),
                      f".equ {name}_bytes, .-{name}"))
    for name, frame in (
        ("acquire_stale_offer", reply(xid=0x33221104, message=2)),
        ("acquire_matching_offer", reply(xid=0x33221103, message=2)),
    ):
        lines.append(f"{name}:")
        for offset in range(0, len(frame), 24):
            lines.append(".byte " + ",".join(str(byte) for byte in frame[offset:offset + 24]))
        lines.append(f".equ {name}_bytes, .-{name}")
    lines.append(".popsection")
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def _append_maintenance_vectors(lines, reply):
    local_mac = bytes.fromhex("02 11 22 33 44 55")
    neighbor_mac = bytes.fromhex("02 aa bb cc dd ee")
    broadcast_mac = b"\xff" * 6
    local_ip = bytes((192, 0, 2, 1))
    local_server = bytes((192, 0, 2, 2))
    remote_server = bytes((198, 51, 100, 5))
    gateway = bytes((192, 0, 2, 254))
    alternate = bytes((192, 0, 2, 4))
    broadcast_ip = b"\xff" * 4
    xid = 0x12345678
    t1, t2, cutoff = 1800000, 3150000, 3599000
    bound, renewing, rebinding = 3, 5, 6
    complete, pending, guard_boundary, invalid_complete = 1, 2, 4, 8
    arp_guard_boundary, arp_fresh_boundary = 16, 32

    def arp(probe_ip, *, request=False, sha=neighbor_mac, eth_src=None,
            target=local_ip, tha=local_mac, eth_dst=local_mac, opcode=2):
        if request:
            eth_dst, eth_src, opcode = broadcast_mac, local_mac, 1
            sha, probe_ip, tha, target = local_mac, local_ip, bytes(6), probe_ip
        eth = eth_dst + (sha if eth_src is None else eth_src) + b"\x08\x06"
        return eth + struct.pack("!HHBBH", 1, 0x0800, 6, 4, opcode) + sha + probe_ip + tha + target

    def request(server, dst_mac, phase):
        # Independently check the whole bound frame, including checksum, ciaddr,
        # and the absence of SELECTING-only options 50 and 54 in the request.
        bootp = bytearray(240)
        bootp[:8] = struct.pack("!BBBBI", 1, 1, 6, 0, xid + phase)
        bootp[12:16] = local_ip
        bootp[28:34] = local_mac
        bootp[236:240] = bytes.fromhex("63 82 53 63")
        options = bytes((53, 1, 3, 61, 7, 1)) + local_mac
        options += bytes((55, 4, 1, 3, 6, 51, 255))
        payload = bootp + options
        size = 8 + len(payload)
        udp = struct.pack("!HHHH", 68, 67, size, 0) + payload
        checksum = _checksum(local_ip + server + struct.pack("!BBH", 0, 17, size) + udp)
        udp = udp[:6] + struct.pack("!H", checksum or 0xffff) + udp[8:]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + size, 0, 0, 64, 17, 0)
        ip += local_ip + server
        ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
        return dst_mac + local_mac + b"\x08\x00" + ip + udp

    def event(name, tick, *, rx=b"", tx=b"", flags=0, mode=bound, status=0,
              server=None, cached_mac=b""):
        return name, tick, rx, tx, flags, mode, status, server, cached_mac

    local_probe = arp(local_server, request=True)
    routed_probe = arp(gateway, request=True)
    broadcast = request(broadcast_ip, broadcast_mac, 1)
    fallback = [
        event("defer T1 without DHCP state change", t1, flags=complete),
        event("still deferred immediately before T2", t2 - 1),
        event("T2 does not require a neighbor", t2, tx=broadcast, mode=rebinding),
    ]
    scenarios = [
        (local_server, gateway, t2, [
            event("device-owned TX blocks T1 work", t1),
            event("T1 publishes ARP for server on completion", t1 + 1, flags=complete, tx=local_probe),
            event("unrelated ARP sender IP", t1 + 2, rx=arp(alternate)),
            event("ARP and Ethernet sender MAC mismatch", t1 + 3,
                  rx=arp(local_server, eth_src=gateway + b"\x00\x02")),
            event("multicast ARP sender MAC", t1 + 4, rx=arp(local_server, sha=b"\x03" + neighbor_mac[1:])),
            event("wrong ARP target IP", t1 + 5, rx=arp(local_server, target=alternate)),
            event("wrong ARP target MAC", t1 + 6, rx=arp(local_server, tha=neighbor_mac)),
            event("wrong Ethernet destination", t1 + 7, rx=arp(local_server, eth_dst=neighbor_mac)),
            event("ARP request cannot satisfy resolution", t1 + 8, rx=arp(local_server, opcode=1)),
            event("matching ARP reply rearms RX", t1 + 9, rx=arp(local_server),
                  cached_mac=neighbor_mac),
            event("resolved neighbor still waits for TX completion", t1 + 10,
                  cached_mac=neighbor_mac),
            event("T1 DHCP uses server and resolved MAC", t1 + 11, flags=complete,
                  tx=request(local_server, neighbor_mac, 1), mode=renewing, cached_mac=neighbor_mac),
            event("pending TCP cannot consume a T2 attempt", t2, flags=pending, mode=renewing, status=4),
            event("only TCP pending frame flushes on completion", t2 + 1, flags=complete,
                  tx=b"\x45" * 54, mode=renewing),
            event("device-owned TCP blocks T2 attempt", t2 + 2, mode=renewing),
            event("one T2 broadcast on validated completion", t2 + 3, flags=complete,
                  tx=request(broadcast_ip, broadcast_mac, 2), mode=rebinding),
            event("alternate server ACK keeps the connection", t2 + 4, flags=complete, server=alternate,
                  rx=reply(src=alternate, server_id=alternate, broadcast=True, xid=xid + 2)),
        ]),
        (remote_server, gateway, t2, [
            event("off-subnet server selects gateway ARP", t1, flags=complete, tx=routed_probe),
            event("gateway ARP reply rearms RX", t1 + 1, rx=arp(gateway), cached_mac=neighbor_mac),
            event("gateway MAC with remote IP", t1 + 2, flags=complete,
                  tx=request(remote_server, neighbor_mac, 1), mode=renewing, cached_mac=neighbor_mac),
        ]),
        (local_server, gateway, t2, [
            event("first ARP probe", t1, flags=complete, tx=local_probe),
            event("no probe at 249 ms", t1 + 249, flags=complete),
            event("second ARP probe at 250 ms", t1 + 250, tx=local_probe),
            event("no probe at 499 ms", t1 + 499, flags=complete),
            event("third ARP probe at 500 ms", t1 + 500, tx=local_probe),
            event("no fourth ARP even when its interval elapses", t1 + 750, flags=complete),
            event("T2 begins after failed ARP", t2, tx=broadcast, mode=rebinding),
        ]),
        (local_server, gateway, t1 + 100, [
            event("ARP begins in short renewal window", t1, flags=complete, tx=local_probe),
            event("T2 ends ARP even if reply arrives", t1 + 100, flags=complete,
                  rx=arp(local_server), tx=broadcast, mode=rebinding),
        ]),
        (local_server, gateway, t2, [
            event("ARP guard restores slot when the clock crosses T2", t2 - 1,
                  flags=complete | arp_guard_boundary),
            event("T2 uses the restored slot", t2, tx=broadcast, mode=rebinding),
        ]),
        (local_server, gateway, t2, [
            event("fresh ARP clock sample at T2 suppresses a probe", t2 - 1,
                  flags=complete | arp_fresh_boundary),
            event("exact T2 sends rebinding", t2, tx=broadcast, mode=rebinding),
        ]),
        (local_server, gateway, cutoff + 750, [
            event("ARP probe before cutoff", t1, flags=complete, tx=local_probe),
            event("ARP publication guard reaches cutoff", cutoff - 1,
                  flags=complete | arp_guard_boundary, status=8),
        ]),
        (remote_server, gateway, t2, [
            event("T2 DHCP publication guard reaches cutoff", cutoff - 1,
                  flags=complete | guard_boundary, mode=rebinding, status=8),
        ]),
        (local_server, gateway, t2, [
            event("ARP send needs valid prior completion", t1, flags=invalid_complete, status=8),
        ]),
    ]
    for bad_gateway in (bytes(4), broadcast_ip, bytes((192, 0, 2, 255)),
                        bytes((192, 0, 2, 0)), local_ip, remote_server, bytes((224, 0, 2, 9))):
        scenarios.append((remote_server, bad_gateway, t2, fallback))

    scenarios = [(*scenario, b"\xff\xff\xff\x00") for scenario in scenarios]
    scenarios.append((remote_server, gateway, t2, [
        event("absent subnet mask defers T1 without publishing ARP", t1, flags=complete),
        event("absent mask keeps T1 deferred before T2", t2 - 1),
        event("absent mask still allows T2 broadcast", t2, tx=broadcast, mode=rebinding),
    ], bytes(4)))

    def u32(address):
        return int.from_bytes(address, "little")

    lines.extend((".balign 8", "maintenance_scenarios:"))
    for index, (server, router, rebind_tick, _, subnet) in enumerate(scenarios):
        lines.append(f".word {u32(server)}, {u32(router)}, {rebind_tick}, {u32(subnet)}")
        lines.append(f".xword maintenance_events_{index}")
    lines.append("maintenance_scenarios_end:")
    frames = {}
    descriptions = []
    for index, (_, _, _, events, _) in enumerate(scenarios):
        lines.extend((".balign 8", f"maintenance_events_{index}:"))
        for name, tick, rx, tx, flags, mode, status, server, cached_mac in events:
            description = f"maintenance_event_name_{len(descriptions)}"
            descriptions.append((description, name))
            for frame in (rx, tx):
                if frame and frame not in frames:
                    frames[frame] = f"maintenance_frame_{len(frames)}"
            lines.append(f".xword {tick}, {frames.get(rx, 0)}, {frames.get(tx, 0)}, {description}")
            lines.append(f".word {len(rx)}, {len(tx)}, {flags}, {mode}, {status}, "
                         f"{u32(server) if server else 0}")
            lines.append(f".xword {int.from_bytes(cached_mac, 'little')}")
        lines.append(".xword 0")
    for label, name in descriptions:
        lines.append(f'{label}: .asciz "NETRT_MAINTENANCE_FAIL {name}\\n"')
    for frame, label in frames.items():
        lines.append(f"{label}:")
        for offset in range(0, len(frame), 24):
            lines.append(".byte " + ",".join(str(byte) for byte in frame[offset:offset + 24]))


class NetRuntimeModelTests(unittest.TestCase):
    def test_dhcp_request_staging_does_not_overlap_rx_borrow_metadata(self):
        runtime = (ROOT / "src/arm64/net_runtime_abi.inc").read_text()
        dhcp = (ROOT / "src/arm64/net_dhcp_abi.inc").read_text()

        def constant(source, name):
            match = re.search(rf"^\.equ\s+{re.escape(name)},\s*(\d+)\s*$",
                              source, re.MULTILINE)
            self.assertIsNotNone(match, f"missing numeric ABI constant {name}")
            return int(match.group(1))

        payload = constant(runtime, "K18_NETRT_ST_DHCP_PAYLOAD")
        payload_bytes = constant(dhcp, "K18_DHCP_REQUEST_BYTES")
        active = constant(runtime, "K18_NETRT_ST_RX_BORROW_ACTIVE")
        ptr = constant(runtime, "K18_NETRT_ST_RX_BORROW_PTR")
        length = constant(runtime, "K18_NETRT_ST_RX_BORROW_LEN")
        state_bytes = constant(runtime, "K18_NETRT_STATE_BYTES")
        self.assertLessEqual(payload + payload_bytes, active)
        self.assertLessEqual(active + 8, ptr)
        self.assertLessEqual(ptr + 8, length)
        self.assertLessEqual(length + 8, state_bytes)
        self.assertIn("K18_NETRT_ST_DHCP_PAYLOAD_BYTES, K18_DHCP_REQUEST_BYTES", runtime)
        self.assertIn("K18_NETRT_ST_DHCP_PAYLOAD + K18_NETRT_ST_DHCP_PAYLOAD_BYTES", runtime)

    def test_used_ring_acquire_follows_advanced_index(self):
        source = (ROOT / "src/arm64/net_runtime.S").read_text()
        cases = (
            (".Lnet_reap_tx:", ".Lnet_reap_ok", ".Lnet_reap_dma_fail"),
            (".Lnet_step_poll_rx:", ".Lnet_poll_rx_success", ".Lnet_poll_rx_dma_fail"),
        )
        for start, no_advance, acquire_error in cases:
            with self.subTest(queue=start):
                body = source.split(start, 1)[1].split(acquire_error + ":", 1)[0]
                index_load = re.search(r"ldrh\s+w24,\s*\[x23,\s*#2\]", body)
                compare = re.search(r"cmp\s+w24,\s*w9", body)
                no_advance_branch = re.search(
                    rf"b\.eq\s+{re.escape(no_advance)}", body)
                acquire = re.search(
                    r"bl\s+k18_dma_shared_read_acquire", body)
                element_base = re.search(r"add\s+x12,\s*x23,\s*#4", body)
                element_load = re.search(r"ldr\s+w13,\s*\[x12\]", body)
                for name, match in (
                    ("used.idx load", index_load), ("index comparison", compare),
                    ("no-advance branch", no_advance_branch),
                    ("shared acquire", acquire), ("used element base", element_base),
                    ("used element load", element_load),
                ):
                    self.assertIsNotNone(match, f"missing {name} in {start}")
                self.assertLess(index_load.start(), compare.start())
                self.assertLess(compare.start(), no_advance_branch.start())
                self.assertLess(no_advance_branch.start(), acquire.start())
                self.assertLess(acquire.start(), element_base.start())
                self.assertLess(element_base.start(), element_load.start())

    def test_product_proof_and_config_ram_model(self):
        self.run_product_ram_model()

    def test_product_proof_and_config_ram_model_with_ipv6(self):
        self.run_product_ram_model(ipv6=True)

    def run_product_ram_model(self, *, ipv6=False):
        ipv6_sources = ("src/arm64/net_ipv6_control.S", "src/arm64/net_icmp6.S",
                        "src/arm64/net_tcp_frame6.S") if ipv6 else ()
        ipv6_defines = ["-DK18_IPV6_SERVICE=1"] if ipv6 else []
        sources = (
            "src/arm64/net_runtime.S",
            "src/arm64/net_runtime_abi.inc",
            "src/arm64/virtio_mmio_hw.S",
            "src/arm64/virtio_mmio_hw_abi.inc",
            "test/net_runtime_model.S",
            "test/net_runtime_model.ld",
            *ipv6_sources,
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            _write_dhcp_vectors(Path(temporary) / "runtime_dhcp_vectors.inc")
            # The terminal-path model never serves content or starts TLS.
            (Path(temporary) / "identity.inc").write_text(".equ K18_TLS_EE_CERT_FLIGHT_BYTES, 1\n")
            (Path(temporary) / "site.inc").write_text("".join(
                f".equ {name}, 0\n" for name in
                ("SITE_LEN", "PT_MASK", "RESPONSE_COUNT", "AT_OFF", "A_400", "A_404", "A_405")))
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True).strip()
                image = out + "/net-runtime-model.elf"
                command = " ".join([
                    *[shlex.quote(arg) for arg in shlex.split(CLANG)],
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-Wl,--wrap=k18_virtio_mmio_reset",
                    "-DK18_VMIO_HW_TEST_MODEL=1",
                    *ipv6_defines,
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/net_runtime_model.ld"),
                    shlex.quote(root + "/src/arm64/net_runtime.S"),
                    shlex.quote(root + "/src/arm64/virtio_mmio.S"),
                    shlex.quote(root + "/src/arm64/virtio_mmio_hw.S"),
                    shlex.quote(root + "/src/arm64/dma.S"),
                    shlex.quote(root + "/src/arm64/page_alloc.S"),
                    shlex.quote(root + "/src/arm64/net_ip.S"),
                    shlex.quote(root + "/src/arm64/net_l2.S"),
                    shlex.quote(root + "/src/arm64/net_udp.S"),
                    shlex.quote(root + "/src/arm64/net_dhcp.S"),
                    shlex.quote(root + "/src/arm64/net_dhcp_client.S"),
                    shlex.quote(root + "/src/arm64/net_service.S"),
                    shlex.quote(root + "/src/arm64/net_https_app.S"),
                    shlex.quote(root + "/src/arm64/tls13_stream.S"),
                    shlex.quote(root + "/src/arm64/net_tcp_frame.S"),
                    shlex.quote(root + "/src/arm64/net_tcp.S"),
                    shlex.quote(root + "/src/arm64/net_tcp_conn.S"),
                    *[shlex.quote(root + "/" + item) for item in ipv6_sources],
                    shlex.quote(root + "/test/net_runtime_model.S"),
                    "-o", shlex.quote(image), "&&",
                    *[shlex.quote(arg) for arg in shlex.split(QEMU)],
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                ])
                result = subprocess.run(
                    ["wsl.exe", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=60)
            else:
                image = Path(temporary) / "net-runtime-model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-DK18_VMIO_HW_TEST_MODEL=1",
                    *ipv6_defines,
                    "-Wl,--wrap=k18_virtio_mmio_reset",
                    "-Isrc/arm64", "-I" + temporary, "-Wl,-T,test/net_runtime_model.ld",
                    "src/arm64/net_runtime.S", "src/arm64/virtio_mmio.S",
                    "src/arm64/virtio_mmio_hw.S", "src/arm64/dma.S",
                    "src/arm64/page_alloc.S",
                    "src/arm64/net_ip.S", "src/arm64/net_l2.S",
                    "src/arm64/net_udp.S", "src/arm64/net_dhcp.S",
                    "src/arm64/net_dhcp_client.S",
                    "src/arm64/net_service.S", "src/arm64/net_tcp_frame.S",
                    "src/arm64/net_https_app.S", "src/arm64/tls13_stream.S",
                    "src/arm64/net_tcp.S", "src/arm64/net_tcp_conn.S",
                    *ipv6_sources,
                    "test/net_runtime_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=45)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                try:
                    result = subprocess.run([
                        *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                        "-m", "128M", "-nographic", "-semihosting-config",
                        "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                    ], cwd=ROOT, capture_output=True, text=True, timeout=15)
                except subprocess.TimeoutExpired as error:
                    captured = (error.stdout or b"") + (error.stderr or b"")
                    if isinstance(captured, bytes):
                        captured = captured.decode(errors="replace")
                    self.fail(f"QEMU timed out; guest output: {captured!r}")
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NETRT_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
