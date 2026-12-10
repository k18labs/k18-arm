#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify safe HTTPS client-row reuse after orderly TCP closure in strict QEMU.

This live acceptance check proves three sequential, verified TLS lifetimes on
the fixed two-row table. Each connection must complete a bidirectional TCP FIN
handshake without resets before the next client reuses a safely reaped row.
"""

import argparse
from pathlib import Path
import socket
import subprocess
import sys
import time

if __package__:
    from . import qemu_dhcp_peer as wire
    from . import qemu_https_product_smoke as https
    from . import qemu_product_dhcp_smoke as dhcp
    from . import qemu_tls_tcp_smoke as tls_harness
    from .qemu_concurrent_https_clients import GET_REQUEST, OpenSSLSession
else:
    import qemu_dhcp_peer as wire
    import qemu_https_product_smoke as https
    import qemu_product_dhcp_smoke as dhcp
    import qemu_tls_tcp_smoke as tls_harness
    from qemu_concurrent_https_clients import GET_REQUEST, OpenSSLSession


ROOT = Path(__file__).resolve().parents[1]
HOST_ADDRESS = socket.inet_aton("192.0.2.1")
GUEST_ADDRESS = wire.GUEST
LISTEN_PORT = 443
CLIENT_REAP_GRACE_SECONDS = 0.5
DHCP_LONG_LEASE = (3600, 1800, 3150)


class LifecyclePeer(wire.WirePeer):
    """Normal long-lived DHCP peer with the shared bounded TCP wire trace."""

    def __init__(self, listener, tap_fd):
        super().__init__(listener, tap_fd, dhcp.PeerEvents("HTTPS lifecycle peer"),
                         DHCP_LONG_LEASE, "renew")


def _tuple_events(trace, client_port, *, since=0.0):
    return tuple(event for event in trace.snapshot()
                 if event["family"] == 4
                 and event["timestamp"] >= since
                 and ((event["source"] == HOST_ADDRESS
                       and event["source_port"] == client_port
                       and event["destination"] == GUEST_ADDRESS
                       and event["destination_port"] == LISTEN_PORT)
                      or (event["source"] == GUEST_ADDRESS
                          and event["source_port"] == LISTEN_PORT
                          and event["destination"] == HOST_ADDRESS
                          and event["destination_port"] == client_port)))


def assert_clean_tcp_close(trace, client_port, *, since=0.0, timeout=8.0):
    """Require handshake, both FINs, and the final ACK, with no reset."""
    deadline = time.monotonic() + timeout
    while True:
        events = _tuple_events(trace, client_port, since=since)
        client_events = tuple(event for event in events
                              if event["source"] == HOST_ADDRESS)
        server_events = tuple(event for event in events
                              if event["source"] == GUEST_ADDRESS)
        client_syn = any((event["flags"] & 0x12) == 0x02 for event in client_events)
        server_synack = any((event["flags"] & 0x12) == 0x12 for event in server_events)
        client_fin = any(event["flags"] & 0x01 for event in client_events)
        server_fin = any(event["flags"] & 0x01 for event in server_events)
        reset = any(event["flags"] & 0x04 for event in events)
        if reset:
            raise RuntimeError(f"client port {client_port} closed with TCP RST: {events!r}")
        server_fins = [event for event in server_events if event["flags"] & 0x01]
        final_ack = any(
            event["flags"] & 0x10
            and event["acknowledgment"] == (
                fin["sequence"] + fin["payload_bytes"] + 1
            ) & 0xFFFFFFFF
            for fin in server_fins for event in client_events
        )
        if client_syn and server_synack and client_fin and server_fin and final_ack:
            return max(event["timestamp"] for event in events if event["flags"] & 0x01)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"client port {client_port} did not complete a traced TCP close; "
                f"SYN={client_syn}, SYNACK={server_synack}, "
                f"client_FIN={client_fin}, server_FIN={server_fin}, "
                f"final_ACK={final_ack}, events={events!r}"
            )
        time.sleep(min(0.05, remaining))


def _verified_get(host, ca_file, *, timeout):
    session = OpenSSLSession("openssl", host, LISTEN_PORT, ca_file, timeout,
                             hostname="localhost")
    client_port = session.socket.getsockname()[1]
    started_at = session.started_at
    try:
        session.wait_tls_ready(timeout)
        session.send(GET_REQUEST)
        response, completed_at = session.read_response(timeout=timeout)
        _, diagnostics = session.finish(timeout)
        if b"certificate and hostname verification: passed" not in diagnostics:
            raise RuntimeError("TLS client did not verify the certificate chain and hostname")
        if b"TLS version: TLSv1.3" not in diagnostics:
            raise RuntimeError("TLS client did not negotiate TLS 1.3")
        if b"peer close_notify received" not in diagnostics:
            raise RuntimeError("TLS client did not receive the server close_notify")
        https._verify_response(response, head_only=False)
        return client_port, completed_at, started_at
    except BaseException:
        session.abort()
        raise


def _diagnostic(peer, process, directory=None, kernel=None):
    try:
        peer.events.check()
        peer_status = "peer=healthy"
    except RuntimeError as error:
        peer_status = f"peer_error={error!r}"
    tail = peer.tcp_trace.snapshot()[-24:]
    serial = tls_harness.read_available_serial(process.stdout)
    guest = "guest_state=unavailable"
    if directory is not None and kernel is not None:
        try:
            guest = dhcp._boot_diagnostics(directory, kernel)
        except (OSError, RuntimeError, ValueError) as error:
            guest = f"guest_state_error={error!r}"
    return (f"{peer_status}; tcp_trace_tail={tail!r}; "
            f"{guest}; serial_tail={serial[-2000:]!r}")


def run(strict_qemu, firmware_code, firmware_vars, *, openssl="openssl",
        cpu="neoverse-n2", startup_timeout=60.0, client_timeout=20.0,
        lifetime_timeout=240.0):
    """Run three sequential verified clients through a fixed two-row table."""
    start = time.monotonic()
    if lifetime_timeout < 3 * client_timeout + CLIENT_REAP_GRACE_SECONDS:
        raise ValueError("lifecycle timeout must allow three TLS client lifetimes and row reaping")
    try:
        with https.product_fixture(openssl) as (efi, kernel, ca_file, _):
            def make_peer(listener, tap_fd):
                return LifecyclePeer(listener, tap_fd)

            with dhcp.private_wire_guest(
                efi, kernel, strict_qemu, firmware_code, firmware_vars, make_peer,
                startup_timeout, cpu, smp_cpus=2,
            ) as (process, peer, _directory):
                try:
                    dhcp.wait_for_https(process, startup_timeout)
                    peer.events.wait("acquire request", timeout=startup_timeout)
                    live_start = time.monotonic()

                    closed_ports = []
                    closed_at = []
                    for index in range(2):
                        port, _, client_started = _verified_get(
                            socket.inet_ntoa(GUEST_ADDRESS), ca_file, timeout=client_timeout,
                        )
                        closed_ports.append(port)
                        closed_at.append(assert_clean_tcp_close(
                            peer.tcp_trace, port, since=client_started,
                        ))
                        peer.events.check()
                        print(f"clean verified TLS lifetime {index + 1}/2 closed at "
                              f"{closed_at[-1] - start:.3f}s", flush=True)

                    last_close = max(closed_at)
                    # Give the 100ms worker poll/reaper cadence a bounded
                    # opportunity to observe CLOSED and scrub the row.
                    time.sleep(CLIENT_REAP_GRACE_SECONDS)
                    peer.events.check()
                    if process.poll() is not None:
                        raise RuntimeError(f"QEMU exited during row reap wait: {process.returncode}")

                    third_port, response_at, third_started = _verified_get(
                        socket.inet_ntoa(GUEST_ADDRESS), ca_file, timeout=client_timeout,
                    )
                    third_close = assert_clean_tcp_close(
                        peer.tcp_trace, third_port, since=third_started,
                    )
                    peer.events.check()
                    if third_port in closed_ports:
                        raise RuntimeError("third client reused a source port from an earlier lifetime")
                    elapsed = time.monotonic() - live_start
                    if elapsed > lifetime_timeout:
                        raise RuntimeError(f"live QEMU lifecycle exceeded {lifetime_timeout:.1f}s")
                    return {
                        "elapsed_seconds": elapsed,
                        "initial_client_ports": tuple(closed_ports),
                        "initial_close_times": tuple(closed_at),
                        "last_initial_close": last_close,
                        "reap_wait_seconds": time.monotonic() - last_close,
                        "third_client_port": third_port,
                        "third_response_at": response_at,
                        "third_close_at": third_close,
                    }
                except (OSError, RuntimeError, TimeoutError, subprocess.TimeoutExpired) as error:
                    raise RuntimeError(f"HTTPS client lifecycle failed: {error}; "
                                       f"{_diagnostic(peer, process, _directory, kernel)}") from error
    except (OSError, RuntimeError, TimeoutError, subprocess.TimeoutExpired, ValueError) as error:
        raise RuntimeError(f"K18 ARM client-lifecycle acceptance failed: {error}") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-qemu", default=str(ROOT / "tools/qemu-profile/qemu-virt-no-acpi"))
    parser.add_argument("--strict-firmware-code", required=True, type=Path)
    parser.add_argument("--firmware-vars", required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cpu", choices=("max", "cortex-a72", "cortex-a57",
                                          "neoverse-n2", "neoverse-v1"), default="neoverse-n2")
    parser.add_argument("--startup-timeout", type=tls_harness.positive_timeout, default=60)
    parser.add_argument("--client-timeout", type=tls_harness.positive_timeout, default=20)
    parser.add_argument("--lifetime-timeout", type=tls_harness.positive_timeout, default=240)
    args = parser.parse_args(argv)
    try:
        result = run(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                     openssl=args.openssl, cpu=args.cpu,
                     startup_timeout=args.startup_timeout,
                     client_timeout=args.client_timeout,
                     lifetime_timeout=args.lifetime_timeout)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("strict QEMU HTTPS client lifecycle passed: "
          f"elapsed={result['elapsed_seconds']:.3f}s, "
          f"initial_clients={result['initial_client_ports']}, "
          f"reap_wait={result['reap_wait_seconds']:.3f}s, "
          f"third_client={result['third_client_port']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
