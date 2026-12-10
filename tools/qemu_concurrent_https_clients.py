# SPDX-License-Identifier: Apache-2.0
"""Test-only concurrent OpenSSL clients for the QEMU HTTPS acceptance harness.

This coordinates host clients; it makes no assertion about product support until
the live QEMU harness observes the corresponding wire tuples.
"""

import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

try:
    from .qemu_https_product_smoke import SITE_BODY, _verify_response
except ImportError:
    from qemu_https_product_smoke import SITE_BODY, _verify_response


PARTIAL_REQUEST = b"GET / HTTP/1.1\r\nHost: local"
REQUEST_SUFFIX = b"host\r\n\r\n"
GET_REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
MAX_CAPTURE = 1024 * 1024


class OpenSSLSession:
    """One verified TLS 1.3 socket using Python's OpenSSL-backed ssl module."""

    def __init__(self, openssl, host, port, ca_file, timeout, *, hostname="localhost"):
        del openssl  # Kept in the factory signature for the harness interface.
        self.timeout = timeout
        self.started_at = time.monotonic()
        context = ssl.create_default_context(cafile=str(ca_file))
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.socket = context.wrap_socket(
            socket.create_connection((host, int(port)), timeout=timeout),
            server_hostname=hostname, do_handshake_on_connect=False,
        )
        self.socket.settimeout(timeout)
        self._stdout = bytearray()
        self.send_events = []
        self.tls_ready_at = None
        self._peer_close_notify = False

    @property
    def stdout(self):
        return bytes(self._stdout)

    @property
    def diagnostics(self):
        lines = []
        if self.tls_ready_at is not None:
            lines.extend((b"TLS version: TLSv1.3", b"certificate and hostname verification: passed"))
        if self._peer_close_notify:
            lines.append(b"peer close_notify received by SSL_shutdown/unwrap")
        return b"\n".join(lines)

    def wait_tls_ready(self, timeout=None):
        self.socket.settimeout(timeout or self.timeout)
        self.socket.do_handshake()
        if self.socket.version() != "TLSv1.3" or not self.socket.getpeercert():
            raise RuntimeError("OpenSSL did not establish a verified TLS 1.3 session")
        self.tls_ready_at = time.monotonic()

    def send(self, data):
        self.socket.sendall(data)
        written = len(data)
        self.send_events.append((time.monotonic(), len(data), written, bytes(data)))

    def read_response(self, *, head_only=False, timeout=None):
        timeout = timeout or self.timeout
        deadline = time.monotonic() + timeout
        while True:
            response = self.stdout
            header, separator, _ = response.partition(b"\r\n\r\n")
            if separator:
                lengths = [line.split(b":", 1)[1].strip()
                           for line in header.split(b"\r\n")
                           if line.lower().startswith(b"content-length:")]
                if len(lengths) != 1:
                    raise RuntimeError("HTTP response must contain exactly one Content-Length")
                try:
                    body_length = int(lengths[0])
                except ValueError as error:
                    raise RuntimeError("HTTP response has invalid Content-Length") from error
                if not 0 <= body_length <= MAX_CAPTURE:
                    raise RuntimeError("HTTP response Content-Length is outside capture limit")
                expected = len(header) + 4 + (0 if head_only else body_length)
                if len(response) >= expected:
                    if len(response) != expected:
                        raise RuntimeError("HTTP response included bytes beyond Content-Length")
                    exact = response[:expected]
                    _verify_response(exact, head_only=head_only)
                    return exact, time.monotonic()
            if len(response) >= MAX_CAPTURE:
                raise RuntimeError("OpenSSL response exceeded capture limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"OpenSSL HTTP response timed out; received={response!r}; "
                    f"TLS diagnostics={self.diagnostics[-1500:]!r}"
                )
            self.socket.settimeout(remaining)
            try:
                chunk = self.socket.recv(min(4096, MAX_CAPTURE - len(response)))
            except socket.timeout as error:
                raise TimeoutError(
                    f"OpenSSL HTTP response timed out; received={response!r}; "
                    f"stderr_tail={self.stderr[-1500:]!r}"
                ) from error
            if not chunk:
                raise RuntimeError("OpenSSL closed before complete HTTP response")
            self._stdout.extend(chunk)

    def finish(self, timeout=None):
        self.socket.settimeout(timeout or self.timeout)
        try:
            self.socket = self.socket.unwrap()
        except (ssl.SSLError, socket.timeout) as error:
            raise RuntimeError("OpenSSL did not observe peer close_notify") from error
        self._peer_close_notify = True
        self.socket.close()
        return self.stdout, self.diagnostics

    def abort(self):
        self.socket.close()


def run_overlapping_pair(openssl, host, port, ca_file, tracker, *, timeout=30,
                         session_factory=OpenSSLSession, before_second=None):
    """Start both TLS peers before waiting, then hold A's request while B completes."""
    first = second = None
    try:
        first = session_factory(openssl, host, port, ca_file, timeout)
        # Creating both processes first lets both ClientHellos enter the guest
        # before the harness waits for either handshake to finish. The later
        # wire assertion separately proves both TCP tuples remain established
        # while one request is deliberately incomplete.
        second = session_factory(openssl, host, port, ca_file, timeout)
        with ThreadPoolExecutor(max_workers=2) as pool:
            ready_first = pool.submit(first.wait_tls_ready, timeout)
            ready_second = pool.submit(second.wait_tls_ready, timeout)
            failures = []
            for label, future in (("A", ready_first), ("B", ready_second)):
                try:
                    future.result(timeout=timeout + 1)
                except Exception as error:
                    failures.append(f"client {label}: {error}")
            if failures:
                raise RuntimeError("overlapping TLS handshake failure (" + "; ".join(failures) + ")")
        if max(first.started_at, second.started_at) >= min(first.tls_ready_at, second.tls_ready_at):
            raise RuntimeError("the two TLS handshake intervals did not overlap")
        first.send(PARTIAL_REQUEST)
        if before_second is not None:
            before_second()
        second.send(GET_REQUEST)
        response_b, completed_at = second.read_response(timeout=timeout)
        # Check wire-observed SYN/SYN-ACK state at the instant B's HTTP response
        # completes, while A is deliberately still waiting on its partial line.
        tracker.assert_tcp_overlap(completed_at, minimum=2)
        second.finish()

        first.send(REQUEST_SUFFIX)
        response_a, _ = first.read_response(timeout=timeout)
        first.finish()
        _verify_response(response_a, head_only=False)
        _verify_response(response_b, head_only=False)
        return {"first": response_a, "second": response_b, "overlap_at": completed_at}
    except BaseException as error:
        send_events = []
        for label, session in (("A", first), ("B", second)):
            if session is not None:
                send_events.append((label, tuple(getattr(session, "send_events", ()))))
        for session in (second, first):
            if session is not None:
                session.abort()
        if send_events and isinstance(error, (RuntimeError, TimeoutError, OSError)):
            error.args = (f"{error}; openssl_send_events={send_events!r}",)
        raise
