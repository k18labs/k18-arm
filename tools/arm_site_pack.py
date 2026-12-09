#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pack a static site into the response/path-table format used by K18."""

from __future__ import annotations

import gzip
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import uuid
from urllib.parse import quote


MAX_FILE = 1 << 30
MAX_SITE = 768 << 20
MAX_RESPONSE_COUNT = 0x7FFF
MAX_PATH_BYTES = 4096
MAX_SLOTS = 1 << 20
MAX_PORT80 = 0x40000
RECORD_BYTES = 1418
ETAG_AT = len(b"HTTP/1.1 304 Not Modified\r\nETag: ")
ETAG_LEN = 18
NOT_MODIFIED = b"HTTP/1.1 304 Not Modified\r\nETag: "
PACKED_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".woff", ".woff2",
    ".mp4", ".webm", ".mp3", ".zip", ".gz", ".br", ".zst", ".xz", ".bz2", ".7z",
}
TYPES = {
    ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8", ".json": "application/json",
    ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8",
    ".xml": "application/xml", ".svg": "image/svg+xml", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
    ".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon",
    ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf",
    ".pdf": "application/pdf", ".wasm": "application/wasm",
    ".webmanifest": "application/manifest+json", ".mp4": "video/mp4",
    ".webm": "video/webm", ".mp3": "audio/mpeg", ".zip": "application/zip",
    ".gz": "application/gzip",
}
mimetypes.init([])


class PackError(ValueError):
    """Invalid input or a site that cannot be represented safely."""


def _fnv1a(data: bytes) -> int:
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def _slot_count(path_count: int) -> int:
    slots = 2
    while slots < 2 * path_count:
        slots *= 2
    if slots > MAX_SLOTS:
        raise PackError("site requires more than 1,048,576 HTTP path-table slots")
    return slots


def _validate_url_path(url: bytes) -> None:
    if len(url) > MAX_PATH_BYTES:
        raise PackError("a path exceeds the HTTP limit of 4096 bytes")


def _response(status: bytes, headers: list[bytes], body: bytes) -> tuple[bytes, bytes]:
    head = b"\r\n".join([b"HTTP/1.1 " + status, *headers,
                          b"Content-Length: " + str(len(body)).encode("ascii")]) + b"\r\n\r\n"
    return head, body


def _header_env(name: str, default: str) -> list[bytes]:
    value = os.environ.get(name, default)
    if "\r" in value:
        raise PackError(f"{name} must use LF separators and may not contain carriage returns")
    result = []
    total = 0
    for raw in value.replace(";;", "\n").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            encoded = line.encode("ascii")
        except UnicodeEncodeError as exc:
            raise PackError(f"{name} must contain ASCII header fields") from exc
        if len(encoded) > 1024 or b":" not in encoded or any(c < 0x20 and c != 0x09 for c in encoded):
            raise PackError(f"invalid {name} header")
        field, _ = encoded.split(b":", 1)
        if not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", field.strip()):
            raise PackError(f"invalid {name} header name")
        if field.strip().lower() in (b"content-length", b"transfer-encoding", b"content-type",
                                     b"content-encoding", b"connection", b"etag"):
            raise PackError(f"{name} may not override a managed HTTP header")
        total += len(encoded)
        if len(result) >= 64 or total > 16384:
            raise PackError(f"{name} contains too many header bytes")
        result.append(encoded)
    return result


def _seconds(name: str, default: str) -> str:
    value = os.environ.get(name, default)
    if not value:
        return ""
    if not value.isdecimal() or int(value) > 0x7FFFFFFF:
        raise PackError(f"{name} must be an unsigned 31-bit integer")
    return value


def _read_site(site: Path) -> tuple[int, list[str]]:
    """Open the site root and enumerate visible files without following links."""
    if not all(hasattr(os, attr) for attr in ("O_NOFOLLOW", "O_DIRECTORY")) or \
            os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd:
        raise PackError("safe site traversal is unavailable on this platform")
    try:
        before = os.lstat(site)
    except OSError as exc:
        raise PackError(f"cannot inspect site directory: {exc.strerror}") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
        raise PackError("site path must be a real directory, not a link")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open(site, dir_flags)
    except OSError as exc:
        raise PackError(f"cannot safely open site directory: {exc.strerror}") from exc
    after = os.fstat(root_fd)
    if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISDIR(after.st_mode):
        os.close(root_fd)
        raise PackError("site directory changed while opening it")

    files: list[str] = []

    def walk(fd: int, parent: str = "") -> None:
        try:
            with os.scandir(fd) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as exc:
            raise PackError(f"cannot inspect {parent or '.'}: {exc.strerror}") from exc
        children: list[tuple[str, os.stat_result]] = []
        for entry in entries:
            name = entry.name
            rel = f"{parent}/{name}" if parent else name
            try:
                item = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise PackError(f"cannot inspect {rel}: {exc.strerror}") from exc
            if stat.S_ISLNK(item.st_mode):
                raise PackError(f"{rel} must not be a symlink")
            if stat.S_ISDIR(item.st_mode):
                if name.startswith(".") and name != ".well-known":
                    continue
                children.append((rel, item))
            elif not name.startswith("."):
                if not stat.S_ISREG(item.st_mode):
                    raise PackError(f"{rel} is not a regular file")
                files.append(rel)
        # Open and close one child at a time; a site with many sibling
        # directories must not consume one descriptor per sibling.
        for rel, expected in children:
            name = rel.rsplit("/", 1)[-1]
            try:
                child_fd = os.open(name, dir_flags, dir_fd=fd)
            except OSError as exc:
                raise PackError(f"cannot safely open {rel}: {exc.strerror}") from exc
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
                    raise PackError(f"{rel} changed while opening it")
                walk(child_fd, rel)
            finally:
                os.close(child_fd)

    try:
        walk(root_fd)
    except BaseException:
        os.close(root_fd)
        raise
    return root_fd, files


def _read_file(root_fd: int, rel: str, max_bytes: int = MAX_FILE) -> bytes:
    parts = rel.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise PackError(f"invalid site path: {rel}")
    directory = os.dup(root_fd)
    file_fd = -1
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=directory)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise PackError(f"{rel} is not a regular file")
        if info.st_size > min(MAX_FILE - 1, max_bytes):
            raise PackError(f"{rel} exceeds the remaining site input limit")
        with os.fdopen(file_fd, "rb") as stream:
            file_fd = -1
            data = stream.read(min(MAX_FILE, max_bytes + 1))
        if len(data) != info.st_size:
            raise PackError(f"{rel} changed while it was read")
        return data
    except OSError as exc:
        raise PackError(f"cannot safely read {rel}: {exc.strerror}") from exc
    finally:
        os.close(directory)
        if file_fd >= 0:
            os.close(file_fd)


def _pack(site: Path, environment: dict[str, str] | None = None) -> tuple[bytes, str, bytes, dict]:
    old_env = {key: os.environ.get(key) for key in ("CACHE", "HSTS", "HEADERS", "COMPRESS", "P80", "NAME")}
    try:
        if environment:
            os.environ.update(environment)
        cache = _seconds("CACHE", "600")
        hsts = _seconds("HSTS", "")
        common = [b"Server: k18"]
        if cache:
            common.append(b"Cache-Control: max-age=" + cache.encode("ascii"))
        if hsts:
            common.append(b"Strict-Transport-Security: max-age=" + hsts.encode("ascii"))
        common.append(b"X-Content-Type-Options: nosniff")
        common.extend(_header_env("HEADERS", ""))
        kept = [line for line in common[1:] if not line.lower().startswith(b"cache-control:")]
        strict = [line for line in common if line.lower().startswith(b"strict-transport-security:")]

        responses: list[tuple[bytes, bytes, int]] = [(b"", b"", 0)]
        response_index: dict[tuple[bytes, bytes, int], int] = {responses[0]: 0}

        def add(head: bytes, body: bytes, flags: int = 0) -> int:
            key = (head, body, flags)
            if key not in response_index:
                response_index[key] = len(responses)
                responses.append(key)
            return response_index[key]

        def page(status: bytes, ctype: str, body: bytes, more: tuple[bytes, ...] = ()):
            try:
                type_bytes = ctype.encode("ascii")
            except UnicodeEncodeError as exc:
                raise PackError("content type is not ASCII") from exc
            return _response(status, [b"Server: k18", b"Content-Type: " + type_bytes,
                                     *common[1:], *more], body)

        compress = os.environ.get("COMPRESS", "1") != "0"
        groups: dict[tuple[str, bytes], int] = {}
        forms: dict[int, dict] = {}
        paths: dict[bytes, int] = {}
        saved = [0, 0, 0]
        root_fd, files = _read_site(site)
        not_found = front = None
        total_input = 0
        try:
            for rel in files:
                body = _read_file(root_fd, rel, MAX_SITE - total_input)
                total_input += len(body)
                if total_input > MAX_SITE:
                    raise PackError(f"site exceeds the {MAX_SITE >> 20} MiB input limit")
                ext = Path(rel).suffix.lower()
                ctype = TYPES.get(ext) or mimetypes.guess_type(rel)[0] or "application/octet-stream"
                group = (ctype, body)
                if group in groups:
                    index = groups[group]
                else:
                    plain = page(b"200 OK", ctype, body)
                    def records(head: bytes, content: bytes) -> int:
                        return (len(head) + len(content) + RECORD_BYTES - 1) // RECORD_BYTES
                    made: list[tuple[bytes, bytes]] = []
                    if compress and ext not in PACKED_SUFFIXES and records(*plain) > 1:
                        candidate = bytearray(gzip.compress(body, compresslevel=9, mtime=0))
                        if len(candidate) > 9:
                            candidate[9] = 255
                        gz = bytes(candidate)
                        gz_head, _ = page(b"200 OK", ctype, gz,
                                          (b"Content-Encoding: gzip", b"Vary: Accept-Encoding",
                                           b"ETag: " + b"x" * ETAG_LEN))
                        if 10 * len(gz) <= 9 * len(body) and records(gz_head, gz) < records(*plain):
                            made.append((b"gzip", gz))
                        try:
                            import brotli  # type: ignore[import-not-found]
                            br = brotli.compress(body, quality=11)
                        except ImportError:
                            br = None
                        if br:
                            br_head, _ = page(b"200 OK", ctype, br,
                                              (b"Content-Encoding: br", b"Vary: Accept-Encoding",
                                               b"ETag: " + b"x" * ETAG_LEN))
                            if made:
                                previous_coding, previous = made[-1]
                                previous_head, _ = page(
                                    b"200 OK", ctype, previous,
                                    (b"Content-Encoding: " + previous_coding,
                                     b"Vary: Accept-Encoding", b"ETag: " + b"x" * ETAG_LEN),
                                )
                            else:
                                previous_head, previous = plain
                            if 10 * len(br) <= 9 * len(body) and records(br_head, br) < records(previous_head, previous):
                                made.append((b"br", br))
                    vary = (b"Vary: Accept-Encoding",) if made else ()
                    entries = []
                    info = {}
                    for coding, data in [(None, body), *made]:
                        more = ((b"Content-Encoding: " + coding,) if coding else ()) + vary
                        head, _ = page(b"200 OK", ctype, data, more)
                        etag = b'"' + hashlib.sha256(head + data).hexdigest()[:ETAG_LEN - 2].encode("ascii") + b'"'
                        unchanged = NOT_MODIFIED + etag + b"\r\n" + b"\r\n".join(common + list(vary)) + b"\r\n\r\n"
                        if made or len(body) > len(unchanged):
                            head, _ = page(b"200 OK", ctype, data, more + (b"ETag: " + etag,))
                            entries.extend(((head, data, 8), (unchanged, b"", 0)))
                            label = coding.decode("ascii") if coding else "plain"
                            info[label] = {"head": head.decode("latin-1"), "length": len(data),
                                           "sha256": hashlib.sha256(data).hexdigest(), "etag": etag.decode("ascii"),
                                           "not_modified": unchanged.decode("latin-1")}
                        else:
                            entries.append((head, data, 0))
                    compression_flags = (2 if made else 0) | (4 if len(made) > 1 else 0)
                    entries[0] = (entries[0][0], entries[0][1], entries[0][2] | compression_flags)
                    index = len(responses)
                    responses.extend(entries)
                    groups[group] = index
                    forms[index] = info
                    if made:
                        saved[0] += 1
                        saved[1] += len(body)
                        saved[2] += min(len(data) for _, data in made)

                try:
                    url = "/" + quote(rel, safe="/~!$&'()*+,;=:@-._")
                    encoded_url = url.encode("ascii")
                except UnicodeEncodeError as exc:
                    raise PackError(f"{rel} contains a path that cannot be encoded") from exc
                paths[encoded_url] = index
                if rel == "index.html":
                    front = (ctype, body)
                if rel == "404.html":
                    not_found = (ctype, body)
                if Path(rel).name == "index.html":
                    folder = url[:-len("index.html")]
                    paths[folder.encode("ascii")] = index
                    if folder != "/":
                        redir, _ = _response(b"301 Moved Permanently",
                                             [b"Server: k18", b"Location: " + folder.encode("ascii"), *strict], b"")
                        paths.setdefault(folder[:-1].encode("ascii"), add(redir, b""))
        finally:
            os.close(root_fd)

        not_found_type, not_found_body = not_found or ("text/plain; charset=utf-8", b"404 Not Found\n")
        head404, body404 = _response(
            b"404 Not Found",
            [b"Server: k18", b"Content-Type: " + not_found_type.encode("ascii"), *kept],
            not_found_body,
        )
        a404 = add(head404, body404)
        head405, _ = _response(b"405 Method Not Allowed",
                               [b"Server: k18", b"Allow: GET, HEAD", b"Connection: close", *strict], b"")
        a405 = add(head405, b"", 1)
        head400, _ = _response(b"400 Bad Request", [b"Server: k18", b"Connection: close", *strict], b"")
        a400 = add(head400, b"", 1)

        site_name = os.environ.get("NAME", "").strip()
        if os.environ.get("P80", "page") == "redirect":
            if not site_name or any(c in site_name for c in "\r\n/\\@"):
                raise PackError("P80=redirect requires a valid NAME host")
            host = f"[{site_name}]" if ":" in site_name else site_name
            p80_head, p80_body = _response(b"301 Moved Permanently",
                                           [b"Server: k18", b"Location: https://" + host.encode("ascii") + b"/"], b"")
            p80 = p80_head + p80_body
        elif front:
            p80_head, p80_body = page(b"200 OK", front[0], front[1])
            p80 = p80_head + p80_body
        else:
            p80 = responses[a404][0] + responses[a404][1]

        if len(responses) > MAX_RESPONSE_COUNT:
            raise PackError("more than 32,767 different responses")
        if len(p80) > MAX_PORT80:
            raise PackError(f"port-80 response exceeds {MAX_PORT80 >> 10} KiB")
        for url in paths:
            _validate_url_path(url)
        slots = _slot_count(len(paths))
        response_at = slots * 8
        records_at = response_at + 16 * len(responses)
        path_record_size = sum(4 + len(url) for url in paths)
        projected = slots * 8 + len(responses) * 16 + path_record_size + sum(
            len(head) + len(body) for head, body, _ in responses
        ) + len(p80)
        if projected > MAX_SITE or projected > 0xFFFFFFFF:
            raise PackError("site image exceeds the 768 MiB or 32-bit offset limit")
        path_records = bytearray()
        offsets = {}
        for url, number in sorted(paths.items()):
            offsets[url] = records_at + len(path_records)
            path_records += number.to_bytes(2, "little") + len(url).to_bytes(2, "little") + url
        blobs_at = records_at + len(path_records)
        response_table = bytearray()
        blobs = bytearray()
        for head, body, flags in responses:
            response_table += (blobs_at + len(blobs)).to_bytes(4, "little")
            response_table += (len(head) + len(body)).to_bytes(4, "little")
            response_table += len(head).to_bytes(4, "little") + flags.to_bytes(4, "little")
            blobs += head + body
        p80_at = blobs_at + len(blobs)
        blobs += p80
        # Every path offset is stored as u32; validate before creating any
        # large lookup table or concatenated image.
        if records_at + len(path_records) + sum(len(h) + len(b) for h, b, _ in responses) + len(p80) > 0xFFFFFFFF:
            raise PackError("site image exceeds the 32-bit offset limit")
        table = [(0, 0)] * slots
        for url, offset in offsets.items():
            digest = _fnv1a(url)
            slot = digest & (slots - 1)
            while table[slot][1]:
                slot = (slot + 1) & (slots - 1)
            table[slot] = (digest, offset)
        path_table = b"".join(digest.to_bytes(4, "little") + offset.to_bytes(4, "little")
                               for digest, offset in table)
        data = path_table + response_table + bytes(path_records) + bytes(blobs)
        if len(data) > MAX_SITE:
            raise PackError(f"site image exceeds {MAX_SITE >> 20} MiB")
        constants = (
            "// generated by tools/arm_site_pack.py: site.bin layout\n"
            f".equ SITE_LEN, {len(data)}\n.equ PT_MASK, {slots - 1}\n"
            f".equ RESPONSE_COUNT, {len(responses)}\n.equ AT_OFF, {response_at}\n"
            f".equ A_404, {a404}\n.equ A_405, {a405}\n.equ A_400, {a400}\n"
            f".equ P80_OFF, {p80_at}\n.equ P80_LEN, {len(p80)}\n"
            f".equ ETAG_AT, {ETAG_AT}\n.equ ETAG_LEN, {ETAG_LEN}\n"
        )
        metadata_paths = {}
        for url, number in sorted(paths.items()):
            head, body, _ = responses[number]
            metadata_paths[url.decode("ascii")] = {
                "status": int(head.split(b" ", 2)[1]) if head else 0,
                "head": head.decode("latin-1"), "length": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            if forms.get(number):
                metadata_paths[url.decode("ascii")]["forms"] = forms[number]
        head404, body404, _ = responses[a404]
        metadata = {
            "paths": metadata_paths,
            "not_found": {"head": head404.decode("latin-1"), "length": len(body404),
                          "sha256": hashlib.sha256(body404).hexdigest()},
            "not_allowed": responses[a405][0].decode("latin-1"),
            "bad_request": responses[a400][0].decode("latin-1"),
            "files": len(files), "bytes": len(data),
        }
        return data, constants, p80, metadata
    finally:
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def pack_site(site: Path, out: Path, environment: dict[str, str] | None = None) -> None:
    site_resolved = site.resolve(strict=True)
    out_resolved = out.resolve(strict=False)
    if out_resolved == site_resolved or site_resolved in out_resolved.parents:
        raise PackError("output directory must be outside the site tree")
    data, constants, page80, metadata = _pack(site, environment)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.is_symlink():
        raise PackError("output directory must not be a symlink")
    lock = out.parent / ("." + out.name + ".pack-lock")
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise PackError("another pack operation is active, or a stale pack lock exists") from exc
    staging = out.parent / ("." + out.name + ".stage-" + uuid.uuid4().hex)
    backup = out.parent / ("." + out.name + ".backup-" + uuid.uuid4().hex)
    moved_old = False
    try:
        staging.mkdir()
        (staging / "site.bin").write_bytes(data)
        (staging / "site.inc").write_text(constants, encoding="ascii", newline="\n")
        (staging / "page80.bin").write_bytes(page80)
        (staging / "site.json").write_text(json.dumps(metadata, indent=1, sort_keys=True) + "\n",
                                            encoding="utf-8", newline="\n")
        if out.exists():
            if not out.is_dir():
                raise PackError("output path must be a directory")
            unexpected = set(os.listdir(out)) - {"site.bin", "site.inc", "page80.bin", "site.json"}
            if unexpected:
                raise PackError("output directory contains files not owned by the site packer")
            os.replace(out, backup)
            moved_old = True
        try:
            os.replace(staging, out)
        except BaseException:
            if moved_old:
                os.replace(backup, out)
                moved_old = False
            raise
        if moved_old:
            import shutil
            shutil.rmtree(backup)
            moved_old = False
    finally:
        import shutil
        if staging.exists():
            shutil.rmtree(staging)
        if moved_old and backup.exists() and not out.exists():
            os.replace(backup, out)
        lock.rmdir()


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: arm_site_pack.py SITE_DIR OUT_DIR", file=sys.stderr)
        return 2
    try:
        pack_site(Path(argv[1]), Path(argv[2]))
    except (OSError, PackError, ValueError) as exc:
        print(f"arm_site_pack.py: {exc}", file=sys.stderr)
        return 1
    info = json.loads((Path(argv[2]) / "site.json").read_text(encoding="utf-8"))
    print(f"site: {info['files']} files, {len(info['paths'])} paths, {info['bytes']} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
