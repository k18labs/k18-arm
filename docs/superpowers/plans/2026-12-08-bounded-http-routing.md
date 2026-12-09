# Bounded HTTP Routing Implementation Plan

**Goal:** Add an assembly-only HTTP/1.1 GET/HEAD router for the prebuilt site response table.

**Design:** `docs/superpowers/specs/2026-12-08-bounded-http-routing-design.md`

## Tasks

1. Define checked ABI for bounded request input, site blob bounds, selected response metadata, and error/close flags.
2. Add host oracle tests from the site packer's metadata for GET/HEAD, query removal, 404/405/400, folder aliases/redirects, Accept-Encoding, and ETag responses.
3. Implement strict request-line/header parsing with exact CRLF framing, bounded Host/Accept-Encoding/If-None-Match values, duplicate rejection, and no path decoding.
4. Implement bounded linear-probe lookup of the FNV-1a table, exact path record comparison, and validation of every blob offset/length before returning a borrowed response view.
5. Add assembly QEMU RAM-model vectors for table collisions, malformed/truncated input, control bytes, overflowed offsets, unsupported methods, HEAD body suppression, compression choice, and 304 selection.
6. Keep the router unlinked from the product until TCP and TLS integration has independent live-client evidence; document product limitations accurately.

## Review gates

- Independently inspect every parser read and every site-table offset arithmetic operation.
- Verify GET and HEAD select identical response headers while HEAD exposes zero body bytes.
- Keep static output under Apache-2.0 and preserve assembly-only product provenance.
