# Bounded HTTP routing for packed static content

## Intent

Port K18's static GET/HEAD request selection into a standalone assembly module. It consumes a complete bounded HTTP request that has already been authenticated by TLS or received on a test HTTP stream, then selects a prebuilt response from `tools/arm_site_pack.py` output.

## Request profile

- HTTP/1.1 origin-form `GET` and `HEAD`; require exactly one valid `Host` header.
- Request bytes are capped at 16 KiB; line and header counts/lengths are bounded. Reject NUL, bare LF, invalid CRLF, control characters, malformed request lines, duplicate Host, obs-fold, and truncated header blocks.
- Compare percent-encoded paths byte-for-byte with the packed path table. Stop path lookup at `?`; do not decode percent escapes, so encoded traversal never maps to a different file. Packer-generated directory/index aliases and redirects remain ordinary table entries.
- Select `br` before `gzip` when acceptable, otherwise use the plain response. Match `If-None-Match` only against the selected representation's ETag and return its prebuilt 304 response. `HEAD` uses the same response status/headers as GET but returns only the table's head bytes.
- Unknown paths select the packed 404 response. Unsupported methods select the packed 405 response. Missing/invalid Host or malformed syntax selects the packed 400 response and closes the connection.

## Table safety

The parser accepts a caller-supplied immutable site blob and exact blob byte count. It validates all generated offsets, table slot indices, path record lengths, response indices and response/head lengths against the blob before returning an index or span. It rejects an invalid table rather than following an offset out of bounds. It returns a borrowed response view into the immutable blob; the caller must finish/copy the bytes before unloading the image.

## Output and limits

Return a compact response descriptor: status/error, response index, full response bytes, head bytes, body bytes, and close flag. Do not copy or compose response bodies in this module. Port 80's prebuilt page/redirect uses the packer's `page80.bin`; no TLS fallback or dynamic redirect is built at runtime. TLS authentication, TCP receive buffering, segmentation, and output pacing stay in their respective modules.

## Acceptance

Assembly RAM-model tests cover GET/HEAD, query strings, percent encoding, directory aliases, 404/405/400, Host validation, `br`/gzip preference, 304 matching, exact output length, malformed header framing, max bounds, invalid pack offsets, collision probing, and table/response overflow. A host oracle checks selected responses against packer metadata. The assembly parser is not linked to product service until TCP/TLS record integration passes live client tests.
