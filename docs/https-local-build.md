<!-- SPDX-License-Identifier: Apache-2.0 -->
# Local HTTPS build inputs

`tools/build_arm_https_product.py` validates the local certificate identity,
prepares the private identity include and packed site, then builds a local K18
ARM HTTPS product image. It does not publish files or add credentials to the
repository. The output stays in ignored
`build/phase2/https-local/` directory and the command refuses other output
locations.

Provide a PEM leaf certificate followed by any intermediate certificates, a
matching unencrypted P-256 private key, a trusted CA bundle, a DNS name, and a
static site directory:

```powershell
python tools/build_arm_https_product.py `
  --site C:\path\to\site `
  --chain C:\private\site-chain.pem `
  --key C:\private\site-key.pem `
  --ca-file C:\private\trusted-roots.pem `
  --hostname site.example
```

OpenSSL must be available as `openssl`, or select it with `--openssl`. The
wrapper checks the certificate path and current validity for TLS server use,
the requested hostname, a DNS SAN, server-auth EKU, and digital-signature key
usage. The existing identity embedder also checks that the certificate leaf
matches the private key and enforces its bounded P-256/key/certificate format.
The CA bundle is local trust input; it is not copied into the product output.

The output contains `site/site.bin`, `site/site.inc`, `site/site.json`, and
`identity.inc`. The identity include contains the private scalar. Treat
the full output directory as secret and do not commit or publish it. The
repository ignores `build/`; the identity writer also uses private file mode
where the operating system supports it. On Windows, keep the workspace ACL
limited to the intended local user.

The builder writes a fixed generated manifest and assembly source under the
ignored output directory. Only the HTTPS product manifest may include the
production P-256 signing and DER sources; test adapters, deterministic test
entropy, and test identities remain excluded. Check the final source manifest
and build logs before distributing anything. The image contains the configured
site and private signing key, so treat the entire output directory as secret
and do not publish it. Public releases contain the source and build tools only.
The product-specific pack limit is 24 MiB, leaving room for kernel code and
state under the EFI loader's 32 MiB kernel-size limit.
