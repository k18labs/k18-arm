# ARM P-256 Signing Progress Ledger

Implementation follows `2026-12-04-arm-p256-signing.md`, one implementation task at a time with a separate scoped review after each task. Current workspace is the dedicated `k18-arm-port` worktree.

Base before Task 1: `8fc228f` (reviewed DRBG task checkpoint).

Base before Task 2: `9cceaf4` (reviewed Task 1 code checkpoint).

Base before Task 3: `630cf99` (Task 2 code plus alignment fix, reviewed clean).

Base before Task 4: `c9a9f6a` (reviewed signer with branchless status fix).

Base before Task 5: `aae9620` (reviewed DER code checkpoint).

P-256 plan base for final review: `8fc228f`.

Ruling: carry the x86 K18 Montgomery representation and weak-reduction bounds into the ARM helpers — the P-256 signer formulas and fixed-base table are already expressed in that representation, so canonical-only field helpers would force repeated conversions and diverge from the selected port. Tests will decode results to canonical residues for independent Python comparison; byte/API boundaries remain canonical.

Ruling for Task 2: use complete fixed-work mixed addition with masked selection among generic-add, doubling, and infinity results instead of x86 K18's scalar offset that leaves an extremely rare exceptional collision. This makes all 64 table additions correct for every valid nonce and costs extra arithmetic per window; it avoids an astronomically unlikely but real exceptional-input failure.

Ruling for Task 3: consume exactly eight 32-byte nonce candidates in four 64-byte RNG calls, selecting the first valid candidate with masks. This keeps nonce-dependent retry/validity behavior constant-work at the cost of generating 256 bytes per signature, within the DRBG's request limit.

- Task 1 (field/scalar arithmetic): complete. Commit `9cceaf4` passed 108 generated QEMU vectors across p/n add/sub/mul/inv, production AArch64 compilation without test hooks, Python syntax check, and diff check. Independent spec and quality review passed. Minor deferred: add null, wraparound, and unaligned-pointer sentinel tests; current model exercises output overlap rejection.
- Task 2 (Jacobian points/fixed-base multiplication): complete. Commits `3e2345b` and `630cf99` passed fixed-base QEMU scalar vectors, exceptional mixed-add vectors, deterministic table regeneration, and production AArch64 compilation. Independent review caught unaligned scalar input; the byte-load fix and QEMU odd-address test passed scoped re-review. No product linkage.
- Task 3 (ECDSA signer): complete. Commits `b17f5ce` and `c9a9f6a` pass the RFC6979 vector, independent verification, production RNG selection/failure tests, invalid scalar preservation, unaligned/overlap/wrap checks, and production assembly compile. Independent review caught point-status branches; the masked-status fix passed scoped re-review. Minor deferred: tests do not inspect wiped stack memory after return; source uses fixed frame wipes.
- Task 4 (DER encoding): complete. Commit `aae9620` passes canonical DER vectors, max 72-byte encoding, buffer validation, unaligned support, and unchanged-on-error checks. Independent spec and quality review passed. Minor deferred: no explicit callee-saved register sentinel test and no raw-input preservation sentinel for length-pointer overlap; static inspection confirms preservation/early return.
- Task 5 (isolated build/docs): complete. Commits `bf552fd` and `e0557b0` add the isolated P-256 test target, provenance tests, and product-source policy. `make host-check phase2-product-check p256-test` passed; the product manifest is unchanged and P-256 sources remain absent from it. Independent review found a builder-policy gap; the fix rejects test paths/symlink aliases, P-256/DER sources, and `_TEST` defines before creating output. Scoped re-review passed. Minor deferred: the symlink mutation subtest skips on hosts that cannot create symlinks.

Review findings, fix rounds, deferred minors, and rulings are recorded here before tasks are marked complete. Product manifest remains unchanged until separate crypto and TLS integration review.

Task 1: complete (commits `8fc228f`..`9cceaf4`, review clean; one minor deferred).

Task 2: complete (commits `9cceaf4`..`630cf99`, review clean after one addressed finding).

Task 3: complete (commits `630cf99`..`c9a9f6a`, review clean after one addressed finding; one minor test assertion deferred).

Task 4: complete (commits `c9a9f6a`..`aae9620`, review clean; two minor assertions deferred).

Task 5: complete (commits `aae9620`..`e0557b0`, review clean after one addressed finding; one symlink-test portability minor deferred).

Task 5 implementation base: `aae9620`.

Task 4 implementation base: `c9a9f6a`.

Task 3 implementation base: `630cf99`.
