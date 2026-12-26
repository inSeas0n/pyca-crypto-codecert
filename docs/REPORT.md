# PycaCryptoCodeCert Technical Report: Pure-`Init` Lean `4.37.0` & Rust+Python Verification of `pyca/cryptography v51.0.1`

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [`jordanendres.com`](https://jordanendres.com)) · **AI Assistance:** Gemini 4 Neon (XHigh) (Antigravity) · **Date:** `2026-12-25` · **Version:** `1.0.1` · **GPU Compute:** `0 B` (`CUDA_VISIBLE_DEVICES=-1`).

> **Non-Affiliation Disclaimer:** Independent personal research by Jordan D. Endres. Not affiliated with, endorsed by, or sponsored by the Python Cryptographic Authority (`pyca`), OpenSSL, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.

---

## 1. Executive Summary & Upstream Grounding

`PycaCryptoCodeCert` is a Pure-`Init` Lean `4.37.0` [6] and Rust+Python real-code formal verification campaign targeting [`pyca/cryptography` v51.0.1](https://github.com/pyca/cryptography/releases/tag/51.0.1) [8] pinned read-only at commit `0221b028c126b682abadbc37f56f6ca2a2a453f3` (`Apache-2.0 OR BSD-3-Clause`, `14` LF-canonical SHA-256-locked source files in `artifacts/upstream_pin.json`). It verifies six real 2026 security advisories (`CVE-2026-69248`, `CVE-2026-34073`, `CVE-2026-69249`, `CVE-2026-69247`, `CVE-2026-26007`, `CVE-2026-39892`) plus two surgical invariants (`M01` RFC 5280 §4.2.1.10 `excludedSubtrees` override [1]; `M02` v51.0.0 `check_no_overlap` partial-aliasing guard) across five pillars (`P1`–`P5`), consuming verbatim vendored `ConstellationCore v1.5.0` (`lean/Vendor/ConstellationCoreSingle.lean`, `225,993 B`, `5,019` raw lines / `4,109` stripped code LOC, SHA-256 `81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc`) across `CertComb`, `Protocol`, `ByteSec`, `MemLayout`, and `PairwiseWitness`.

All Lean proofs compile with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib, `0 sorryAx`, `0 native_decide`, `0 Classical.choice`, and `0 Quot.sound`, staying strictly inside `{propext}`. Across `41` positive Pure-`Init` Lean modules (`40` project-owned + `1` vendored canon, `99/99` Lake jobs), `PycaCryptoCodeCert` proves **73** audited project-owned public theorems (**65** zero-axiom `[]`, **8** `[propext]`) alongside **254** vendored canon theorems (**327** public theorems total), restates **32** anonymous headline examples with **39** `#guard_msgs` axiom pins (**34** `[]`, **5** `[propext]`) in `lean/Challenge.lean` replayed across **5/5** independent Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), refutes **8/8** lowercase negative controls (`lean/neg/neg_01..08_*.lean`), matches **176/176** Lean-emitted golden vectors (**88** accept + **88** reject, `agreement_rate = 1.0`, `pearson_r = 1.0`) against BOTH live `#![forbid(unsafe_code)]` Rust and live CPython `3.14` `cryptography==51.0.1`, catches **8/8** historical/mutant reversions in isolated `TemporaryDirectory()` runs (`PASS_ALL_BUGS_CAUGHT`, `live_repo_unchanged = true`), and maintains an Anti-Goodhart Dual-TCB Tier-1 ratio of **1.0507%** (`62 / 5,901` project-owned LOC; `0.6194%` across `10,010` full-repo LOC).

---

## 2. Five-Pillar Formal Architecture & Invariants (`P1`–`P5`)

### Pillar P1: X.509 NameConstraints Lattice Soundness (`H01`, `H02`, `M01`)

- **Upstream Sources:** `src/rust/cryptography-x509-verification/src/types.rs` (`DNSConstraint::permits`, `DNSConstraint::excludes`, `DNSPattern::matches`) and `src/rust/cryptography-x509-verification/src/lib.rs` (`NameChain::evaluate_constraints`), implementing RFC 5280 §4.2.1.10 [1] and RFC 6125 §6.4.3 [2].
- **H01 (`CVE-2026-69248` / `GHSA-m2h6-j472-rp4c`):** Prior to v49.0.0, `DNSConstraint` reused overlap matching for `permittedSubtrees`, so a narrower constraint `foo.example.com` (`permDepth = 3`) erroneously admitted wildcard SAN `*.example.com` (`baseDepth = 2`), allowing sibling hostnames such as `bar.example.com` to escape the permitted subtree. `PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintPermits_wildcard_covers_all_hosts` proves that every host expansion `base ++ [hostLbl]` stays inside constraint `c` whenever `dnsConstraintPermitsRev c (wildcard base) = true`, while `dnsConstraintPermits_rejects_narrower_constraint` proves rejection whenever `base.length < c.length`.
- **H02 (`CVE-2026-34073` / `GHSA-m959-cc7f-wv43`):** Prior to v46.0.6, wildcard DNS SANs were not checked for direct-child peer overlap against `excludedSubtrees`. `dnsConstraintExcludes_direct_child_wildcard` proves that any direct child exclusion `base ++ [peerLbl]` (`exclDepth = baseDepth + 1`) excludes `*.base`, alongside Tier-1 `wildcardExcludedPeer_safe`.
- **M01 (RFC 5280 §4.2.1.10 Precedence):** `ncLattice_safe`, `ncLattice_excluded_overrides_permitted`, and `ncCheckAllSans_sound` (bridging `ConstellationCore.CertComb.checkAll_sound`) prove that `excludedSubtrees` strictly overrides `permittedSubtrees` across all SAN entries.

### Pillar P2: X.509 Path-Building Signature Budget & Acyclic Depth (`H03`)

- **Upstream Sources:** `src/rust/cryptography-x509-verification/src/lib.rs` (`Budget::DEFAULT_SIGNATURE_CHECK_LIMIT = 1 << 7 = 128`, `Budget::signature_check`, `ChainBuilder::build_chain_inner`) and `src/rust/cryptography-x509-verification/src/policy/mod.rs` (`DEFAULT_MAX_CHAIN_DEPTH = 8`, `Policy::valid_issuer`).
- **H03 (`CVE-2026-69249` / `GHSA-jwv3-5hgf-82ww`):** Duplicate copies of self-signed intermediate certificates induced exponential recursion ($D^k$ signature checks, e.g., $2^{30} = 1,073,741,824$ checks for $V = 2, D = 2, k = 30$) prior to v49.0.0's signature verification budget. `PycaCryptoCodeCert.Spec.X509PathBudget` models the patched verifier as an operational `ConstellationCore.Protocol.TransSys` (`x509PathBuildSys`) with a symmetric `budgetViolated` observer matching the reverted transition system (`x509PathBuildSysReverted`). `x509PathBuildSys_safe_all_reachable` and `defaultBudget_never_exceeded` prove via `inv_holds_all_reachable` that every reachable state obeys `sigUsed <= 128`, `curDepth <= 8`, and `budgetViolated = false`, while `dedupVisitBound_sound` formalizes the linear visited-set bound (`visits <= V`) and acyclic depth cap (`pathLen <= min(maxDepth, V)`). Conversely, `H03.reverted_transsys_reaches_budget_violation` proves operationally that the reverted transition system reaches `budgetViolated = true` in 3 steps past `sigLimit = 2`.

### Pillar P3: PKCS#7 RFC 3218 Uniform Error Indistinguishability (`H04`)

- **Upstream Sources:** `src/rust/src/pkcs7.rs` (`decrypt_der`, lines 294–335) and `src/cryptography/hazmat/primitives/serialization/pkcs7.py`, implementing PKCS#7 [7] with RFC 3218 [3] mitigation against Bleichenbacher's 1998 RSA PKCS#1 v1.5 chosen-ciphertext padding oracle [4].
- **H04 (`CVE-2026-69247` / `GHSA-g6cj-pr64-35w5`):** Prior to v50.0.0, `decrypt_der` surfaced distinct exceptions when RSA PKCS#1 v1.5 unpadding failed versus when the unwrapped content-encryption key (CEK) had the wrong length or failed AES-CBC unpadding. Patched v50.0.0+ generates `random_key = get_rand_bytes(py, key_size)` and substitutes it on any `PyValueError` or length mismatch while preserving non-`ValueError` caller exceptions (`TypeError`). `pkcs7UniformError_safe`, `pkcs7_zero_bleichenbacher_oracle`, `pkcs7_caller_error_not_swallowed`, and `pkcs7_all_failing_pairs_indistinguishable` (bridging `ConstellationCore.PairwiseWitness.checkAllNatPairs_sound`) prove that every pair of attacker-controlled failing inputs emits identical observable error code `1` (`0` oracle bits leaked).

### Pillar P4: Elliptic Curve Prime-Order Subgroups & FFI Buffer Contiguity (`H05`, `H06`, `M02`)

- **Upstream Sources:** `src/rust/src/backend/ec.rs` (`curve_from_py_curve`, `check_key_infinity`, `ECPublicKey::new`) and `src/rust/src/buf.rs` (`_extract_buffer_length`, `check_no_overlap`).
- **H05 (`CVE-2026-26007` / `GHSA-r6ph-v2qm-q3c2`):** Missing prime-order subgroup checks on binary `SECT` curves (`cofactor h in {2, 4}`) enabled Lim–Lee small-subgroup key recovery attacks [5] against ECDH private scalars. `eccOrder_prime_of_subgroup_check` proves constructively (`0` Mathlib) that for any odd order $n \ge 3$ and cofactor $`h \in \{1, 2, 4\}`$, passing $P \neq O$ (`1 < d`) and $n \cdot P = O$ (`n % d = 0`) forces `d = n`. In v47.0.0–v51.0.1, `pyca/cryptography` additionally removed `SECT*` curves and asserted `cofactor == 1` in `ECPublicKey::new`, captured by `eccCofactor1_forces_prime_order` and `eccSubgroup_safe`.
- **H06 (`CVE-2026-39892` / `GHSA-p423-j2cm-9vmq`):** Prior to v46.0.7, `_extract_buffer_length` did not call `buf.is_c_contiguous()`, allowing reversed (`buf[::-1]`, negative stride) or strided (`buf[::2]`) Python `memoryview` objects to cross into `slice::from_raw_parts`. `ffiContiguousBuffer_safe` and `ffiContiguous_elem_in_bounds` (bridging `ConstellationCore.ByteSec.sliceInBounds_sound`) prove that every accepted buffer satisfies `noOverflowWindow` and keeps every element span `[baseOff + idx * stride, baseOff + idx * stride + itemsize)` within `[0, bufCap]`.
- **M02 (v51.0.0 `check_no_overlap`):** `ffiNoOverlap_safe`, `ffiNoOverlap_implies_spansDisjoint` (bridging `ConstellationCore.MemLayout.spansDisjoint`), and `ffiAlignedBuf_safe` prove that non-empty input/output buffers passed to `*_into` APIs cannot alias partially or completely.

### Pillar P5: Compositional End-to-End Safety & Anti-Goodhart Dual-TCB (`PC09`, `PC10`)

- `allEightPycaCryptoInvariants_sound` establishes the aggregate Tier-1 conjunction over all eight invariants.
- `compositional_4pillar_end_to_end_safe` composes Pillars `P1`–`P4` end-to-end into a single safety certificate.
- `antiGoodhart_dual_tcb_monotonicity` proves that a project-owned Tier-1 budget `<= 5%` (`20 * tier1 <= tier1 + ownedRest`) strictly dominates any vendor-inflated denominator (`20 * tier1 <= tier1 + ownedRest + vendor`).
- `eightCaseBoundaryZip_exact` lifts `ConstellationCore.CertComb.checkAllZip_sound` across the 8-case verification boundary vector.

---

## 3. Per-Module Theorem & Axiom Audit (`VerifyAxioms.lean` & `Challenge.lean`)

Every project-owned public theorem is pinned with `#guard_msgs (whitespace := lax) in #print axioms` in `lean/VerifyAxioms.lean` (`73` total: `65` zero-axiom `[]`, `8` `[propext]`, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`).

| Module | Zero-Axiom `[]` | `[propext]` Only | Total |
| :--- | :---: | :---: | :---: |
| `X509NameConstraints` | 10 | 1 | 11 |
| `X509PathBudget` | 6 | 1 | 7 |
| `Pkcs7UniformError` | 5 | 0 | 5 |
| `EccSubgroupAndBuffer` | 7 | 2 | 9 |
| `Compositional` | 3 | 1 | 4 |
| `VectorSchema` | 0 | 3 | 3 |
| `Historical` | 25 | 0 | 25 |
| `Mutants` | 8 | 0 | 8 |
| `All` | 1 | 0 | 1 |
| **Project-Owned Total** | **65** | **8** | **73** |

In addition, `lean/Vendor/ConstellationCoreSingle.lean` (`v1.5.0`) contributes `254` vendored public canon theorems (`327` public theorems repo-wide). `lean/Challenge.lean` mirrors **32** anonymous headline examples and pins **39** headline theorems (**34** `[]`, **5** `[propext]`), synchronized 1:1 with `comparator.json` and `comparator/pyca_crypto.json` and independently replayed across **5/5** Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).

---

## 4. Live Rust+Python Parity (`176/176`) & Isolated TempDir CVE-Reintro (`8/8`)

1. **Deterministic Golden Vectors (`176 = 88 accept + 88 reject`):** `lean/EmitGoldenVectors.lean` emits `artifacts/golden_vectors.json` (`SHA-256: 883e43946f79cca9023aa31209027f437b509a55f06e964cbd014314a02294b1`), allocating exactly `22` balanced vectors (`11` accept + `11` reject) to each of `H01`–`H06` and `M01`–`M02`.
2. **Dual Live Execution (`r = 1.0`):**
   - **Rust (`harness/tests/golden_vectors_parity.rs`, `#![forbid(unsafe_code)]`, `--offline`):** Drives unmodified upstream `cryptography-x509-verification` directly for `H01`, `H02`, `H03`, `M01` (`88` vectors) and `build.rs`-extracted verbatim guards from `pkcs7.rs`, `backend/ec.rs`, and `buf.rs` for `H04`, `H05`, `H06`, `M02` (`88` vectors): **176/176** exact match (`pearson_r = 1.0`).
   - **Python (`harness/test_py_parity.py`, CPython `3.14`, `cryptography==51.0.1`):** Drives the live compiled `cryptography==51.0.1` wheel across all `8` families (`X.509 PolicyBuilder`, `PKCS7EnvelopeBuilder`/`pkcs7_decrypt_{der,pem,smime}`, `ec.EllipticCurvePublicKey` + SECT DER SPKI rejection, `hashes.Hash`/`AES-CTR update_into` non-contiguous & overlapping `memoryview` slices): **176/176** exact match (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches, `zero_day_embargo_triggered = false`).
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`8/8 PASS_BUG_CAUGHT`):** Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json` applies each `git apply --check`-verified unified diff (`patches/{H01..H06,M01,M02}.diff`) strictly inside a disposable TempDir copy with `PYCA_CRYPTO_CODECERT_REBUILD_NONCE` forcing fresh `build.rs` extraction, catching **8/8** bugs (`exit_code = 101`, exact `WITNESS_*` tokens, `0` silent-pass mirages, `0` compile errors, `live_repo_unchanged = true`).
4. **Live Surface Audit & Dual-TCB:** `scripts/audit_live_pyca.py` reports `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`8/8` comment-stripped surface checks, `14/14` LF-pinned files, `auto_embargo_latched = false`, `0` unpatched defects). `scripts/trust_audit.py` enforces `62 / 5,901 = 1.0507% <= 5.0%` project-owned Tier-1 (`anti_goodhart_vendor_excluded = true`; `10,010` full-repo LOC including `4,109` vendored canon LOC -> `0.6194%`) and passes **14/14** adversarial hard-negative self-tests.

---

## 5. References

[1] D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, and W. Polk, "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile," IETF RFC 5280, May 2008. DOI: [10.17487/RFC5280](https://doi.org/10.17487/RFC5280).

[2] P. Saint-Andre and J. Hodges, "Representation and Verification of Domain-Based Application Service Identity within Internet Public Key Infrastructure Using X.509 (PKIX) Certificates in the Context of Transport Layer Security (TLS)," IETF RFC 6125, March 2011. DOI: [10.17487/RFC6125](https://doi.org/10.17487/RFC6125).

[3] E. Rescorla, "Preventing the Million Message Attack on Cryptographic Message Syntax," IETF RFC 3218, January 2002. DOI: [10.17487/RFC3218](https://doi.org/10.17487/RFC3218).

[4] D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard PKCS #1," in *Advances in Cryptology — CRYPTO '98*, Lecture Notes in Computer Science, vol. 1462, pp. 1–12, Springer, 1998. DOI: [10.1007/BFb0055716](https://doi.org/10.1007/BFb0055716).

[5] C. H. Lim and P. J. Lee, "A Key Recovery Attack on Discrete Log-Based Schemes Using a Prime Order Subgroup," in *Advances in Cryptology — CRYPTO '97*, Lecture Notes in Computer Science, vol. 1294, pp. 249–263, Springer, 1997. DOI: [10.1007/BFb0052240](https://doi.org/10.1007/BFb0052240).

[6] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: [10.1007/978-3-030-79876-5_37](https://doi.org/10.1007/978-3-030-79876-5_37).

[7] B. Kaliski, "PKCS #7: Cryptographic Message Syntax Version 1.5," IETF RFC 2315, March 1998. DOI: [10.17487/RFC2315](https://doi.org/10.17487/RFC2315).

[8] Python Cryptographic Authority, `pyca/cryptography` v51.0.1 (commit `0221b028c126b682abadbc37f56f6ca2a2a453f3`), December 2026. URL: [https://github.com/pyca/cryptography/releases/tag/51.0.1](https://github.com/pyca/cryptography/releases/tag/51.0.1).
