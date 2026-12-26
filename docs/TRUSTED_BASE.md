# Trusted Computing Base (TCB) & Anti-Goodhart Boundary Audit (`PycaCryptoCodeCert`)

## 1. Anti-Goodhart Dual-TCB Partition

`PycaCryptoCodeCert` enforces the `<= 5.0%` Tier-1 specification ceiling strictly against the **4-strata project-owned denominator** (`anti_goodhart_vendor_excluded = true`), excluding verbatim vendored `ConstellationCoreSingle.lean` (`v1.5.0`, `4,109` stripped code LOC) from both numerator and denominator, and transparently reports the 5-strata full-repository sum alongside it.

### 4-Strata Project-Owned Partition (`52` files, `100.00%` exact disjoint sum)

| Stratum | Scope | Files | Code LOC | Share of Project-Owned LOC |
| :---: | :--- | :---: | :---: | :---: |
| **Stratum 1** | Tier-1 Security Spec (`lean/PycaCryptoCodeCert/Spec/SecuritySpec.lean`) | 1 | **62** | **1.0410%** (`<= 5.00%` PASS) |
| **Stratum 2** | Tier-2 Executable Models (`lean/PycaCryptoCodeCert/Spec/*.lean` ex-Tier-1) | 5 | **493** | **8.2774%** |
| **Stratum 3** | Disjoint Lean Proofs & BugInjection (`Proofs/`, `BugInjection/`, `Challenge`, `VerifyAxioms`, root, emitter) | 34 | **1,268** | **21.2895%** |
| **Stratum 4** | Safe Host Code (`harness/` Rust `#![forbid(unsafe_code)]` + Python, `scripts/`, `tests/`) | 12 | **4,133** | **69.3922%** |
| **Total** | **Project-Owned Disjoint Sum** (`62 + 493 + 1,268 + 4,133`) | **52** | **5,956** | **100.0000%** |

### 5-Strata Full-Repository Sum (`53` files, transparent vendor reporting)

| Stratum | Scope | Files | Code LOC | Tier-1 Full-Repo Ratio |
| :---: | :--- | :---: | :---: | :---: |
| **Strata 1–4** | Project-Owned Code (`Spec`, `Proofs`, `BugInjection`, Safe Host) | 52 | 5,956 | — |
| **Stratum 5** | Vendored `ConstellationCoreSingle.lean` `v1.5.0` (SHA-256 `81612c0a...56fc`, unmodified) | 1 | 4,109 | — |
| **Total** | **Full-Repo Sum** (`5,956 + 4,109`) | **53** | **10,065** | **0.6160%** (`62 / 10,065`) |

### Per-File Tier-1 & Tier-2 Breakdown (`artifacts/trust_boundary_report.json`)

| File | Stratum | Stripped Code LOC |
| :--- | :--- | :---: |
| `lean/PycaCryptoCodeCert/Spec/SecuritySpec.lean` | Stratum 1 (Tier-1) | 62 |
| `lean/PycaCryptoCodeCert/Spec/X509NameConstraints.lean` | Stratum 2 (Tier-2) | 37 |
| `lean/PycaCryptoCodeCert/Spec/X509PathBudget.lean` | Stratum 2 (Tier-2) | 41 |
| `lean/PycaCryptoCodeCert/Spec/Pkcs7UniformError.lean` | Stratum 2 (Tier-2) | 28 |
| `lean/PycaCryptoCodeCert/Spec/EccSubgroupAndBuffer.lean` | Stratum 2 (Tier-2) | 31 |
| `lean/PycaCryptoCodeCert/Spec/VectorSchema.lean` | Stratum 2 (Tier-2) | 356 |

---

## 2. Exact `scripts/trust_audit.py` vs. `rc trust-audit boundary` Reconciliation

| Metric | `scripts/trust_audit.py boundary` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| Files Scanned (incl. vendor) | 53 (`41` Lean + `12` Host) | 53 (`41` Lean + `12` Host) | `0` |
| Machine-Verified Lean LOC | `5,932` (`62 + 493 + 1,268 + 4,109`) | `5,932` | **`0` LOC** (exact match) |
| Safe Host LOC (Rust + Python) | `4,133` | `4,133` | **`0` LOC** (exact match across Rust + Python comment/docstring stripping) |
| Boundary / Unsafe / Sorry Items | `0` (`0` Lean holes, `0` Rust `unsafe`, `0` Py forbidden) | `0` (`beta_audit = 0.0%`, `sorry_count = 0`) | `0` |

All Rust harness files (`harness/build.rs`, `harness/src/lib.rs`, `harness/tests/golden_vectors_parity.rs`, `harness/tests/bug_injection_witnesses.rs`) declare `#![forbid(unsafe_code)]`, verified on comment-and-string-stripped source. `scripts/trust_audit.py self-test` passes **14/14** hard-negative adversarial tests, including `anti_goodhart_vendor_excluded`, `reject_lean_sorry_after_string_dash_dash`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_rust_unsafe_after_slash_star_string_literal`, `reject_rust_commented_forbid_unsafe`, `reject_rust_extern_c_block`, `reject_python_eval_after_string_literal`, `reject_silent_pass_mirage_rc0`, `reject_compile_error_spoofing_witness`, `reject_rust_string_spoofed_forbid_unsafe`, `reject_rust_unsafe_after_quote_char_literal`, `reject_lean_interpolated_sorry` (`s!"..."`/`m!"..."`), and `reject_python_ast_aliased_forbidden_calls` (`ast.parse`/`ast.walk` alias & `shell=` tracking).

---

## 3. Hybrid Direct-Crate vs. `build.rs`-Extracted-Kernel Disclosure

Because `pyca/cryptography` combines a pure-Rust `#![forbid(unsafe_code)]` X.509 verification crate (`cryptography-x509-verification`) with a PyO3+OpenSSL `cdylib` crate (`cryptography-rust`), `PycaCryptoCodeCert` uses a transparent dual-layer execution architecture:

1. **Direct Unmodified Crate Execution (`H01`, `H02`, `H03`, `M01`):** `harness/Cargo.toml` depends directly on `../third_party/cryptography/src/rust/cryptography-x509-verification` and `cryptography-x509` (`0` C/OpenSSL/PyO3 dependencies). Both parity (`88` vectors) and isolated TempDir CVE-reintro compile and execute the real upstream crate directly.
2. **Verbatim `build.rs`-Extracted Upstream Rust Execution (`H04`, `H05`, `H06`, `M02`):** `harness/build.rs` extracts the exact upstream guard blocks from `third_party/cryptography/src/rust/src/{pkcs7.rs, backend/ec.rs, buf.rs}` using unique immutable context anchors outside all `patches/*.diff` hunks (`assert_eq!(matches.len(), 1)`), forced fresh per TempDir case via `PYCA_CRYPTO_CODECERT_REBUILD_NONCE`, and compiles them verbatim against pure-Rust trait shims (`#![forbid(unsafe_code)]`).
3. **Full Live Python `cryptography==51.0.1` Wheel Execution (`H01`–`H06`, `M01`–`M02`):** In addition to the Rust harness, `harness/test_py_parity.py` drives the real compiled CPython `3.14` `cryptography==51.0.1` binary wheel (linking OpenSSL 4.1.1 + PyO3) across all **176/176** golden vectors (`88` accept + `88` reject, `pearson_r = 1.0`).

---

## 4. Modeling Boundaries & Explicit Assumptions

- **Timing Side Channels (P3 / `H04`):** `Pkcs7UniformError` proves *observational error-token indistinguishability* (`0` oracle bits leaked via exception class/message under RFC 3218 random-key substitution). Hardware microarchitectural and CPU-cycle timing uniformity inside OpenSSL's underlying RSA/AES-CBC C implementation is outside Lean's functional semantics.
- **Cryptographic Signature Verification under `NullOps` & Fixed-128 Upstream Budget (P1–P2):** The pure-Rust `x509_live` harness uses `CountingNullOps` to isolate X.509 `NameConstraints`, `Budget`, and `ChainBuilder` logic without OpenSSL FFI, while `harness/test_py_parity.py` exercises real ECDSA P-256 and RSA-2048 signatures end-to-end against `cryptography==51.0.1`. Because upstream `Budget::DEFAULT_SIGNATURE_CHECK_LIMIT = 128` is a private non-configurable constant, parametric `sigLimit` boundary vectors (`H03_17` `0/0`, `H03_18` `1/1`, `H03_12..16` `128/128`) are proved for arbitrary `sigLimit : Nat` in Lean and mapped in both live Rust and live Python harnesses to the live duplicate-intermediate loop confirming termination within the fixed 128-check cap.
- **Empty-Output Length Constraint in Live AES-CTR `update_into` (P4 / `M02`):** In `harness/test_py_parity.py`, Python's `AES-CTR.update_into(data, buf)` requires `len(buf) >= len(data)` prior to overlap inspection; the live Rust harness (`harness/tests/golden_vectors_parity.rs`) drives `build.rs`-extracted `check_no_overlap` directly across all 22 `M02` vectors including `(d_len = 16, b_len = 0)` (`M02_2`), while Python tests disjoint/overlapping spans via `update_into`.
- **Elliptic Curve Group Arithmetic (P4 / `H05`):** `eccOrder_prime_of_subgroup_check` assumes Lagrange's order-divisibility decomposition (`ValidCurveOrderDivisor`) for curves of order $h \cdot n$ with $`h \in \{1, 2, 4\}`$ and odd prime $n \ge 3$, and verifies `pyca/cryptography@51.0.1`'s `cofactor == 1` + `check_key_infinity` + SECT-removal defense-in-depth.
- **Concurrent Mutation of Mutable Python Buffers (P4 / `H06`):** Following `src/rust/src/buf.rs` itself, `_extract_buffer_length` validates writability, C-contiguity (`is_c_contiguous()`), and bounds at FFI entry; concurrent thread mutation of mutable `bytearray`/`memoryview` objects outside the GIL is an acknowledged upstream CPython/PyO3 trust boundary.
- **Trusted Proof Checkers:** Soundness of the Lean proofs rests on the Lean 4.37.0 kernel and independently verified 5-kernel Palomar replay (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
