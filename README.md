<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="PycaCryptoCodeCert v1.0.1: Pure-Init Lean 4.37.0 and Rust+Python Real-Code Formal Verification Suite for pyca/cryptography v51.0.1" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25448872) · [`aiohttp-codecert`](https://doi.org/10.5281/zenodo.25501956) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# PycaCryptoCodeCert

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25635940.svg)](https://doi.org/10.5281/zenodo.25635940)

**Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0` `sorry`, `0` `native_decide`, axioms `<= {propext}`) & Rust+Python Real-Code Formal Verification Suite for [`pyca/cryptography@51.0.1`](https://github.com/pyca/cryptography/tree/51.0.1)** (`commit 0221b028c126b682abadbc37f56f6ca2a2a453f3`, `Apache-2.0 OR BSD-3-Clause`).

> **Attribution & Non-Affiliation:** Authored by **Jordan D. Endres** (`Independent Researcher`, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [`jordanendres.com`](https://jordanendres.com)) with AI assistance from **Gemini 4 Neon (XHigh)** (Antigravity). All Lean 4.37.0 proofs, `BugInjection/` disproofs, negative controls, Rust+Python differential parity checks, isolated `TemporaryDirectory()` CVE-reintroduction runs, and 5-kernel Palomar replays were independently machine-checked (`0 B` GPU). Independent personal research; **not affiliated with, endorsed by, or sponsored by** the Python Cryptographic Authority (`pyca`), OpenSSL, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.

---

## Key Verified Metrics (`0 B` GPU)

| Verification Dimension | Machine-Checked Result | Artifact / Command |
| :--- | :--- | :--- |
| **Pure-`Init` Lean `4.37.0` Tower** | **41** positive modules (40 owned + 1 vendored `ConstellationCoreSingle.lean` `v1.5.0`), **99/99** Lake jobs, `0` warnings, `0 sorry` | `lake build` (`lean/`) |
| **Project Public Theorems & Axioms** | **73** project public theorems (**65** zero-axiom `[]`, **8** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) + **254** canon = **327** public total | `lean/VerifyAxioms.lean` |
| **Palomar `Challenge.lean` & 5/5 Kernels** | **32** anonymous `example` mirrors, **39** `#guard_msgs` axiom pins (**34** `[]`, **5** `[propext]`), **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) | `lean/Challenge.lean`, `comparator.json`, `comparator/pyca_crypto.json` |
| **Negative Controls (`lean/neg/`)** | **8/8** lowercase `neg_01..08_*.lean` genuinely refuted (`rc = 1` on `decide`) | `lean/neg/neg_*.lean` |
| **Live Rust + Python `51.0.1` Parity** | **176/176** Lean-emitted golden vectors (**88** accept + **88** reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `#![forbid(unsafe_code)]`) | `artifacts/golden_vectors.json`, `artifacts/parity_receipt.json` |
| **Isolated TempDir CVE-Reintro** | **8/8** `PASS_BUG_CAUGHT` (`6` 2026 CVEs + `2` mutants, `live_repo_unchanged = true`, `0` mirages, `0` compile errors) | `artifacts/rc_cve_reintro_receipt.json`, `patches/*.diff` |
| **Anti-Goodhart Dual TCB** | **1.0410%** Tier-1 (`62 / 5,956` project-owned LOC, vendor `4,109` LOC strictly excluded); **0.6160%** full-repo (`62 / 10,065` LOC) | `artifacts/trust_boundary_report.json`, `docs/TRUSTED_BASE.md` |
| **Live Upstream Audit & Scanner Self-Test** | `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`, `0` unpatched defects, **14/14** hard-negative self-tests, **14** pinned files | `artifacts/live_audit_report.json`, `artifacts/upstream_pin.json` |

---

## Verified 2026 Advisories & Surgical Mutants (`H01`–`H06`, `M01`–`M02`)

| Case | Category | Advisory / Identifier | Upstream Target (`pyca/cryptography@51.0.1`) | Pillar | Execution Coverage |
| :---: | :---: | :--- | :--- | :---: | :--- |
| **`H01`** | Historical | `CVE-2026-69248` (`GHSA-m2h6-j472-rp4c`) | `src/rust/cryptography-x509-verification/src/types.rs` | P1 | Direct Rust crate + Live Python `51.0.1` |
| **`H02`** | Historical | `CVE-2026-34073` (`GHSA-m959-cc7f-wv43`) | `src/rust/cryptography-x509-verification/src/types.rs` | P1 | Direct Rust crate + Live Python `51.0.1` |
| **`H03`** | Historical | `CVE-2026-69249` (`GHSA-jwv3-5hgf-82ww`) | `src/rust/cryptography-x509-verification/src/lib.rs` | P2 | Direct Rust crate + Live Python `51.0.1` |
| **`H04`** | Historical | `CVE-2026-69247` (`GHSA-g6cj-pr64-35w5`) | `src/rust/src/pkcs7.rs` | P3 | `build.rs`-extracted Rust + Live Python `51.0.1` |
| **`H05`** | Historical | `CVE-2026-26007` (`GHSA-r6ph-v2qm-q3c2`) | `src/rust/src/backend/ec.rs` | P4 | `build.rs`-extracted Rust + Live Python `51.0.1` |
| **`H06`** | Historical | `CVE-2026-39892` (`GHSA-p423-j2cm-9vmq`) | `src/rust/src/buf.rs` | P4 | `build.rs`-extracted Rust + Live Python `51.0.1` |
| **`M01`** | Mutant | RFC 5280 §4.2.1.10 Excluded Override | `src/rust/cryptography-x509-verification/src/lib.rs` | P1 | Direct Rust crate + Live Python `51.0.1` |
| **`M02`** | Mutant | v51.0.0 `check_no_overlap` Partial Alias | `src/rust/src/buf.rs` | P4 | `build.rs`-extracted Rust + Live Python `51.0.1` |

---

## Reproducing All Verification Gates

Run all commands from the repository root (`pyca-crypto-codecert/`) with `CUDA_VISIBLE_DEVICES=-1`:

```bash
# 1. Shallow-clone pinned read-only upstream (gitignored third_party/cryptography/)
git clone --depth 1 --branch 51.0.1 https://github.com/pyca/cryptography.git third_party/cryptography

# 2. Pure-Init Lean 4.37.0 build, axiom pins, and bit-exact 176-vector replay
(cd lean && lake build)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true Challenge.lean)
(cd lean && lake exe emit_golden_vectors --stdout | diff -u ../artifacts/golden_vectors.json -)

# 3. Live Rust (#![forbid(unsafe_code)]) 176/176 parity + 8 clean witnesses
(cd harness && cargo test --offline --locked -- --test-threads=1)

# 4. Live Python cryptography==51.0.1 176/176 parity + archival pytest + Dual-TCB self-test
uv run --no-project --python 3.14 --with cryptography==51.0.1 python -B harness/test_py_parity.py
python -B scripts/trust_audit.py self-test
python -B scripts/verify_all.py --strict
uv run --no-project --python 3.14 --with pytest --with cryptography==51.0.1 pytest tests/ -v -p no:cacheprovider
```

---

## Repository Layout & Documentation

- [`docs/REPORT.md`](docs/REPORT.md): Complete five-pillar mathematical report, per-module axiom ledger, live Rust+Python parity analysis, isolated CVE-reintro results, and canonical bibliography.
- [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md): Anti-Goodhart Dual-TCB 4-strata / 5-strata accounting, `trust_audit.py` vs. `rc trust-audit boundary` reconciliation, hybrid direct-crate vs. `build.rs`-extracted-kernel disclosure, and modeling boundaries.
- [`SECURITY.md`](SECURITY.md): Coordinated disclosure policy referencing upstream `pyca/cryptography` security advisories and the defensive auto-embargo latch.
- [`formalization.yaml`](formalization.yaml) & [`comparator.json`](comparator.json) / [`comparator/pyca_crypto.json`](comparator/pyca_crypto.json): Palomar `v0.4` metadata and 39-theorem 5-kernel replay lock.

## Licensing

- **Code (Lean, Rust, Python, scripts):** [MIT License](LICENSE)
- **Data & Verification Receipts (`artifacts/*.json`, `comparator*.json`):** [CC0 1.0 Universal](LICENSE-DATA-CC0)
- **Documentation & Diagrams (`README.md`, `docs/`, `assets/`):** [CC BY 4.0](LICENSE-DOCS-CC-BY-4.0)
