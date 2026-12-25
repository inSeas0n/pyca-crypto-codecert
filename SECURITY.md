# Security Policy & Coordinated Disclosure (`PycaCryptoCodeCert`)

## Scope of Verification

`PycaCryptoCodeCert` formally verifies **already-patched historical advisories and defensive invariants** in the pinned upstream release **`pyca/cryptography` `51.0.1`** (commit `0221b028c126b682abadbc37f56f6ca2a2a453f3`, `Apache-2.0 OR BSD-3-Clause`) across six 2026 advisories (`CVE-2026-69248`, `CVE-2026-34073`, `CVE-2026-69249`, `CVE-2026-69247`, `CVE-2026-26007`, `CVE-2026-39892`), two surgical invariants (`M01`, `M02`), and four disjoint benchmark seeds (`S1`–`S4`).

- Zero unpatched exploits, weaponized payloads, or denial-of-service scripts are shipped in this repository.
- All bug-reintroduction diffs under `patches/` revert already-patched guards strictly inside disposable `TemporaryDirectory()` copies during local audit verification (`live_repo_unchanged == true`).

## Upstream `pyca/cryptography` Vulnerability Disclosure Policy

If any verification run or downstream user ever uncovers a previously undisclosed security defect in `pyca/cryptography`:

1. **Follow the official `pyca/cryptography` Security Policy verbatim:**
   - Do **not** report security vulnerabilities on the public GitHub issue tracker.
   - Report vulnerabilities privately via the official GitHub Security Advisory portal: <https://github.com/pyca/cryptography/security/advisories/new>
   - Official security documentation: <https://cryptography.io/en/latest/security/>
2. **Submit only human-verified, minimal root-cause reports:** Never submit unverified scanner output, automated speculation, or weaponized exploit payloads.
3. **Defensive Auto-Embargo Latch:** If `scripts/audit_live_pyca.py` or `harness/test_py_parity.py` against clean `pyca/cryptography@51.0.1` detects any unpatched defect (`auto_embargo_latched == true` or `zero_day_embargo_triggered == true`), this project withholds publication strictly locally (`0` remotes, `0` `git push`) and retains only a benign static witness and minimal remediation diff pending coordinated upstream disclosure.

## Reporting Issues in `PycaCryptoCodeCert` Itself

For bugs, soundness questions, or TCB discrepancies in `PycaCryptoCodeCert`'s Lean 4 proofs, Rust/Python harnesses, or audit scripts, contact **Jordan D. Endres** (`jdendres93@gmail.com`).

---

*Independent personal research by Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID `0009-0007-1081-324X`). Not affiliated with, endorsed by, or sponsored by the Python Cryptographic Authority (`pyca`), OpenSSL, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.*
