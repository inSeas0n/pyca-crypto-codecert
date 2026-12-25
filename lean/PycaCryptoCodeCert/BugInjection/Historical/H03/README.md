# BugInjection `H03` (CVE-2026-69249)

- **Category:** `Historical`
- **Target File:** `src/rust/cryptography-x509-verification/src/lib.rs`
- **Patch:** `patches/H03.diff` (`sha256`: `c07a82101860f77ffc85e3fdb1a401e9b2be9118048a5c71b4e4b50711c4ee22`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H03.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H03_X509_DUP_INTERMEDIATE_BUDGET_DOS`

Revert Budget::signature_check limit (128) allowing duplicate self-signed intermediates to trigger exponential path-building DoS.
