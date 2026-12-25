# BugInjection `H05` (CVE-2026-26007)

- **Category:** `Historical`
- **Target File:** `src/rust/src/backend/ec.rs`
- **Patch:** `patches/H05.diff` (`sha256`: `e1301d2da005080d005c8cba8df3a26e4e9d94c089098e160ea1b1ace03d4ad1`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H05.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H05_ECC_SECT_SMALL_SUBGROUP`

Revert cofactor-1 / subgroup guard in ECPublicKey::new, permitting unvalidated small-subgroup SECT public keys.
