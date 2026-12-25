# BugInjection `M01` (MUTANT-M01-RFC5280-EXCL)

- **Category:** `Mutants`
- **Target File:** `src/rust/cryptography-x509-verification/src/lib.rs`
- **Patch:** `patches/M01.diff` (`sha256`: `bec8a459edd1a9796b45ddad00821110db9a6290cc1961c945cd91060e45d7ec`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Mutants.M01.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_M01_RFC5280_EXCLUDED_OVERRIDE_BYPASS`

Mutate NameChain::evaluate_constraints so excludedSubtrees is skipped whenever permittedSubtrees is present, violating RFC 5280 §4.2.1.10.
