# BugInjection `H04` (CVE-2026-69247)

- **Category:** `Historical`
- **Target File:** `src/rust/src/pkcs7.rs`
- **Patch:** `patches/H04.diff` (`sha256`: `a42d8c339d2593fa1d63387e8e96d064dbb64fbc21c5f714c9806a62b0fd4d0f`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H04.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H04_PKCS7_BLEICHENBACHER_ORACLE`

Revert RFC 3218 random-key substitution in pkcs7.rs decrypt_der, reintroducing distinct-error Bleichenbacher padding oracle.
