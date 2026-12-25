# BugInjection `H02` (CVE-2026-34073)

- **Category:** `Historical`
- **Target File:** `src/rust/cryptography-x509-verification/src/types.rs`
- **Patch:** `patches/H02.diff` (`sha256`: `97e7990edeecd33bb00394ca57d0a927217b3d05ca0596e81d7c9f1a2b9283db`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H02.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H02_X509_WILDCARD_EXCLUDED_PEER_BYPASS`

Revert DNSConstraint::excludes wildcard overlap check so excluded bar.example.com misses wildcard SAN *.example.com.
