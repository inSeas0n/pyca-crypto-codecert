# BugInjection `H01` (CVE-2026-69248)

- **Category:** `Historical`
- **Target File:** `src/rust/cryptography-x509-verification/src/types.rs`
- **Patch:** `patches/H01.diff` (`sha256`: `93359faabca49db66d66c05e26deb44d845e591fae1120907fcd786d3d0ec845`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H01.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE`

Revert DNSConstraint::permits wildcard containment check to overlap matching, letting *.example.com escape permitted foo.example.com.
