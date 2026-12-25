# BugInjection `M02` (MUTANT-M02-OVERLAP-BUF)

- **Category:** `Mutants`
- **Target File:** `src/rust/src/buf.rs`
- **Patch:** `patches/M02.diff` (`sha256`: `6342eccf427cd76d8c66f2ab99867821b4b5e76953a11e72b3b9e5843ac60000`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Mutants.M02.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_M02_FFI_PARTIAL_OVERLAP_ALIASING`

Mutate check_no_overlap in src/rust/src/buf.rs to detect only exact identical spans, silently accepting partial overlaps [0,16) vs [4,20).
