# BugInjection `H06` (CVE-2026-39892)

- **Category:** `Historical`
- **Target File:** `src/rust/src/buf.rs`
- **Patch:** `patches/H06.diff` (`sha256`: `2894bec6aae552d0cd1ffec5e5fba32de4c9e73a51701646911749d88c2028c8`)
- **Lean Disproof:** `PycaCryptoCodeCert.BugInjection.Historical.H06.buggy_not_safe` (`0 sorry`, `0` axioms)
- **Witness Token:** `WITNESS_H06_FFI_NONCONTIGUOUS_BUFFER_OOB`

Revert buf.is_c_contiguous() check in _extract_buffer_length, admitting reversed/strided Python buffers into Rust FFI.
