/-
  Negative Control (H06 / CVE-2026-39892): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the pre-v46.0.7 FFI buffer model rejects reversed slice W6.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H06.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H06

theorem neg_must_fail :
    buggyFfiContiguousBufferCheck false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap = false := by decide
