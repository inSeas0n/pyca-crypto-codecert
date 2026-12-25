/-
  Negative Control (H05 / CVE-2026-26007): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the pre-v46.0.5 SECT EC model rejects cofactor-2 small-subgroup point W5.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H05.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H05

theorem neg_must_fail :
    buggyEccSubgroupCheck witnessCofactor false false = false := by decide
