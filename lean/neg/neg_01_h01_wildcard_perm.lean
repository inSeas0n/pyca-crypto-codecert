/-
  Negative Control (H01 / CVE-2026-69248): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the reverted wildcard permittedSubtrees model rejects W1.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H01.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H01

theorem neg_must_fail :
    buggyWildcardPermittedCheck witnessPermDepth witnessBaseDepth true true = false := by decide
