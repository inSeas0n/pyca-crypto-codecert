/-
  Negative Control (H03 / CVE-2026-69249): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the reverted path-budget model halts at sigUsed = sigLimit = 128.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H03.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H03

theorem neg_must_fail :
    buggyPathBudgetCheck witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth = false := by decide
