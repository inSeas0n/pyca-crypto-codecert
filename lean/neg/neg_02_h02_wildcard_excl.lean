/-
  Negative Control (H02 / CVE-2026-34073): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the reverted wildcard excludedSubtrees model catches direct child W2.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H02.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H02

theorem neg_must_fail :
    buggyWildcardExcludedPeerCheck witnessExclDepth witnessBaseDepth true false true = true := by decide
