/-
  Negative Control (M02 / v51.0.0 check_no_overlap): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the mutated overlap guard rejects partial overlap [0,16) vs [4,20).
-/
import PycaCryptoCodeCert.BugInjection.Mutants.M02.Witness

open PycaCryptoCodeCert.BugInjection.Mutants.M02

theorem neg_must_fail :
    buggyFfiNoOverlapCheck witnessDStart witnessDLen witnessBStart witnessBLen = false := by decide
