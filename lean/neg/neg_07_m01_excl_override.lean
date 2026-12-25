/-
  Negative Control (M01 / RFC 5280 §4.2.1.10): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the mutated lattice model lets excludedSubtrees override permittedSubtrees.
-/
import PycaCryptoCodeCert.BugInjection.Mutants.M01.Witness

open PycaCryptoCodeCert.BugInjection.Mutants.M01

theorem neg_must_fail :
    buggyNcLatticeCheck true true true = false := by decide
