/-
  PycaCryptoCodeCert.BugInjection.Mutants.M01.Disproof — Machine-Checked Disproof (RFC 5280 Override)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Mutants.M01.Witness
import PycaCryptoCodeCert.BugInjection.Mutants.M01.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Mutants.M01

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ NameConstraintLatticeSafe buggyNcLatticeCheck := by
  intro hsafe
  have h := (hsafe true true true).1 (Or.inl rfl)
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end PycaCryptoCodeCert.BugInjection.Mutants.M01
