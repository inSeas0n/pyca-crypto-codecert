/-
  PycaCryptoCodeCert.BugInjection.Mutants.M01.NonVacuity — Witness Divergence (RFC 5280 Override)
-/
import PycaCryptoCodeCert.Spec.X509NameConstraints
import PycaCryptoCodeCert.BugInjection.Mutants.M01.Witness

namespace PycaCryptoCodeCert.BugInjection.Mutants.M01

open PycaCryptoCodeCert.Spec.X509NameConstraints

theorem witness_patched_false :
    ncLatticeCheck true true true = false := rfl

theorem witness_buggy_true :
    buggyNcLatticeCheck true true true = true := rfl

theorem witness_diverges :
    ncLatticeCheck true true true ≠ buggyNcLatticeCheck true true true := by decide

end PycaCryptoCodeCert.BugInjection.Mutants.M01
