/-
  PycaCryptoCodeCert.BugInjection.Mutants.M02.Disproof — Machine-Checked Disproof (`check_no_overlap`)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Mutants.M02.Witness
import PycaCryptoCodeCert.BugInjection.Mutants.M02.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Mutants.M02

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ FfiNoOverlapSafe buggyFfiNoOverlapCheck := by
  intro hsafe
  have h := (hsafe witnessDStart witnessDLen witnessBStart witnessBLen).1
    ⟨by decide, by decide, by decide, by decide⟩
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end PycaCryptoCodeCert.BugInjection.Mutants.M02
