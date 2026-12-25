/-
  PycaCryptoCodeCert.BugInjection.Historical.H01.Disproof — Machine-Checked Disproof (CVE-2026-69248)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Historical.H01.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H01.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H01

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ WildcardPermittedSafe buggyWildcardPermittedCheck := by
  intro hsafe
  have h := (hsafe witnessPermDepth witnessBaseDepth true true).1 (Or.inr (by decide))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end PycaCryptoCodeCert.BugInjection.Historical.H01
