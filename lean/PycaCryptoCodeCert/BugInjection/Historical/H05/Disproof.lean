/-
  PycaCryptoCodeCert.BugInjection.Historical.H05.Disproof — Machine-Checked Disproof (CVE-2026-26007)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Historical.H05.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H05.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H05

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ EccSubgroupSafe buggyEccSubgroupCheck := by
  intro hsafe
  have h := (hsafe witnessCofactor false false).1 (Or.inr (Or.inl (by decide)))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end PycaCryptoCodeCert.BugInjection.Historical.H05
