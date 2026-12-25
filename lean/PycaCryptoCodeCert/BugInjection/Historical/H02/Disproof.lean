/-
  PycaCryptoCodeCert.BugInjection.Historical.H02.Disproof — Machine-Checked Disproof (CVE-2026-34073)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Historical.H02.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H02.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H02

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ WildcardExcludedPeerSafe buggyWildcardExcludedPeerCheck := by
  intro hsafe
  have h := (hsafe witnessExclDepth witnessBaseDepth true false true).1 ⟨rfl, rfl, rfl⟩
  exact Bool.noConfusion (h.symm.trans witness_buggy_false)

end PycaCryptoCodeCert.BugInjection.Historical.H02
