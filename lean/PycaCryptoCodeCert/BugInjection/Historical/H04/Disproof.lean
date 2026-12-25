/-
  PycaCryptoCodeCert.BugInjection.Historical.H04.Disproof — Machine-Checked Disproof (CVE-2026-69247)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Historical.H04.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H04.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H04

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ Pkcs7UniformErrorSafe buggyPkcs7DecryptCode := by
  intro hsafe
  have h := (hsafe true true false false).2.2 rfl (Or.inr (Or.inr rfl))
  have h4 : buggyPkcs7DecryptCode true true false false = 4 := rfl
  have h14 : (1 : Nat) = 4 := h.symm.trans h4
  exact absurd h14 (by decide)

end PycaCryptoCodeCert.BugInjection.Historical.H04
