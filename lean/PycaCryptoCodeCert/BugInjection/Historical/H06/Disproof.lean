/-
  PycaCryptoCodeCert.BugInjection.Historical.H06.Disproof — Machine-Checked Disproof (CVE-2026-39892)
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.BugInjection.Historical.H06.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H06.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H06

open PycaCryptoCodeCert.Spec

theorem buggy_not_safe : ¬ FfiContiguousBufferSafe buggyFfiContiguousBufferCheck := by
  intro hsafe
  have h := (hsafe false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap).1
    (Or.inr (Or.inl rfl))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end PycaCryptoCodeCert.BugInjection.Historical.H06
