/-
  PycaCryptoCodeCert.BugInjection.Historical.H01.NonVacuity — Witness Divergence (CVE-2026-69248)
-/
import PycaCryptoCodeCert.Spec.X509NameConstraints
import PycaCryptoCodeCert.BugInjection.Historical.H01.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H01

open PycaCryptoCodeCert.Spec.X509NameConstraints

theorem witness_patched_false :
    wildcardPermittedCheck witnessPermDepth witnessBaseDepth true true = false := rfl

theorem witness_buggy_true :
    buggyWildcardPermittedCheck witnessPermDepth witnessBaseDepth true true = true := rfl

theorem witness_diverges :
    wildcardPermittedCheck witnessPermDepth witnessBaseDepth true true ≠
    buggyWildcardPermittedCheck witnessPermDepth witnessBaseDepth true true := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H01
