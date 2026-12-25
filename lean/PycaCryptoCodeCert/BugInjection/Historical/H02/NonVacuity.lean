/-
  PycaCryptoCodeCert.BugInjection.Historical.H02.NonVacuity — Witness Divergence (CVE-2026-34073)
-/
import PycaCryptoCodeCert.Spec.X509NameConstraints
import PycaCryptoCodeCert.BugInjection.Historical.H02.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H02

open PycaCryptoCodeCert.Spec.X509NameConstraints

theorem witness_patched_true :
    wildcardExcludedPeerCheck witnessExclDepth witnessBaseDepth true false true = true := rfl

theorem witness_buggy_false :
    buggyWildcardExcludedPeerCheck witnessExclDepth witnessBaseDepth true false true = false := rfl

theorem witness_diverges :
    wildcardExcludedPeerCheck witnessExclDepth witnessBaseDepth true false true ≠
    buggyWildcardExcludedPeerCheck witnessExclDepth witnessBaseDepth true false true := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H02
