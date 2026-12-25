/-
  PycaCryptoCodeCert.BugInjection.Historical.H04.NonVacuity — Witness Divergence (CVE-2026-69247)
-/
import PycaCryptoCodeCert.Spec.Pkcs7UniformError
import PycaCryptoCodeCert.BugInjection.Historical.H04.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H04

open PycaCryptoCodeCert.Spec.Pkcs7UniformError

theorem witness_patched_uniform :
    pkcs7DecryptUniformCode true true false false = 1 := rfl

theorem witness_buggy_oracle_distinguishes :
    buggyPkcs7DecryptCode false true true false ≠
    buggyPkcs7DecryptCode true true false false := by decide

theorem witness_diverges :
    pkcs7DecryptUniformCode true true false false ≠
    buggyPkcs7DecryptCode true true false false := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H04
