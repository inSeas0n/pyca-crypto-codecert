/-
  PycaCryptoCodeCert.BugInjection.Historical.H05.NonVacuity — Witness Divergence (CVE-2026-26007)
-/
import PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
import PycaCryptoCodeCert.BugInjection.Historical.H05.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H05

open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

theorem witness_patched_false :
    eccSubgroupCheck witnessCofactor false false = false := rfl

theorem witness_buggy_true :
    buggyEccSubgroupCheck witnessCofactor false false = true := rfl

theorem witness_diverges :
    eccSubgroupCheck witnessCofactor false false ≠
    buggyEccSubgroupCheck witnessCofactor false false := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H05
