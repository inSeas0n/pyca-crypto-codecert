/-
  PycaCryptoCodeCert.BugInjection.Historical.H03.NonVacuity — Witness Divergence (CVE-2026-69249)
-/
import PycaCryptoCodeCert.Spec.X509PathBudget
import PycaCryptoCodeCert.BugInjection.Historical.H03.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H03

open PycaCryptoCodeCert.Spec.X509PathBudget

theorem witness_patched_false :
    pathBudgetCheck witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth = false := rfl

theorem witness_buggy_true :
    buggyPathBudgetCheck witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth = true := rfl

theorem witness_diverges :
    pathBudgetCheck witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth ≠
    buggyPathBudgetCheck witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H03
