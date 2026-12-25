/-
  PycaCryptoCodeCert.BugInjection.All — Aggregate Re-Export & Conjunction of All 8 Disproofs
  (6 Historical 2026 CVEs H01–H06 + 2 Surgical Mutants M01–M02).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.BugInjection.Historical.H01.Disproof
import PycaCryptoCodeCert.BugInjection.Historical.H02.Disproof
import PycaCryptoCodeCert.BugInjection.Historical.H03.Disproof
import PycaCryptoCodeCert.BugInjection.Historical.H04.Disproof
import PycaCryptoCodeCert.BugInjection.Historical.H05.Disproof
import PycaCryptoCodeCert.BugInjection.Historical.H06.Disproof
import PycaCryptoCodeCert.BugInjection.Mutants.M01.Disproof
import PycaCryptoCodeCert.BugInjection.Mutants.M02.Disproof

namespace PycaCryptoCodeCert.BugInjection

open PycaCryptoCodeCert.Spec

theorem allEightBugsDisproved :
    ¬ WildcardPermittedSafe Historical.H01.buggyWildcardPermittedCheck ∧
    ¬ WildcardExcludedPeerSafe Historical.H02.buggyWildcardExcludedPeerCheck ∧
    ¬ PathBudgetSafe Historical.H03.buggyPathBudgetCheck ∧
    ¬ Pkcs7UniformErrorSafe Historical.H04.buggyPkcs7DecryptCode ∧
    ¬ EccSubgroupSafe Historical.H05.buggyEccSubgroupCheck ∧
    ¬ FfiContiguousBufferSafe Historical.H06.buggyFfiContiguousBufferCheck ∧
    ¬ NameConstraintLatticeSafe Mutants.M01.buggyNcLatticeCheck ∧
    ¬ FfiNoOverlapSafe Mutants.M02.buggyFfiNoOverlapCheck :=
  ⟨Historical.H01.buggy_not_safe,
   Historical.H02.buggy_not_safe,
   Historical.H03.buggy_not_safe,
   Historical.H04.buggy_not_safe,
   Historical.H05.buggy_not_safe,
   Historical.H06.buggy_not_safe,
   Mutants.M01.buggy_not_safe,
   Mutants.M02.buggy_not_safe⟩

end PycaCryptoCodeCert.BugInjection
