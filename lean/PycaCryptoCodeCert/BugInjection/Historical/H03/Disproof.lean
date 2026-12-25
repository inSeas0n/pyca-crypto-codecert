/-
  PycaCryptoCodeCert.BugInjection.Historical.H03.Disproof — Machine-Checked Disproof (CVE-2026-69249)
  Disproves BOTH `PathBudgetSafe buggyPathBudgetCheck` AND operational reachability safety
  of `x509PathBuildSysReverted` (`TransSys` reaches `budgetViolated = true` past `sigLimit = 2`).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Spec.X509PathBudget
import PycaCryptoCodeCert.BugInjection.Historical.H03.Witness
import PycaCryptoCodeCert.BugInjection.Historical.H03.NonVacuity

namespace PycaCryptoCodeCert.BugInjection.Historical.H03

open ConstellationCore.Protocol
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.X509PathBudget

theorem buggy_not_safe : ¬ PathBudgetSafe buggyPathBudgetCheck := by
  intro hsafe
  have h := (hsafe witnessSigUsed witnessSigLimit witnessCurDepth witnessMaxDepth).1 (Or.inl (Nat.le_refl _))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

/-- Operational `TransSys` disproof: `x509PathBuildSysReverted 2 8` reaches a state with
    `sigUsed = 3 > 2` and `budgetViolated = true` in 3 single operational steps. -/
theorem reverted_transsys_reaches_budget_violation :
    ∃ s, Reachable (x509PathBuildSysReverted 2 8) s ∧ s.budgetViolated = true := by
  let s0 : PathBuildState := { sigUsed := 0, curDepth := 0, distinctVisited := 0, budgetViolated := false }
  let s1 : PathBuildState := { sigUsed := 1, curDepth := 0, distinctVisited := 0, budgetViolated := false }
  let s2 : PathBuildState := { sigUsed := 2, curDepth := 0, distinctVisited := 0, budgetViolated := false }
  let s3 : PathBuildState := { sigUsed := 3, curDepth := 0, distinctVisited := 0, budgetViolated := true }
  have r0 : Reachable (x509PathBuildSysReverted 2 8) s0 := Reachable.init rfl
  have r1 : Reachable (x509PathBuildSysReverted 2 8) s1 := Reachable.step r0 ⟨Nat.zero_le 8, rfl⟩
  have r2 : Reachable (x509PathBuildSysReverted 2 8) s2 := Reachable.step r1 ⟨Nat.zero_le 8, rfl⟩
  have r3 : Reachable (x509PathBuildSysReverted 2 8) s3 := Reachable.step r2 ⟨Nat.zero_le 8, rfl⟩
  exact ⟨s3, r3, rfl⟩

end PycaCryptoCodeCert.BugInjection.Historical.H03
