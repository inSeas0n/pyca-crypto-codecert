/-
  PycaCryptoCodeCert.Proofs.X509PathBudget — Pillar P2 Proofs
  Proves PC03 (CVE-2026-69249 signature-budget & deduplicated linear bound),
  PC08 (acyclic chain depth cap <= min(maxDepth, V)), and operational `TransSys`
  reachability safety using `ConstellationCore.Protocol`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Spec.X509PathBudget

namespace PycaCryptoCodeCert.Proofs.X509PathBudget

open ConstellationCore.CertComb
open ConstellationCore.Protocol
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.X509PathBudget

/-- Tier-1 soundness for H03 (`CVE-2026-69249`, `PathBudgetSafe`). -/
theorem pathBudget_safe : PathBudgetSafe pathBudgetCheck := by
  intro sigUsed sigLimit curDepth maxDepth
  constructor
  · intro hbad
    unfold pathBudgetCheck
    cases hbad with
    | inl hsig =>
        rw [decide_eq_false (Nat.not_lt_of_ge hsig)]
        rfl
    | inr hdep =>
        rw [decide_eq_false (Nat.not_le_of_gt hdep)]
        cases decide (sigUsed < sigLimit) <;> rfl
  · intro hsig hdep
    unfold pathBudgetCheck
    rw [decide_eq_true hsig, decide_eq_true hdep]
    rfl

/-- `PC03` + `PC08`: Deduplicated visited-set bound implies `visits ≤ distinctCerts`
    and `pathLen ≤ Nat.min maxDepth distinctCerts`. -/
theorem dedupVisitBound_sound (visits distinctCerts pathLen maxDepth : Nat)
    (h : dedupVisitBoundCheck visits distinctCerts pathLen maxDepth = true) :
    1 ≤ distinctCerts ∧ visits ≤ distinctCerts ∧ pathLen ≤ Nat.min maxDepth distinctCerts := by
  unfold dedupVisitBoundCheck at h
  have h123 : (decide (1 ≤ distinctCerts) && decide (visits ≤ distinctCerts) &&
               decide (pathLen ≤ maxDepth)) = true := bool_and_left h
  have h4 : decide (pathLen ≤ distinctCerts) = true := bool_and_right h
  have h12 : (decide (1 ≤ distinctCerts) && decide (visits ≤ distinctCerts)) = true := bool_and_left h123
  have h3 : decide (pathLen ≤ maxDepth) = true := bool_and_right h123
  have h1 : decide (1 ≤ distinctCerts) = true := bool_and_left h12
  have h2 : decide (visits ≤ distinctCerts) = true := bool_and_right h12
  have hd1 : 1 ≤ distinctCerts := of_decide_eq_true h1
  have hv : visits ≤ distinctCerts := of_decide_eq_true h2
  have hp1 : pathLen ≤ maxDepth := of_decide_eq_true h3
  have hp2 : pathLen ≤ distinctCerts := of_decide_eq_true h4
  refine ⟨hd1, hv, ?_⟩
  exact Nat.le_min.mpr ⟨hp1, hp2⟩

/-- Inductive invariant for the operational X.509 path-builder transition system:
    `sigUsed ≤ sigLimit`, `curDepth ≤ maxDepth`, `curDepth ≤ sigUsed`, and `budgetViolated = false`. -/
def pathBuildInv (sigLimit maxDepth : Nat) (s : PathBuildState) : Prop :=
  s.sigUsed ≤ sigLimit ∧ s.curDepth ≤ maxDepth ∧ s.curDepth ≤ s.sigUsed ∧ s.budgetViolated = false

/-- Operational invariant preservation (`ConstellationCore.Protocol.InvPreserved`). -/
theorem x509PathBuildSys_inv_preserved (sigLimit maxDepth : Nat) :
    InvPreserved (x509PathBuildSys sigLimit maxDepth) (pathBuildInv sigLimit maxDepth) := by
  constructor
  · intro s hinit
    rw [hinit]
    exact ⟨Nat.zero_le sigLimit, Nat.zero_le maxDepth, Nat.le_refl 0, rfl⟩
  · intro s s' hinv hstep
    rcases hinv with ⟨hsig, hdep, hds, hviol⟩
    cases hstep with
    | inl h1 =>
        rcases h1 with ⟨hlt, hdl, heq⟩
        rw [heq]
        have hsucc : s.sigUsed + 1 ≤ sigLimit := Nat.succ_le_of_lt hlt
        have hdsucc : s.curDepth + 1 ≤ maxDepth := Nat.succ_le_of_lt hdl
        have hds' : s.curDepth + 1 ≤ s.sigUsed + 1 := Nat.succ_le_succ hds
        have hnf : decide (sigLimit < s.sigUsed + 1) = false :=
          decide_eq_false (Nat.not_lt_of_ge hsucc)
        refine ⟨hsucc, hdsucc, hds', ?_⟩
        change (s.budgetViolated || decide (sigLimit < s.sigUsed + 1)) = false
        rw [hviol, hnf]
        rfl
    | inr h2 =>
        rcases h2 with ⟨hlt, hdle, heq⟩
        rw [heq]
        have hsucc : s.sigUsed + 1 ≤ sigLimit := Nat.succ_le_of_lt hlt
        have hds' : s.curDepth ≤ s.sigUsed + 1 := Nat.le_trans hds (Nat.le_succ s.sigUsed)
        have hnf : decide (sigLimit < s.sigUsed + 1) = false :=
          decide_eq_false (Nat.not_lt_of_ge hsucc)
        refine ⟨hsucc, hdle, hds', ?_⟩
        change (s.budgetViolated || decide (sigLimit < s.sigUsed + 1)) = false
        rw [hviol, hnf]
        rfl

/-- All states reachable in the patched X.509 path-builder satisfy `sigUsed ≤ sigLimit`,
    `curDepth ≤ maxDepth`, and `budgetViolated = false` (via `inv_holds_all_reachable`). -/
theorem x509PathBuildSys_safe_all_reachable (sigLimit maxDepth : Nat) :
    ∀ s, Reachable (x509PathBuildSys sigLimit maxDepth) s → pathBuildInv sigLimit maxDepth s :=
  inv_holds_all_reachable
    (x509PathBuildSys sigLimit maxDepth)
    (pathBuildInv sigLimit maxDepth)
    (x509PathBuildSys_inv_preserved sigLimit maxDepth)

/-- Monotonicity of signature-budget consumption (`ConstellationCore.Protocol.EpochMono`). -/
theorem x509PathBuildSys_sigUsed_mono (sigLimit maxDepth : Nat) :
    EpochMono (x509PathBuildSys sigLimit maxDepth) (fun s => s.sigUsed) := by
  intro s s' hstep
  cases hstep with
  | inl h1 =>
      rw [h1.2.2]
      exact Nat.le_succ s.sigUsed
  | inr h2 =>
      rw [h2.2.2]
      exact Nat.le_succ s.sigUsed

/-- Under upstream defaults (`DEFAULT_SIG_CHECK_LIMIT = 128`, `DEFAULT_MAX_CHAIN_DEPTH = 8`),
    no reachable path-builder state can ever exceed `128` signature checks or depth `8`. -/
theorem defaultBudget_never_exceeded :
    ∀ s, Reachable (x509PathBuildSys DEFAULT_SIG_CHECK_LIMIT DEFAULT_MAX_CHAIN_DEPTH) s →
      s.sigUsed ≤ 128 ∧ s.curDepth ≤ 8 ∧ s.budgetViolated = false := by
  intro s hreach
  have h := x509PathBuildSys_safe_all_reachable DEFAULT_SIG_CHECK_LIMIT DEFAULT_MAX_CHAIN_DEPTH s hreach
  exact ⟨h.1, h.2.1, h.2.2.2⟩

/-- Combined Pillar P2 soundness theorem. -/
theorem p2_all_safe :
    PathBudgetSafe pathBudgetCheck ∧
    (∀ sigLimit maxDepth s, Reachable (x509PathBuildSys sigLimit maxDepth) s →
      s.sigUsed ≤ sigLimit ∧ s.curDepth ≤ maxDepth ∧ s.budgetViolated = false) := by
  refine ⟨pathBudget_safe, ?_⟩
  intro sigLimit maxDepth s hreach
  have h := x509PathBuildSys_safe_all_reachable sigLimit maxDepth s hreach
  exact ⟨h.1, h.2.1, h.2.2.2⟩

end PycaCryptoCodeCert.Proofs.X509PathBudget
