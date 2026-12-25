/-
  PycaCryptoCodeCert.Spec.X509PathBudget — Pillar P2 Tier-2 Model
  Targets:
  - `src/rust/cryptography-x509-verification/src/lib.rs` (`Budget`, `ChainBuilder::build_chain_inner`)
  - `src/rust/cryptography-x509-verification/src/policy/mod.rs` (`Policy::valid_issuer` budget charge)
  Pure-Init Lean 4.37.0 (0 Mathlib, consumes `ConstellationCore.Protocol`).
-/
import Vendor.ConstellationCoreSingle

namespace PycaCryptoCodeCert.Spec.X509PathBudget

open ConstellationCore.Protocol

/-- Upstream `Budget::DEFAULT_SIGNATURE_CHECK_LIMIT` (`1 << 7 = 128`) in `lib.rs`. -/
def DEFAULT_SIG_CHECK_LIMIT : Nat := 128

/-- Upstream `Budget::DEFAULT_NAME_CONSTRAINT_CHECK_LIMIT` (`1 << 20 = 1048576`) in `lib.rs`. -/
def DEFAULT_NC_CHECK_LIMIT : Nat := 1048576

/-- Upstream `DEFAULT_MAX_CHAIN_DEPTH` (`8`) in `policy/mod.rs`. -/
def DEFAULT_MAX_CHAIN_DEPTH : Nat := 8

/-- Tier-2 evaluator for H03 (`CVE-2026-69249`): enforces both the signature budget
    (`sigUsed < sigLimit` before charging `budget.signature_check()?`) and the
    chain depth cap (`curDepth ≤ maxDepth`). -/
def pathBudgetCheck (sigUsed sigLimit curDepth maxDepth : Nat) : Bool :=
  decide (sigUsed < sigLimit) && decide (curDepth ≤ maxDepth)

/-- Deduplicated visited-set linear visit bound (`PC03`) and acyclic chain depth cap (`PC08`). -/
def dedupVisitBoundCheck (visits distinctCerts pathLen maxDepth : Nat) : Bool :=
  decide (1 ≤ distinctCerts) &&
  decide (visits ≤ distinctCerts) &&
  decide (pathLen ≤ maxDepth) &&
  decide (pathLen ≤ distinctCerts)

/-- Operational path-building state tracking signature-budget consumption, depth, and a
    symmetric `budgetViolated` observer (identical in clean and reverted `TransSys` models). -/
structure PathBuildState where
  sigUsed : Nat
  curDepth : Nat
  distinctVisited : Nat
  budgetViolated : Bool
deriving Repr, DecidableEq

/-- Operational transition system for patched `ChainBuilder::build_chain_inner` (`v49.0.0–v51.0.1`).
    Steps are strictly operational: `sigUsed` increments by `1` on each candidate signature check
    only while `s.sigUsed < sigLimit` and `s.curDepth ≤ maxDepth`, and `budgetViolated` observes
    any excess (`sigLimit < sigUsed'`) identically to the reverted system. -/
def x509PathBuildSys (sigLimit maxDepth : Nat) : TransSys PathBuildState where
  init s := s = { sigUsed := 0, curDepth := 0, distinctVisited := 0, budgetViolated := false }
  step s s' :=
    (s.sigUsed < sigLimit ∧ s.curDepth < maxDepth ∧
      s' = { sigUsed := s.sigUsed + 1,
             curDepth := s.curDepth + 1,
             distinctVisited := s.distinctVisited + 1,
             budgetViolated := s.budgetViolated || decide (sigLimit < s.sigUsed + 1) }) ∨
    (s.sigUsed < sigLimit ∧ s.curDepth ≤ maxDepth ∧
      s' = { sigUsed := s.sigUsed + 1,
             curDepth := s.curDepth,
             distinctVisited := s.distinctVisited,
             budgetViolated := s.budgetViolated || decide (sigLimit < s.sigUsed + 1) })

/-- Unpatched `v48.0.0` transition system (`CVE-2026-69249`): omits the `s.sigUsed < sigLimit`
    guard while applying the exact same `budgetViolated` observer expression. -/
def x509PathBuildSysReverted (sigLimit maxDepth : Nat) : TransSys PathBuildState where
  init s := s = { sigUsed := 0, curDepth := 0, distinctVisited := 0, budgetViolated := false }
  step s s' :=
    (s.curDepth ≤ maxDepth ∧
      s' = { sigUsed := s.sigUsed + 1,
             curDepth := s.curDepth,
             distinctVisited := s.distinctVisited,
             budgetViolated := s.budgetViolated || decide (sigLimit < s.sigUsed + 1) })

end PycaCryptoCodeCert.Spec.X509PathBudget
