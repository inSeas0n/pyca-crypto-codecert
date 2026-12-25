/-
  PycaCryptoCodeCert.BugInjection.Historical.H03.Witness — Unpatched Model (CVE-2026-69249)
  Models pre-v49.0.0 `Budget::signature_check` (`lib.rs`): omits signature-budget enforcement
  so duplicate self-signed intermediates trigger exponential verification blowup past `sigLimit`.
-/
namespace PycaCryptoCodeCert.BugInjection.Historical.H03

/-- Reverted `pathBudgetCheck` (`lib.rs` prior to v49.0.0): checks only `curDepth ≤ maxDepth`
    and ignores `sigUsed < sigLimit`, permitting unbounded signature checks on duplicate chains. -/
def buggyPathBudgetCheck (_sigUsed _sigLimit curDepth maxDepth : Nat) : Bool :=
  decide (curDepth ≤ maxDepth)

def witnessSigUsed : Nat := 128
def witnessSigLimit : Nat := 128
def witnessCurDepth : Nat := 2
def witnessMaxDepth : Nat := 8

end PycaCryptoCodeCert.BugInjection.Historical.H03
