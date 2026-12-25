/-
  PycaCryptoCodeCert.BugInjection.Historical.H05.Witness — Unpatched Model (CVE-2026-26007)
  Models pre-v46.0.5 `ECPublicKey::new` (`src/rust/src/backend/ec.rs`): accepts non-infinity
  points on binary SECT curves (`cofactor = 2` or `4`) without prime-order subgroup validation,
  admitting small-order points (`order = 2`, `W5`) that leak private ECDH scalar bits.
-/
namespace PycaCryptoCodeCert.BugInjection.Historical.H05

/-- Reverted `eccSubgroupCheck` (`ec.rs` prior to v46.0.5): checks only `!isInf`, omitting
    both cofactor-1 enforcement and prime-order subgroup validation. -/
def buggyEccSubgroupCheck (_cofactor : Nat) (isInf _primeOrderOk : Bool) : Bool :=
  !isInf

def witnessCofactor : Nat := 2

end PycaCryptoCodeCert.BugInjection.Historical.H05
