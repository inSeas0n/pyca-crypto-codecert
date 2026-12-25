/-
  PycaCryptoCodeCert.BugInjection.Mutants.M02.Witness — Surgical Mutant (`check_no_overlap`)
  Models mutant of `check_no_overlap` (`src/rust/src/buf.rs` v51.0.0): checks only exact
  span equality (`dStart = bStart ∧ dEnd = bEnd`), silently allowing partial overlapping slices
  (e.g., `[0, 16)` vs `[4, 20)`) that corrupt in-place `*_into` cipher/AEAD output.
-/
namespace PycaCryptoCodeCert.BugInjection.Mutants.M02

/-- Mutated `ffiNoOverlapCheck`: rejects only identical spans while permitting partial overlaps. -/
def buggyFfiNoOverlapCheck (dStart dLen bStart bLen : Nat) : Bool :=
  if decide (dLen = 0) || decide (bLen = 0) then true
  else !(decide (dStart = bStart) && decide (dStart + dLen = bStart + bLen))

def witnessDStart : Nat := 0
def witnessDLen : Nat := 16
def witnessBStart : Nat := 4
def witnessBLen : Nat := 16

end PycaCryptoCodeCert.BugInjection.Mutants.M02
