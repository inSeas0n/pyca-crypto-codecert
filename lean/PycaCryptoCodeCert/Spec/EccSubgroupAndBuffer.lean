/-
  PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer — Pillar P4 Tier-2 Model
  Targets:
  - `src/rust/src/backend/ec.rs` (`curve_from_py_curve`, `check_key_infinity`, `ECPublicKey::new`)
  - `src/rust/src/buf.rs` (`_extract_buffer_length`, `check_no_overlap`)
  Pure-Init Lean 4.37.0 (0 Mathlib, consumes `ConstellationCore.ByteSec` & `ConstellationCore.MemLayout`).
-/
import Vendor.ConstellationCoreSingle

namespace PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

open ConstellationCore.ByteSec
open ConstellationCore.MemLayout

/-- Binary/prime curve subgroup order divisor specification (`PC05`, `CVE-2026-26007`):
    `h ∈ {1, 2, 4}`, `n ≥ 3` is odd, `kH ∣ h`, `kN ∈ {1, n}`, and point order `d = kH * kN`. -/
def ValidCurveOrderDivisor (h n kH kN d : Nat) : Prop :=
  (h = 1 ∨ h = 2 ∨ h = 4) ∧
  3 ≤ n ∧ n % 2 = 1 ∧
  (kH = 1 ∨ (h = 2 ∧ kH = 2) ∨ (h = 4 ∧ (kH = 2 ∨ kH = 4))) ∧
  (kN = 1 ∨ kN = n) ∧
  d = kH * kN

/-- General prime-order subgroup check (v46.0.5 SECT mitigation + v47.0.0/v51.0.1 cofactor-1 policy):
    point is not infinity (`1 < d`) and `n * P = O` (`n % d = 0`). -/
def eccOrderPassesSubgroupCheck (n d : Nat) : Bool :=
  decide (1 < d) && decide (n % d = 0)

/-- Tier-2 evaluator for H05 (`CVE-2026-26007`, `src/rust/src/backend/ec.rs` v51.0.1):
    enforces `check_key_infinity` (`isInf = false`), `cofactor == 1` (`assert_eq!(cofactor, one)`),
    and `primeOrderOk = true` (rejecting all SECT cofactor-2/4 curves and infinity points). -/
def eccSubgroupCheck (cofactor : Nat) (isInf primeOrderOk : Bool) : Bool :=
  decide (cofactor = 1) && (!isInf) && primeOrderOk

/-- Tier-2 evaluator for H06 (`CVE-2026-39892`, `src/rust/src/buf.rs` `_extract_buffer_length`):
    enforces writable check when `reqMut = true`, strict C-contiguity (`strideNeg = false`,
    `itemsize > 0`, `stride = itemsize`), and `ConstellationCore.ByteSec.sliceInBounds`. -/
def ffiContiguousBufferCheck
    (reqMut isReadonly strideNeg : Bool) (stride itemsize baseOff elemLen bufCap : Nat) : Bool :=
  (!(reqMut && isReadonly)) &&
  (!strideNeg) &&
  decide (0 < itemsize) &&
  decide (stride = itemsize) &&
  sliceInBounds baseOff (elemLen * itemsize) bufCap

/-- Tier-2 evaluator for M02 (`v51.0.0 check_no_overlap`, `src/rust/src/buf.rs` lines 236–250):
    empty buffers always pass; non-empty buffers pass iff `!(dStart < bEnd && bStart < dEnd)`. -/
def ffiNoOverlapCheck (dStart dLen bStart bLen : Nat) : Bool :=
  if decide (dLen = 0) || decide (bLen = 0) then true
  else !(decide (dStart < bStart + bLen) && decide (bStart < dStart + dLen))

/-- Element byte start offset for a non-negative C-contiguous stride. -/
def ffiElemStart (baseOff idx stride : Nat) : Nat :=
  baseOff + idx * stride

/-- Element byte end offset (`elemStart + itemsize`). -/
def ffiElemEnd (baseOff idx stride itemsize : Nat) : Nat :=
  ffiElemStart baseOff idx stride + itemsize

/-- Aligned buffer span helper connecting to `ConstellationCore.MemLayout.alignPadFits`. -/
def ffiAlignedBufFits (elemLen itemsize align cap : Nat) : Bool :=
  alignPadFits (elemLen * itemsize) align cap

end PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
