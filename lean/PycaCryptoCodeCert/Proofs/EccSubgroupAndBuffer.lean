/-
  PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer — Pillar P4 Proofs
  Proves PC05 (CVE-2026-26007 SECT cofactor prime-order subgroup validation),
  PC06 (CVE-2026-39892 C-contiguous FFI buffer zero-OOB guard via `ConstellationCore.ByteSec`),
  and M02 (v51.0.0 `check_no_overlap` disjoint-span guard via `ConstellationCore.MemLayout`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

namespace PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer

open ConstellationCore.CertComb
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

/-- Helper: an odd natural number (`n % 2 = 1`) cannot be divisible by `2`. -/
private theorem odd_not_div_two (n : Nat) (hodd : n % 2 = 1) (hdvd : n % 2 = 0) : False := by
  have h10 : (1 : Nat) = 0 := hodd.symm.trans hdvd
  exact Nat.noConfusion h10

/-- Helper: if `n % (2 * k) = 0`, then `n % 2 = 0`. -/
private theorem mod_two_of_mod_two_mul (n k : Nat) (h : n % (2 * k) = 0) : n % 2 = 0 := by
  have hdiv : n = (2 * k) * (n / (2 * k)) + n % (2 * k) := (Nat.div_add_mod n (2 * k)).symm
  rw [h, Nat.add_zero] at hdiv
  have hmul : (2 * k) * (n / (2 * k)) = 2 * (k * (n / (2 * k))) := Nat.mul_assoc 2 k _
  rw [hmul] at hdiv
  rw [hdiv]
  exact Nat.mul_mod_right 2 _

/-- Helper: if `n % (4 * k) = 0`, then `n % 2 = 0`. -/
private theorem mod_two_of_mod_four_mul (n k : Nat) (h : n % (4 * k) = 0) : n % 2 = 0 := by
  have h4 : 4 * k = 2 * (2 * k) := by
    rw [← Nat.mul_assoc]
  rw [h4] at h
  exact mod_two_of_mod_two_mul n (2 * k) h

/-- `PC05` (`CVE-2026-26007`): On any curve with cofactor `h ∈ {1, 2, 4}` and odd prime order
    `n ≥ 3`, if a point of order `d ∣ h * n` passes `P ≠ O` (`1 < d`) and `n * P = O` (`n % d = 0`),
    then necessarily `d = n` (zero small-subgroup key leakage). -/
theorem eccOrder_prime_of_subgroup_check (h n kH kN d : Nat)
    (hdiv : ValidCurveOrderDivisor h n kH kN d)
    (hchk : eccOrderPassesSubgroupCheck n d = true) :
    d = n := by
  rcases hdiv with ⟨_, _, hodd, hkH, hkN, hd⟩
  unfold eccOrderPassesSubgroupCheck at hchk
  have hgt1 : 1 < d := of_decide_eq_true (bool_and_left hchk)
  have hmod : n % d = 0 := of_decide_eq_true (bool_and_right hchk)
  rw [hd] at hgt1 hmod ⊢
  cases hkH with
  | inl hkH1 =>
      rw [hkH1, Nat.one_mul] at hgt1 ⊢
      cases hkN with
      | inl hkN1 =>
          rw [hkN1] at hgt1
          exact False.elim (Nat.lt_irrefl 1 hgt1)
      | inr hkNn => exact hkNn
  | inr hkH24 =>
      cases hkH24 with
      | inl h2 =>
          rw [h2.2] at hmod
          exact False.elim (odd_not_div_two n hodd (mod_two_of_mod_two_mul n kN hmod))
      | inr h4 =>
          cases h4.2 with
          | inl hk2 =>
              rw [hk2] at hmod
              exact False.elim (odd_not_div_two n hodd (mod_two_of_mod_two_mul n kN hmod))
          | inr hk4 =>
              rw [hk4] at hmod
              exact False.elim (odd_not_div_two n hodd (mod_two_of_mod_four_mul n kN hmod))

/-- v51.0.1 `ECPublicKey::new` corollary: restricting to cofactor `h = 1` + non-infinity (`1 < d`)
    forces `d = n` unconditionally without needing binary-curve scalar multiplication. -/
theorem eccCofactor1_forces_prime_order (n kH kN d : Nat)
    (hdiv : ValidCurveOrderDivisor 1 n kH kN d) (hgt1 : 1 < d) :
    d = n := by
  rcases hdiv with ⟨_, _, _, hkH, hkN, hd⟩
  have hkH1 : kH = 1 := by
    cases hkH with
    | inl h1 => exact h1
    | inr h24 =>
        cases h24 with
        | inl h2 => exact absurd h2.1 (by decide)
        | inr h4 => exact absurd h4.1 (by decide)
  rw [hd, hkH1, Nat.one_mul] at hgt1 ⊢
  cases hkN with
  | inl hkN1 =>
      rw [hkN1] at hgt1
      exact False.elim (Nat.lt_irrefl 1 hgt1)
  | inr hkNn => exact hkNn

/-- Tier-1 soundness for H05 (`CVE-2026-26007`, `EccSubgroupSafe`). -/
theorem eccSubgroup_safe : EccSubgroupSafe eccSubgroupCheck := by
  intro cofactor isInf primeOrderOk
  constructor
  · intro hbad
    unfold eccSubgroupCheck
    cases hbad with
    | inl hinf =>
        rw [hinf]
        cases decide (cofactor = 1) <;> rfl
    | inr h2 =>
        cases h2 with
        | inl hne =>
            rw [decide_eq_false hne]
            rfl
        | inr hpo =>
            rw [hpo]
            cases decide (cofactor = 1) <;> cases isInf <;> rfl
  · intro _ _ _
    rfl

/-- Tier-1 soundness for H06 (`CVE-2026-39892`, `FfiContiguousBufferSafe`). -/
theorem ffiContiguousBuffer_safe : FfiContiguousBufferSafe ffiContiguousBufferCheck := by
  intro reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap
  constructor
  · intro hbad
    unfold ffiContiguousBufferCheck
    cases hbad with
    | inl hro =>
        rw [hro.1, hro.2]
        rfl
    | inr h2 =>
        cases h2 with
        | inl hneg =>
            rw [hneg]
            cases (reqMut && isReadonly) <;> rfl
        | inr h3 =>
            cases h3 with
            | inl hiz =>
                rw [hiz]
                cases (reqMut && isReadonly) <;> cases strideNeg <;> rfl
            | inr h4 =>
                cases h4 with
                | inl hst =>
                    rw [decide_eq_false hst]
                    cases (reqMut && isReadonly) <;> cases strideNeg <;> cases decide (0 < itemsize) <;> rfl
                | inr hoob =>
                    unfold sliceInBounds
                    rw [decide_eq_false (Nat.not_le_of_gt hoob)]
                    cases (reqMut && isReadonly) <;> cases strideNeg <;>
                      cases decide (0 < itemsize) <;> cases decide (stride = itemsize) <;> rfl
  · intro hwr _ hpos _ hfit
    unfold ffiContiguousBufferCheck
    have hmut : (!(reqMut && isReadonly)) = true := by
      cases hwr with
      | inl hrm =>
          rw [hrm]
          rfl
      | inr hro =>
          rw [hro]
          cases reqMut <;> rfl
    have hsb : sliceInBounds baseOff (elemLen * itemsize) bufCap = true :=
      sliceInBounds_complete baseOff (elemLen * itemsize) bufCap
        ⟨Nat.le_trans (Nat.le_add_right baseOff (elemLen * itemsize)) hfit,
         Nat.le_trans (Nat.le_add_left (elemLen * itemsize) baseOff) hfit,
         hfit⟩
    change (!(reqMut && isReadonly) && !false && decide (0 < itemsize) && decide (itemsize = itemsize) &&
            sliceInBounds baseOff (elemLen * itemsize) bufCap) = true
    rw [hmut, decide_eq_true hpos, decide_eq_true rfl, hsb]
    rfl

/-- `PC06` (`CVE-2026-39892`) + `ConstellationCore.ByteSec.sliceInBounds_sound`:
    if `ffiContiguousBufferCheck` accepts a buffer, then the entire byte window satisfies
    `noOverflowWindow` AND every element `[baseOff + idx * stride, baseOff + idx * stride + itemsize)`
    for `idx < elemLen` lies strictly within `[0, bufCap]`. -/
theorem ffiContiguous_elem_in_bounds
    (reqMut isReadonly strideNeg : Bool)
    (stride itemsize baseOff elemLen bufCap idx : Nat)
    (hok : ffiContiguousBufferCheck reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap = true)
    (hidx : idx < elemLen) :
    noOverflowWindow baseOff (elemLen * itemsize) bufCap ∧
    ffiElemEnd baseOff idx stride itemsize ≤ bufCap := by
  unfold ffiContiguousBufferCheck at hok
  have h1234 := bool_and_left hok
  have hsb : sliceInBounds baseOff (elemLen * itemsize) bufCap = true := bool_and_right hok
  have hst : stride = itemsize := of_decide_eq_true (bool_and_right h1234)
  have hwin : noOverflowWindow baseOff (elemLen * itemsize) bufCap :=
    sliceInBounds_sound baseOff (elemLen * itemsize) bufCap hsb
  refine ⟨hwin, ?_⟩
  unfold ffiElemEnd ffiElemStart
  rw [hst]
  have hstep : idx * itemsize + itemsize = (idx + 1) * itemsize := (Nat.succ_mul idx itemsize).symm
  have hleIdx : idx + 1 ≤ elemLen := Nat.succ_le_of_lt hidx
  have hmul : (idx + 1) * itemsize ≤ elemLen * itemsize := Nat.mul_le_mul_right itemsize hleIdx
  have h1 : baseOff + idx * itemsize + itemsize = baseOff + (idx * itemsize + itemsize) :=
    Nat.add_assoc baseOff (idx * itemsize) itemsize
  rw [h1, hstep]
  exact Nat.le_trans (Nat.add_le_add_left hmul baseOff) hwin.2.2

/-- Tier-1 soundness for M02 (`v51.0.0 check_no_overlap`, `FfiNoOverlapSafe`). -/
theorem ffiNoOverlap_safe : FfiNoOverlapSafe ffiNoOverlapCheck := by
  intro dStart dLen bStart bLen
  constructor
  · rintro ⟨hdpos, hbpos, hlt1, hlt2⟩
    unfold ffiNoOverlapCheck
    have hd0 : decide (dLen = 0) = false := decide_eq_false (Nat.ne_of_gt hdpos)
    have hb0 : decide (bLen = 0) = false := decide_eq_false (Nat.ne_of_gt hbpos)
    rw [hd0, hb0, decide_eq_true hlt1, decide_eq_true hlt2]
    rfl
  · intro hok
    unfold ffiNoOverlapCheck
    cases hok with
    | inl hd0 =>
        rw [decide_eq_true hd0]
        rfl
    | inr h2 =>
        cases h2 with
        | inl hb0 =>
            rw [decide_eq_true hb0]
            cases decide (dLen = 0) <;> rfl
        | inr h3 =>
            cases h3 with
            | inl hdb =>
                have hnf : decide (bStart < dStart + dLen) = false :=
                  decide_eq_false (Nat.not_lt_of_ge hdb)
                rw [hnf]
                cases (decide (dLen = 0) || decide (bLen = 0)) <;>
                  cases decide (dStart < bStart + bLen) <;> rfl
            | inr hbd =>
                have hnf : decide (dStart < bStart + bLen) = false :=
                  decide_eq_false (Nat.not_lt_of_ge hbd)
                rw [hnf]
                cases (decide (dLen = 0) || decide (bLen = 0)) <;> rfl

/-- `ConstellationCore.MemLayout.spansDisjoint` bridge: when `ffiNoOverlapCheck` accepts
    non-empty input/output spans, either `spansDisjoint dStart dLen bStart` or
    `spansDisjoint bStart bLen dStart` holds. -/
theorem ffiNoOverlap_implies_spansDisjoint (dStart dLen bStart bLen : Nat)
    (hdpos : 0 < dLen) (hbpos : 0 < bLen)
    (hok : ffiNoOverlapCheck dStart dLen bStart bLen = true) :
    spansDisjoint dStart dLen bStart ∨ spansDisjoint bStart bLen dStart := by
  unfold ffiNoOverlapCheck at hok
  have hd0 : decide (dLen = 0) = false := decide_eq_false (Nat.ne_of_gt hdpos)
  have hb0 : decide (bLen = 0) = false := decide_eq_false (Nat.ne_of_gt hbpos)
  rw [hd0, hb0] at hok
  cases h1 : decide (dStart < bStart + bLen) with
  | false =>
      exact Or.inr (Nat.le_of_not_lt (of_decide_eq_false h1))
  | true =>
      cases h2 : decide (bStart < dStart + dLen) with
      | false =>
          exact Or.inl (Nat.le_of_not_lt (of_decide_eq_false h2))
      | true =>
          rw [h1, h2] at hok
          exact Bool.noConfusion hok

/-- `ConstellationCore.MemLayout.alignPadFits_sound` bridge for aligned FFI buffer spans. -/
theorem ffiAlignedBuf_safe (elemLen itemsize align cap : Nat)
    (h : ffiAlignedBufFits elemLen itemsize align cap = true) :
    0 < align ∧ elemLen * itemsize ≤ alignPad (elemLen * itemsize) align ∧
    alignPad (elemLen * itemsize) align ≤ cap := by
  have hs := alignPadFits_sound (elemLen * itemsize) align cap h
  exact ⟨hs.1.1, alignPad_ge_self (elemLen * itemsize) align hs.1.1, hs.2.2⟩

/-- Combined Pillar P4 soundness theorem. -/
theorem p4_all_safe :
    EccSubgroupSafe eccSubgroupCheck ∧
    FfiContiguousBufferSafe ffiContiguousBufferCheck ∧
    FfiNoOverlapSafe ffiNoOverlapCheck :=
  ⟨eccSubgroup_safe, ffiContiguousBuffer_safe, ffiNoOverlap_safe⟩

end PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer
