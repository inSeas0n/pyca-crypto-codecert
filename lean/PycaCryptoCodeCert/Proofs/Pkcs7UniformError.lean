/-
  PycaCryptoCodeCert.Proofs.Pkcs7UniformError — Pillar P3 Proofs
  Proves PC04 (CVE-2026-69247 RFC 3218 uniform error indistinguishability, 0 Bleichenbacher
  oracle bits leaked) and pairwise failure-input equivalence via `ConstellationCore.PairwiseWitness`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Spec.Pkcs7UniformError

namespace PycaCryptoCodeCert.Proofs.Pkcs7UniformError

open ConstellationCore.PairwiseWitness
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.Pkcs7UniformError

/-- Tier-1 soundness for H04 (`CVE-2026-69247`, `Pkcs7UniformErrorSafe`). -/
theorem pkcs7UniformError_safe : Pkcs7UniformErrorSafe pkcs7DecryptUniformCode := by
  intro rsaUnwrapOk keyLenOk symUnpadOk callerTypeErr
  refine ⟨?_, ?_, ?_⟩
  · intro _
    rfl
  · intro _ _ _ _
    rfl
  · intro _ hfail
    cases hfail with
    | inl hr =>
        rw [hr]
        rfl
    | inr h2 =>
        cases h2 with
        | inl hk =>
            rw [hk]
            cases rsaUnwrapOk <;> rfl
        | inr hs =>
            rw [hs]
            cases rsaUnwrapOk <;> cases keyLenOk <;> rfl

/-- `PC04`: Universal Bleichenbacher non-interference — ANY two attacker-controlled failing
    ciphertexts (regardless of whether RSA PKCS#1 v1.5 padding failed, CEK length mismatched,
    or symmetric CBC unpadding failed) emit identical externally observable error code `1`. -/
theorem pkcs7_zero_bleichenbacher_oracle
    (rsa1 len1 sym1 rsa2 len2 sym2 : Bool)
    (hfail1 : rsa1 = false ∨ len1 = false ∨ sym1 = false)
    (hfail2 : rsa2 = false ∨ len2 = false ∨ sym2 = false) :
    pkcs7DecryptUniformCode rsa1 len1 sym1 false =
    pkcs7DecryptUniformCode rsa2 len2 sym2 false := by
  have h1 : pkcs7DecryptUniformCode rsa1 len1 sym1 false = 1 :=
    (pkcs7UniformError_safe rsa1 len1 sym1 false).2.2 rfl hfail1
  have h2 : pkcs7DecryptUniformCode rsa2 len2 sym2 false = 1 :=
    (pkcs7UniformError_safe rsa2 len2 sym2 false).2.2 rfl hfail2
  exact h1.trans h2.symm

/-- Non-attacker caller exceptions (`TypeError`) are never swallowed by random-key substitution. -/
theorem pkcs7_caller_error_not_swallowed (rsaOk lenOk symOk : Bool) :
    pkcs7DecryptUniformCode rsaOk lenOk symOk true = PKCS7_CODE_CALLER_ERR := rfl

/-- Exhaustive pairwise check over all 7 attacker-controlled failing triples using
    `ConstellationCore.PairwiseWitness.checkAllNatPairs_sound`. -/
theorem pkcs7_all_failing_pairs_indistinguishable :
    ∀ (i j : Nat) (hi : i < allAttackerFailureInputs.length)
      (hj : j < allAttackerFailureInputs.length), i < j →
      let a := allAttackerFailureInputs[i]'hi
      let b := allAttackerFailureInputs[j]'hj
      pkcs7DecryptUniformCode a.1 a.2.1 a.2.2 false =
      pkcs7DecryptUniformCode b.1 b.2.1 b.2.2 false := by
  have hchk : checkAllNatPairs pkcs7PairIndistinguishable allAttackerFailureInputs = true := rfl
  intro i j hi hj hij
  have hp := checkAllNatPairs_sound pkcs7PairIndistinguishable allAttackerFailureInputs hchk i j hi hj hij
  exact of_decide_eq_true hp

/-- Combined Pillar P3 soundness theorem. -/
theorem p3_all_safe :
    Pkcs7UniformErrorSafe pkcs7DecryptUniformCode ∧
    (∀ rsa1 len1 sym1 rsa2 len2 sym2,
      (rsa1 = false ∨ len1 = false ∨ sym1 = false) →
      (rsa2 = false ∨ len2 = false ∨ sym2 = false) →
      pkcs7DecryptUniformCode rsa1 len1 sym1 false =
      pkcs7DecryptUniformCode rsa2 len2 sym2 false) :=
  ⟨pkcs7UniformError_safe, pkcs7_zero_bleichenbacher_oracle⟩

end PycaCryptoCodeCert.Proofs.Pkcs7UniformError
