/-
  PycaCryptoCodeCert.Spec.Pkcs7UniformError — Pillar P3 Tier-2 Model
  Targets:
  - `src/rust/src/pkcs7.rs` (`decrypt_der` lines 294–335, RFC 3218 random-key substitution)
  - `src/cryptography/hazmat/primitives/serialization/pkcs7.py`
  Pure-Init Lean 4.37.0 (0 Mathlib, consumes `ConstellationCore.PairwiseWitness`).
-/
import Vendor.ConstellationCoreSingle

namespace PycaCryptoCodeCert.Spec.Pkcs7UniformError

open ConstellationCore.PairwiseWitness

/-- Outcome codes returned by PKCS#7 `EnvelopedData` decryption (`decrypt_der`):
    - `0`: valid decrypt (`Ok(plaintext)`)
    - `1`: uniform content-decryption error (`ValueError("Invalid padding bytes.")`)
    - `2`: non-attacker caller error (e.g. `TypeError` from custom private key, not swallowed). -/
def PKCS7_CODE_OK : Nat := 0
def PKCS7_CODE_UNIFORM_DECRYPT_ERR : Nat := 1
def PKCS7_CODE_CALLER_ERR : Nat := 2

/-- Models the exact RFC 3218 key-unwrap substitution in `src/rust/src/pkcs7.rs`:
    any `ValueError` during RSA PKCS#1 v1.5 unwrap or wrong-length CEK silently substitutes
    `random_key`, which then flows uniformly into AES-CBC decrypt + PKCS#7 unpadding. -/
def pkcs7SelectKeyIsReal (rsaUnwrapOk keyLenOk : Bool) : Bool :=
  rsaUnwrapOk && keyLenOk

/-- Tier-2 evaluator for H04 (`CVE-2026-69247`): exact observational error code. -/
def pkcs7DecryptUniformCode (rsaUnwrapOk keyLenOk symUnpadOk callerTypeErr : Bool) : Nat :=
  if callerTypeErr then PKCS7_CODE_CALLER_ERR
  else
    let usedRealKey := pkcs7SelectKeyIsReal rsaUnwrapOk keyLenOk
    if usedRealKey && symUnpadOk then PKCS7_CODE_OK
    else PKCS7_CODE_UNIFORM_DECRYPT_ERR

/-- All 7 attacker-controlled failing `(rsaUnwrapOk, keyLenOk, symUnpadOk)` triples
    (every combination where `¬(rsaUnwrapOk ∧ keyLenOk ∧ symUnpadOk)` and `callerTypeErr = false`). -/
def allAttackerFailureInputs : List (Bool × Bool × Bool) :=
  [ (false, false, false),
    (false, false, true),
    (false, true, false),
    (false, true, true),
    (true, false, false),
    (true, false, true),
    (true, true, false) ]

/-- Pairwise observational indistinguishability predicate over failure inputs,
    checked exhaustively via `ConstellationCore.PairwiseWitness.checkAllNatPairs`. -/
def pkcs7PairIndistinguishable (a b : Bool × Bool × Bool) : Bool :=
  decide (pkcs7DecryptUniformCode a.1 a.2.1 a.2.2 false =
          pkcs7DecryptUniformCode b.1 b.2.1 b.2.2 false)

def pkcs7AllFailurePairsCheck : Bool :=
  checkAllNatPairs pkcs7PairIndistinguishable allAttackerFailureInputs

end PycaCryptoCodeCert.Spec.Pkcs7UniformError
