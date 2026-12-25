/-
  PycaCryptoCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: pyca/cryptography@51.0.1 (commit `0221b028c126b682abadbc37f56f6ca2a2a453f3`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, anti-tautology, strictly <= 5% project LOC).
-/

namespace PycaCryptoCodeCert.Spec

/-- H01 (`CVE-2026-69248`, `cryptography-x509-verification/src/types.rs`):
    `DNSConstraint::permits` admits a wildcard DNS SAN `*.base` under constraint `c`
    iff `c` is an ancestor suffix of `base` (`permDepth <= baseDepth` and suffix matches),
    rejecting narrower constraints (`permDepth > baseDepth`) so sibling labels cannot escape. -/
def WildcardPermittedSafe (fn : Nat → Nat → Bool → Bool → Bool) : Prop :=
  ∀ permDepth baseDepth isWildcard suffixMatch,
    ((suffixMatch = false ∨ baseDepth < permDepth) → fn permDepth baseDepth isWildcard suffixMatch = false) ∧
    (suffixMatch = true → permDepth ≤ baseDepth → fn permDepth baseDepth isWildcard true = true)

/-- H02 (`CVE-2026-34073`, `cryptography-x509-verification/src/types.rs`):
    `DNSConstraint::excludes` rejects a wildcard DNS SAN `*.base` whenever an excluded subtree
    either covers `base` (`baseSuffixMatch = true ∧ exclDepth ≤ baseDepth`) OR matches a direct
    child host under `*.base` (`childParentMatch = true ∧ exclDepth = baseDepth + 1`). -/
def WildcardExcludedPeerSafe (fn : Nat → Nat → Bool → Bool → Bool → Bool) : Prop :=
  ∀ exclDepth baseDepth isWildcard baseSuffixMatch childParentMatch,
    ((isWildcard = true ∧ childParentMatch = true ∧ exclDepth = baseDepth + 1) →
      fn exclDepth baseDepth true baseSuffixMatch true = true) ∧
    ((baseSuffixMatch = true ∧ exclDepth ≤ baseDepth) →
      fn exclDepth baseDepth isWildcard true childParentMatch = true) ∧
    ((baseSuffixMatch = false ∨ baseDepth < exclDepth) →
      (isWildcard = false ∨ childParentMatch = false ∨ exclDepth ≠ baseDepth + 1) →
      fn exclDepth baseDepth isWildcard baseSuffixMatch childParentMatch = false)

/-- H03 (`CVE-2026-69249`, `cryptography-x509-verification/src/{lib,policy/mod}.rs`):
    X.509 path building enforces signature-check budget (`sigUsed < sigLimit` before each verify)
    and chain depth bound (`currentDepth ≤ maxDepth`), rejecting budget exhaustion or depth overrun. -/
def PathBudgetSafe (fn : Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ sigUsed sigLimit curDepth maxDepth,
    ((sigLimit ≤ sigUsed ∨ maxDepth < curDepth) → fn sigUsed sigLimit curDepth maxDepth = false) ∧
    (sigUsed < sigLimit → curDepth ≤ maxDepth → fn sigUsed sigLimit curDepth maxDepth = true)

/-- H04 (`CVE-2026-69247`, `src/rust/src/pkcs7.rs`):
    RFC 3218 PKCS#7 `EnvelopedData` decryption collapses every attacker-controlled failure
    (RSA PKCS#1 v1.5 unwrap `ValueError`, wrong CEK byte length, or symmetric CBC padding failure)
    to a single uniform error code (`1`), returning `0` only on full success and `2` only on
    caller-side non-`ValueError` key errors. -/
def Pkcs7UniformErrorSafe (fn : Bool → Bool → Bool → Bool → Nat) : Prop :=
  ∀ rsaUnwrapOk keyLenOk symUnpadOk callerTypeErr,
    (callerTypeErr = true → fn rsaUnwrapOk keyLenOk symUnpadOk true = 2) ∧
    (callerTypeErr = false → rsaUnwrapOk = true → keyLenOk = true → symUnpadOk = true →
      fn true true true false = 0) ∧
    (callerTypeErr = false → (rsaUnwrapOk = false ∨ keyLenOk = false ∨ symUnpadOk = false) →
      fn rsaUnwrapOk keyLenOk symUnpadOk false = 1)

/-- H05 (`CVE-2026-26007`, `src/rust/src/backend/ec.rs`):
    Elliptic curve public-key loading rejects the point at infinity (`isInf = true`),
    non-prime-order points (`primeOrderCheck = false` when cofactor `h > 1`), and unsupported
    binary/cofactor-`> 1` curves (`cofactor ≠ 1` in v51.0.1). -/
def EccSubgroupSafe (fn : Nat → Bool → Bool → Bool) : Prop :=
  ∀ cofactor isInf primeOrderOk,
    ((isInf = true ∨ cofactor ≠ 1 ∨ primeOrderOk = false) → fn cofactor isInf primeOrderOk = false) ∧
    (cofactor = 1 → isInf = false → primeOrderOk = true → fn 1 false true = true)

/-- H06 (`CVE-2026-39892`, `src/rust/src/buf.rs`):
    `_extract_buffer_length` rejects read-only buffers when `mutable = true`, non-C-contiguous
    buffers (`strideNeg = true` or `stride ≠ itemsize`), zero `itemsize`, and slices whose byte
    span `baseOff + elemLen * itemsize` exceeds `bufCap`. -/
def FfiContiguousBufferSafe (fn : Bool → Bool → Bool → Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap,
    (((reqMut = true ∧ isReadonly = true) ∨ strideNeg = true ∨ itemsize = 0 ∨
      stride ≠ itemsize ∨ bufCap < baseOff + elemLen * itemsize) →
      fn reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap = false) ∧
    ((reqMut = false ∨ isReadonly = false) → strideNeg = false → 0 < itemsize →
      stride = itemsize → baseOff + elemLen * itemsize ≤ bufCap →
      fn reqMut isReadonly false itemsize itemsize baseOff elemLen bufCap = true)

/-- M01 (`RFC 5280 §4.2.1.10`, `cryptography-x509-verification/src/lib.rs`):
    `NameChain::evaluate_constraints` enforces strict precedence of `excludedSubtrees` over
    `permittedSubtrees`: any excluded match rejects, and when permitted subtrees are active,
    at least one permitted subtree must match. -/
def NameConstraintLatticeSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ hasPermitted inPermitted inExcluded,
    ((inExcluded = true ∨ (hasPermitted = true ∧ inPermitted = false)) →
      fn hasPermitted inPermitted inExcluded = false) ∧
    (inExcluded = false → (hasPermitted = false ∨ inPermitted = true) →
      fn hasPermitted inPermitted false = true)

/-- M02 (`v51.0.0 check_no_overlap`, `src/rust/src/buf.rs`):
    `check_no_overlap` accepts empty inputs or outputs and otherwise rejects any pair of
    non-empty half-open byte intervals `[dStart, dStart + dLen)` and `[bStart, bStart + bLen)`
    that intersect (`dStart < bStart + bLen ∧ bStart < dStart + dLen`). -/
def FfiNoOverlapSafe (fn : Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ dStart dLen bStart bLen,
    ((0 < dLen ∧ 0 < bLen ∧ dStart < bStart + bLen ∧ bStart < dStart + dLen) →
      fn dStart dLen bStart bLen = false) ∧
    ((dLen = 0 ∨ bLen = 0 ∨ dStart + dLen ≤ bStart ∨ bStart + bLen ≤ dStart) →
      fn dStart dLen bStart bLen = true)

/-- Aggregate Tier-1 conjunction across all 8 `pyca/cryptography` invariants (`H01..H06`, `M01..M02`). -/
def AllEightPycaCryptoInvariantsHold
    (f01 : Nat → Nat → Bool → Bool → Bool)
    (f02 : Nat → Nat → Bool → Bool → Bool → Bool)
    (f03 : Nat → Nat → Nat → Nat → Bool)
    (f04 : Bool → Bool → Bool → Bool → Nat)
    (f05 : Nat → Bool → Bool → Bool)
    (f06 : Bool → Bool → Bool → Nat → Nat → Nat → Nat → Nat → Bool)
    (m01 : Bool → Bool → Bool → Bool)
    (m02 : Nat → Nat → Nat → Nat → Bool) : Prop :=
  WildcardPermittedSafe f01 ∧ WildcardExcludedPeerSafe f02 ∧ PathBudgetSafe f03 ∧
  Pkcs7UniformErrorSafe f04 ∧ EccSubgroupSafe f05 ∧ FfiContiguousBufferSafe f06 ∧
  NameConstraintLatticeSafe m01 ∧ FfiNoOverlapSafe m02

end PycaCryptoCodeCert.Spec
