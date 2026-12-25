/-
  PycaCryptoCodeCert.Spec.X509NameConstraints — Pillar P1 Tier-2 Model
  Targets:
  - `src/rust/cryptography-x509-verification/src/types.rs` (`DNSConstraint::permits`, `DNSConstraint::excludes`)
  - `src/rust/cryptography-x509-verification/src/lib.rs` (`NameChain::evaluate_constraints`)
  Pure-Init Lean 4.37.0 (0 Mathlib, consumes `ConstellationCore.CertComb`).
-/
import Vendor.ConstellationCoreSingle

namespace PycaCryptoCodeCert.Spec.X509NameConstraints

open ConstellationCore.CertComb

/-- Concrete reversed-label DNS representation (TLD first, e.g. `[com, example, foo]`). -/
abbrev RevDnsLabels := List Nat

/-- Pure-Init structural reversed-label prefix check (`constraint` is a suffix of `target`),
    modeling `DNSConstraint::contains` in `types.rs` (`rlabels().zip(...).all(...)` + length guard). -/
def dnsRevLabelsContains : RevDnsLabels → RevDnsLabels → Bool
  | [], _ => true
  | _ :: _, [] => false
  | c :: cs, t :: ts => decide (c = t) && dnsRevLabelsContains cs ts

/-- Concrete DNS SAN pattern matching `DNSPattern` in `types.rs`. -/
inductive DnsSanPattern where
  | exact (revLabels : RevDnsLabels)
  | wildcard (revBase : RevDnsLabels)
deriving Repr, DecidableEq

/-- `DNSPattern::matches` on concrete reversed-label DNS names:
    wildcard `*.base` matches `host` iff `host` has exactly one extra label on top of `base`
    (`host = revBase ++ [childLabel]`). -/
def dnsPatternMatchesRev : DnsSanPattern → RevDnsLabels → Bool
  | DnsSanPattern.exact pat, target => decide (pat = target)
  | DnsSanPattern.wildcard base, target =>
      decide (target.length = base.length + 1) && dnsRevLabelsContains base target

/-- Concrete `DNSConstraint::permits` (`types.rs` v49.0.0–v51.0.1, CVE-2026-69248 fix):
    a wildcard `*.base` is permitted ONLY if `constraint` contains `base` itself. -/
def dnsConstraintPermitsRev (constraint : RevDnsLabels) : DnsSanPattern → Bool
  | DnsSanPattern.exact name => dnsRevLabelsContains constraint name
  | DnsSanPattern.wildcard base => dnsRevLabelsContains constraint base

/-- Concrete `DNSConstraint::excludes` (`types.rs` v46.0.6–v51.0.1, CVE-2026-34073 fix):
    a wildcard `*.base` is excluded if EITHER `pattern.matches(constraint)` (direct child overlap)
    OR `constraint.contains(base)` (ancestor overlap). -/
def dnsConstraintExcludesRev (constraint : RevDnsLabels) : DnsSanPattern → Bool
  | DnsSanPattern.exact name => dnsRevLabelsContains constraint name
  | DnsSanPattern.wildcard base =>
      dnsPatternMatchesRev (DnsSanPattern.wildcard base) constraint ||
      dnsRevLabelsContains constraint base

/-- Depth-parameterized Tier-2 evaluator for H01 (`CVE-2026-69248`, `DNSConstraint::permits`). -/
def wildcardPermittedCheck (permDepth baseDepth : Nat) (_isWildcard suffixMatch : Bool) : Bool :=
  suffixMatch && decide (permDepth ≤ baseDepth)

/-- Depth-parameterized Tier-2 evaluator for H02 (`CVE-2026-34073`, `DNSConstraint::excludes`). -/
def wildcardExcludedPeerCheck
    (exclDepth baseDepth : Nat) (isWildcard baseSuffixMatch childParentMatch : Bool) : Bool :=
  (baseSuffixMatch && decide (exclDepth ≤ baseDepth)) ||
  (isWildcard && childParentMatch && decide (exclDepth = baseDepth + 1))

/-- RFC 5280 §4.2.1.10 `NameChain::evaluate_constraints` lattice evaluator for M01:
    excludedSubtrees strictly overrides permittedSubtrees. -/
def ncLatticeCheck (hasPermitted inPermitted inExcluded : Bool) : Bool :=
  if inExcluded then false
  else if hasPermitted then inPermitted
  else true

/-- Batch validation of a list of SANs against a `(permitted, excluded)` constraint pair,
    using `ConstellationCore.CertComb.checkAll`. -/
def ncCheckAllSans (hasPermitted : Bool) (sanFlags : List (Bool × Bool)) : Bool :=
  checkAll (fun p => ncLatticeCheck hasPermitted p.1 p.2) sanFlags

end PycaCryptoCodeCert.Spec.X509NameConstraints
