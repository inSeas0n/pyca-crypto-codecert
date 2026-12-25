/-
  PycaCryptoCodeCert.BugInjection.Historical.H02.Witness — Unpatched Model (CVE-2026-34073)
  Models pre-v46.0.6 `DNSConstraint::excludes` (`types.rs`): omits `pattern.matches(&self.0)`
  so `excludedSubtrees = bar.example.com` fails to exclude wildcard SAN `*.example.com`.
-/
namespace PycaCryptoCodeCert.BugInjection.Historical.H02

/-- Reverted `DNSConstraint::excludes` (`types.rs` prior to v46.0.6): checks only
    `self.contains(base)` (`exclDepth ≤ baseDepth`) and misses direct-child peer exclusion
    (`exclDepth = baseDepth + 1`). -/
def buggyWildcardExcludedPeerCheck
    (exclDepth baseDepth : Nat) (_isWildcard baseSuffixMatch _childParentMatch : Bool) : Bool :=
  baseSuffixMatch && decide (exclDepth ≤ baseDepth)

def witnessExclDepth : Nat := 3
def witnessBaseDepth : Nat := 2

end PycaCryptoCodeCert.BugInjection.Historical.H02
