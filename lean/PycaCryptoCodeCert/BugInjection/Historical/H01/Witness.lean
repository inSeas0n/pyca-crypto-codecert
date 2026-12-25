/-
  PycaCryptoCodeCert.BugInjection.Historical.H01.Witness — Unpatched Model (CVE-2026-69248)
  Models pre-v49.0.0 `DNSConstraint::permits` (`types.rs`): accepts wildcard `*.example.com`
  when `permittedSubtrees` only permits narrower `foo.example.com` (`permDepth = 3 > baseDepth = 2`).
-/
namespace PycaCryptoCodeCert.BugInjection.Historical.H01

/-- Reverted `DNSConstraint::permits` (`types.rs` prior to v49.0.0): reuses overlap matching
    (`permDepth = baseDepth + 1`) for `permittedSubtrees`, letting `*.example.com` escape
    `foo.example.com` to sibling `bar.example.com`. -/
def buggyWildcardPermittedCheck (permDepth baseDepth : Nat) (isWildcard suffixMatch : Bool) : Bool :=
  (suffixMatch && decide (permDepth ≤ baseDepth)) ||
  (isWildcard && suffixMatch && decide (permDepth = baseDepth + 1))

def witnessPermDepth : Nat := 3
def witnessBaseDepth : Nat := 2

end PycaCryptoCodeCert.BugInjection.Historical.H01
