/-
  PycaCryptoCodeCert.BugInjection.Mutants.M01.Witness — Surgical Mutant (RFC 5280 §4.2.1.10)
  Models mutant of `NameChain::evaluate_constraints` (`cryptography-x509-verification/src/lib.rs`):
  omits `excluded_subtrees` rejection when `permitted_subtrees` already matched, violating `PC07`.
-/
namespace PycaCryptoCodeCert.BugInjection.Mutants.M01

/-- Mutated `ncLatticeCheck`: returns `true` whenever `inPermitted = true`, allowing
    `permittedSubtrees` to bypass `excludedSubtrees` in violation of RFC 5280 §4.2.1.10. -/
def buggyNcLatticeCheck (hasPermitted inPermitted inExcluded : Bool) : Bool :=
  if hasPermitted then inPermitted
  else !inExcluded

end PycaCryptoCodeCert.BugInjection.Mutants.M01
