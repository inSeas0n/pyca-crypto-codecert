/-
  PycaCryptoCodeCert.Proofs.X509NameConstraints — Pillar P1 Proofs
  Proves PC01 (CVE-2026-69248), PC02 (CVE-2026-34073), PC07 (RFC 5280 excluded override),
  and concrete reversed-label containment soundness over `DNSConstraint::{permits, excludes}`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Spec.X509NameConstraints

namespace PycaCryptoCodeCert.Proofs.X509NameConstraints

open ConstellationCore.CertComb
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.X509NameConstraints

/-- Structural length monotonicity of reversed-label suffix containment:
    if `constraint` contains `target`, then `constraint.length ≤ target.length`. -/
theorem dnsRevLabelsContains_length_le :
    ∀ (c t : RevDnsLabels), dnsRevLabelsContains c t = true → c.length ≤ t.length
  | [], _, _ => Nat.zero_le _
  | _ :: _, [], h => Bool.noConfusion h
  | c :: cs, t :: ts, h => by
      have hsub := bool_and_right h
      exact Nat.succ_le_succ (dnsRevLabelsContains_length_le cs ts hsub)

/-- Appending any deeper subdomain label on the right preserves `dnsRevLabelsContains`. -/
theorem dnsRevLabelsContains_append_right :
    ∀ (c base extra : RevDnsLabels),
      dnsRevLabelsContains c base = true →
      dnsRevLabelsContains c (base ++ extra) = true
  | [], _, _, _ => rfl
  | _ :: _, [], _, h => Bool.noConfusion h
  | c :: cs, b :: bs, extra, h => by
      have h1 : decide (c = b) = true := bool_and_left h
      have h2 : dnsRevLabelsContains cs bs = true := bool_and_right h
      have hrec := dnsRevLabelsContains_append_right cs bs extra h2
      change (decide (c = b) && dnsRevLabelsContains cs (bs ++ extra)) = true
      rw [h1, hrec]
      rfl

/-- Concrete `PC01` (`CVE-2026-69248`): if `DNSConstraint::permits` accepts wildcard `*.base`,
    then EVERY host expansion `base ++ [hostLbl]` (for arbitrary sibling label `hostLbl`)
    falls inside the permitted subtree `c`. -/
theorem dnsConstraintPermits_wildcard_covers_all_hosts
    (c base : RevDnsLabels) (hostLbl : Nat)
    (hperm : dnsConstraintPermitsRev c (DnsSanPattern.wildcard base) = true) :
    dnsRevLabelsContains c (base ++ [hostLbl]) = true :=
  dnsRevLabelsContains_append_right c base [hostLbl] hperm

/-- Concrete `PC01` converse guard: any constraint strictly deeper than `base`
    (`base.length < c.length`, e.g., `foo.example.com` vs `*.example.com`) is rejected. -/
theorem dnsConstraintPermits_rejects_narrower_constraint
    (c base : RevDnsLabels) (hgt : base.length < c.length) :
    dnsConstraintPermitsRev c (DnsSanPattern.wildcard base) = false := by
  cases h : dnsConstraintPermitsRev c (DnsSanPattern.wildcard base) with
  | false => rfl
  | true =>
      have hle := dnsRevLabelsContains_length_le c base h
      exact False.elim (Nat.not_lt_of_ge hle hgt)

/-- Concrete `PC02` (`CVE-2026-34073`): if an excluded constraint `e` is a direct child of
    `base` (`e = base ++ [peerLbl]`), then `DNSConstraint::excludes` rejects `*.base`. -/
theorem dnsConstraintExcludes_direct_child_wildcard
    (base : RevDnsLabels) (peerLbl : Nat) :
    dnsConstraintExcludesRev (base ++ [peerLbl]) (DnsSanPattern.wildcard base) = true := by
  have hself : ∀ xs : RevDnsLabels, dnsRevLabelsContains xs xs = true := by
    intro xs
    induction xs with
    | nil => rfl
    | cons x xs ih =>
        change (decide (x = x) && dnsRevLabelsContains xs xs) = true
        rw [decide_eq_true rfl, ih]
        rfl
  have hcont : dnsRevLabelsContains base (base ++ [peerLbl]) = true :=
    dnsRevLabelsContains_append_right base base [peerLbl] (hself base)
  have hlen : (base ++ [peerLbl]).length = base.length + 1 := by
    rw [List.length_append]
    rfl
  change ((decide ((base ++ [peerLbl]).length = base.length + 1) &&
           dnsRevLabelsContains base (base ++ [peerLbl])) ||
          dnsRevLabelsContains (base ++ [peerLbl]) base) = true
  rw [decide_eq_true hlen, hcont]
  rfl

/-- Tier-1 soundness for H01 (`CVE-2026-69248`, `WildcardPermittedSafe`). -/
theorem wildcardPermitted_safe : WildcardPermittedSafe wildcardPermittedCheck := by
  intro permDepth baseDepth isWildcard suffixMatch
  constructor
  · intro hbad
    cases hbad with
    | inl hs =>
        rw [hs]
        rfl
    | inr hgt =>
        unfold wildcardPermittedCheck
        have hnf : decide (permDepth ≤ baseDepth) = false :=
          decide_eq_false (Nat.not_le_of_gt hgt)
        rw [hnf]
        cases suffixMatch <;> rfl
  · intro _ hle
    unfold wildcardPermittedCheck
    rw [decide_eq_true hle]
    rfl

/-- Tier-1 soundness for H02 (`CVE-2026-34073`, `WildcardExcludedPeerSafe`). -/
theorem wildcardExcludedPeer_safe : WildcardExcludedPeerSafe wildcardExcludedPeerCheck := by
  intro exclDepth baseDepth isWildcard baseSuffixMatch childParentMatch
  refine ⟨?_, ?_, ?_⟩
  · rintro ⟨_, _, heq⟩
    unfold wildcardExcludedPeerCheck
    rw [decide_eq_true heq]
    cases baseSuffixMatch <;> cases decide (exclDepth ≤ baseDepth) <;> rfl
  · rintro ⟨_, hle⟩
    unfold wildcardExcludedPeerCheck
    rw [decide_eq_true hle]
    rfl
  · intro h1 h2
    unfold wildcardExcludedPeerCheck
    have hleft : (baseSuffixMatch && decide (exclDepth ≤ baseDepth)) = false := by
      cases h1 with
      | inl hf =>
          rw [hf]
          rfl
      | inr hgt =>
          rw [decide_eq_false (Nat.not_le_of_gt hgt)]
          cases baseSuffixMatch <;> rfl
    have hright : (isWildcard && childParentMatch && decide (exclDepth = baseDepth + 1)) = false := by
      cases h2 with
      | inl hw =>
          rw [hw]
          rfl
      | inr h2b =>
          cases h2b with
          | inl hc =>
              rw [hc]
              cases isWildcard <;> rfl
          | inr hne =>
              rw [decide_eq_false hne]
              cases isWildcard <;> cases childParentMatch <;> rfl
    rw [hleft, hright]
    rfl

/-- Tier-1 soundness for M01 (`RFC 5280 §4.2.1.10`, `NameConstraintLatticeSafe`). -/
theorem ncLattice_safe : NameConstraintLatticeSafe ncLatticeCheck := by
  intro hasPermitted inPermitted inExcluded
  constructor
  · intro hbad
    cases hbad with
    | inl hex =>
        unfold ncLatticeCheck
        rw [hex]
        rfl
    | inr hnp =>
        unfold ncLatticeCheck
        rw [hnp.1, hnp.2]
        cases inExcluded <;> rfl
  · intro _ hok
    unfold ncLatticeCheck
    cases hok with
    | inl hno =>
        rw [hno]
        rfl
    | inr hin =>
        rw [hin]
        cases hasPermitted <;> rfl

/-- `PC07`: RFC 5280 `excludedSubtrees` strictly overrides `permittedSubtrees`. -/
theorem ncLattice_excluded_overrides_permitted (hasPermitted inPermitted : Bool) :
    ncLatticeCheck hasPermitted inPermitted true = false := rfl

/-- `ConstellationCore.CertComb.checkAll_sound` bridge: if `ncCheckAllSans` succeeds,
    every SAN in the chain satisfies the lattice check and is not excluded. -/
theorem ncCheckAllSans_sound (hasPermitted : Bool) (sanFlags : List (Bool × Bool))
    (h : ncCheckAllSans hasPermitted sanFlags = true) :
    ∀ p, p ∈ sanFlags → ncLatticeCheck hasPermitted p.1 p.2 = true ∧ p.2 = false := by
  intro p hp
  have hlat : ncLatticeCheck hasPermitted p.1 p.2 = true :=
    checkAll_sound (fun (q : Bool × Bool) => ncLatticeCheck hasPermitted q.1 q.2) sanFlags h p hp
  refine ⟨hlat, ?_⟩
  cases h2 : p.2 with
  | false => rfl
  | true =>
      rw [h2] at hlat
      exact Bool.noConfusion hlat

/-- Combined Pillar P1 soundness theorem. -/
theorem p1_all_safe :
    WildcardPermittedSafe wildcardPermittedCheck ∧
    WildcardExcludedPeerSafe wildcardExcludedPeerCheck ∧
    NameConstraintLatticeSafe ncLatticeCheck :=
  ⟨wildcardPermitted_safe, wildcardExcludedPeer_safe, ncLattice_safe⟩

end PycaCryptoCodeCert.Proofs.X509NameConstraints
